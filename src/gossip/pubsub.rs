//! x0x Pub/Sub with PlumTree dissemination and ML-DSA-65 signed messages.
//!
//! This module implements topic-based pub/sub for x0x with:
//! - PlumTree dissemination via `saorsa-gossip-pubsub`
//! - x0x payload-level message authentication (V2 and topic-bound V3)
//!
//! Three wire formats coexist during the transition period:
//! - **V1** (legacy): `[topic_len: u16_be | topic | payload]` — unsigned;
//!   decoded but never published or delivered to a subscriber
//! - **V3** (Signed KV pairing): same fields as V2, with signed topic length
//! - **V2** (signed): `[0x02 | agent_id | pubkey | signature | topic | payload]`

use super::config::LeafBytePolicy;
use super::egress::{EgressMeter, PubSubTransport};
use super::group_delivery::{
    store_topic_group_id, Classified, GroupAdmission, GroupDelivery, GroupDeliveryPolicy,
    GroupDeliveryStats, GroupGossipRoster, GroupStoreDelivery, PushAdmission,
};
use super::participation::{
    classify_outbound_relay_json, leaf_refuses_unsubscribed_passthrough, AutoPromoteTransition,
    ParticipationMode, ParticipationSnapshot, RELAY_BYTES_SEMANTICS,
};
use super::{ContentBoundMsgIdPolicy, GossipConfig};
use crate::contacts::{ContactStore, TrustLevel};
use crate::error::{NetworkError, NetworkResult};
use crate::identity::{AgentId, MachineId};
use crate::network::NetworkNode;
use bytes::Bytes;
use saorsa_gossip_pubsub::{
    BytePolicy, ContentBoundMsgIdPolicy as SgContentBoundMsgIdPolicy, LeafEgressConfig,
    PlumtreePubSub, PubSub, SignaturePolicy, TargetedPublishOutcome,
};
use saorsa_gossip_transport::GossipTransport;
#[cfg(test)]
use saorsa_gossip_types::MessageHeader;
use saorsa_gossip_types::{MessageKind, PeerHealthOracle, PeerId, TopicId, TopicPriority};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};

/// Matches the X0X-0073 cooling floor: one warn per group per cooldown (#296).
pub(crate) const ZERO_FANOUT_WARN_WINDOW: Duration = Duration::from_secs(30);

/// ant-quic accepts a 4 MiB application stream; x0x prepends one type byte.
pub(crate) const MAX_LEAF_GOSSIP_FRAME_BYTES: usize = 4 * 1024 * 1024 - 1;

const AUTO_PROMOTED_RELAY_REASON: &str = "auto_promoted_relay";

/// Default Leaf egress soft threshold installed on auto-promotion (256 KiB/s).
pub const AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC: u64 = 256 * 1024;

/// Default Leaf egress hard threshold installed on auto-promotion (512 KiB/s).
pub const AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC: u64 = 512 * 1024;

const fn sg_content_bound_msg_id_policy(
    policy: ContentBoundMsgIdPolicy,
) -> SgContentBoundMsgIdPolicy {
    match policy {
        ContentBoundMsgIdPolicy::AcceptOnly => SgContentBoundMsgIdPolicy::AcceptOnly,
        ContentBoundMsgIdPolicy::PublishV3 => SgContentBoundMsgIdPolicy::PublishV3,
        ContentBoundMsgIdPolicy::RequireV3 => SgContentBoundMsgIdPolicy::RequireV3,
    }
}

fn leaf_egress_config(config: &GossipConfig) -> Option<LeafEgressConfig> {
    (config.resolved_participation() == ParticipationMode::Leaf
        && config.leaf_egress_hard_bytes_per_sec != 0)
        .then_some(LeafEgressConfig {
            soft_bytes_per_second: config.leaf_egress_soft_bytes_per_sec,
            hard_bytes_per_second: config.leaf_egress_hard_bytes_per_sec,
            burst_bytes: config.leaf_egress_burst_bytes,
            max_serialized_frame_bytes: MAX_LEAF_GOSSIP_FRAME_BYTES,
            policy: match config.byte_policy {
                LeafBytePolicy::ObserveOnly => BytePolicy::ObserveOnly,
                LeafBytePolicy::ShedNormal => BytePolicy::ShedNormal,
            },
        })
}

fn effective_byte_policy(accepted: Option<LeafEgressConfig>) -> LeafBytePolicy {
    match accepted.map(|config| config.policy) {
        Some(BytePolicy::ShedNormal) => LeafBytePolicy::ShedNormal,
        Some(BytePolicy::ObserveOnly) | None => LeafBytePolicy::ObserveOnly,
    }
}

const UNBOUNDED_EAGER_DEGREE_ESTIMATE: usize = 12;

fn clamp_shed_normal_egress_to_cap(
    mut config: LeafEgressConfig,
    effective_cap_bps: Option<u64>,
) -> LeafEgressConfig {
    let Some(cap_bps) = effective_cap_bps.filter(|&bps| bps > 0) else {
        return config;
    };
    if config.policy != BytePolicy::ShedNormal || config.hard_bytes_per_second == 0 {
        return config;
    }
    if config.hard_bytes_per_second > cap_bps {
        config.hard_bytes_per_second = cap_bps;
        config.soft_bytes_per_second = config.soft_bytes_per_second.min(cap_bps);
    }
    config
}

pub(crate) fn estimate_local_publish_wire_bytes(
    encoded_len: usize,
    connected_peers: usize,
    eager_ceiling: usize,
) -> u64 {
    let ceiling = if eager_ceiling == 0 {
        UNBOUNDED_EAGER_DEGREE_ESTIMATE
    } else {
        eager_ceiling
    };
    let fanout = connected_peers.min(ceiling).max(1);
    u64::try_from(encoded_len)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(fanout).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, Copy)]
struct PromotedEgressPlan {
    config: LeafEgressConfig,
    auto_promoted_budget: bool,
    below_promoted_floor: bool,
}

fn auto_promoted_egress_plan(config: &GossipConfig) -> PromotedEgressPlan {
    let burst_bytes = config
        .leaf_egress_burst_bytes
        .max(MAX_LEAF_GOSSIP_FRAME_BYTES as u64);
    if config.byte_policy == LeafBytePolicy::ShedNormal && config.leaf_egress_hard_bytes_per_sec > 0
    {
        let hard_bytes_per_second = config.leaf_egress_hard_bytes_per_sec;
        let soft_bytes_per_second = config
            .leaf_egress_soft_bytes_per_sec
            .min(hard_bytes_per_second);
        let below_promoted_floor = soft_bytes_per_second < AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC
            || hard_bytes_per_second < AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC;
        PromotedEgressPlan {
            config: LeafEgressConfig {
                soft_bytes_per_second,
                hard_bytes_per_second,
                burst_bytes,
                max_serialized_frame_bytes: MAX_LEAF_GOSSIP_FRAME_BYTES,
                policy: BytePolicy::ShedNormal,
            },
            auto_promoted_budget: false,
            below_promoted_floor,
        }
    } else {
        PromotedEgressPlan {
            config: LeafEgressConfig {
                soft_bytes_per_second: AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC,
                hard_bytes_per_second: AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC,
                burst_bytes,
                max_serialized_frame_bytes: MAX_LEAF_GOSSIP_FRAME_BYTES,
                policy: BytePolicy::ShedNormal,
            },
            auto_promoted_budget: true,
            below_promoted_floor: false,
        }
    }
}

/// Topics a Leaf keeps: subscribed, or published inside the IWANT window.
fn leaf_accepts_topic(
    subscribed: &std::sync::RwLock<HashSet<TopicId>>,
    published: &super::participation::PublisherTopics,
    topic: &TopicId,
) -> bool {
    subscribed
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains(topic)
        || published.allows_iwant(topic, Instant::now())
}

/// `leaf_accepts` is `Some` only on a Leaf, which refuses every topic it does
/// not accept.
fn refused_topic(
    topic: &TopicId,
    dm_bus: &TopicId,
    skip_dm_bus: bool,
    leaf_accepts: Option<&dyn Fn(&TopicId) -> bool>,
) -> bool {
    (skip_dm_bus && topic == dm_bus) || leaf_accepts.is_some_and(|accepts| !accepts(topic))
}

fn same_leaf_egress_config(a: Option<LeafEgressConfig>, b: Option<LeafEgressConfig>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(lhs), Some(rhs)) => {
            lhs.soft_bytes_per_second == rhs.soft_bytes_per_second
                && lhs.hard_bytes_per_second == rhs.hard_bytes_per_second
                && lhs.burst_bytes == rhs.burst_bytes
                && lhs.max_serialized_frame_bytes == rhs.max_serialized_frame_bytes
                && lhs.policy == rhs.policy
        }
        _ => false,
    }
}

/// Cumulative cost of x0x inner-envelope ML-DSA-65 verifies.
///
/// Lets soak acceptance use verifies/s and ns/verify instead of host %CPU,
/// which is invalid evidence on co-tenant hosts. One observation is recorded
/// per call that reaches the cryptographic verify, whether it succeeds or
/// fails; envelopes rejected earlier (malformed key, agent-id mismatch,
/// malformed signature) cost no ML-DSA work and are not counted.
///
/// The saorsa-gossip outer-frame verify is NOT counted here; it is already
/// exposed as `pubsub_stages.verify` in `GET /diagnostics/gossip`.
#[derive(Debug, Default)]
pub struct InnerVerifyStats {
    count: AtomicU64,
    failed: AtomicU64,
    total_ns: AtomicU64,
}

/// JSON-friendly snapshot of [`InnerVerifyStats`]. All fields are monotonic
/// for the life of the process; pair deltas with `uptime_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct InnerVerifyStatsSnapshot {
    /// ML-DSA-65 verifies executed (successful and failed).
    pub count: u64,
    /// Subset of `count` whose signature did not verify.
    pub failed: u64,
    /// Cumulative wall-clock time inside the verify call, in nanoseconds.
    pub total_ns: u64,
}

/// sg refused-topic counters (#2487), cumulative since startup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RefusedTopicStats {
    /// Wire PRUNEs sent to EAGER senders of a refused topic (rate-limited).
    pub prune_sent: u64,
    /// Inbound frames for a refused topic dropped before verification.
    pub dropped: u64,
}

impl InnerVerifyStats {
    const fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            total_ns: AtomicU64::new(0),
        }
    }

    fn record(&self, elapsed: Duration, verified: bool) {
        self.count.fetch_add(1, Ordering::Relaxed);
        if !verified {
            self.failed.fetch_add(1, Ordering::Relaxed);
        }
        let ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.total_ns.fetch_add(ns, Ordering::Relaxed);
    }

    /// Snapshot the counters.
    #[must_use]
    pub fn snapshot(&self) -> InnerVerifyStatsSnapshot {
        InnerVerifyStatsSnapshot {
            count: self.count.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            total_ns: self.total_ns.load(Ordering::Relaxed),
        }
    }
}

static INNER_VERIFY_STATS: InnerVerifyStats = InnerVerifyStats::new();

/// Snapshot of this process's inner-envelope verify counters.
#[must_use]
pub fn inner_verify_stats() -> InnerVerifyStatsSnapshot {
    INNER_VERIFY_STATS.snapshot()
}

/// Drop-detection counters for the pub/sub pipeline.
///
/// Every stage of the publish → transport → receive → decode → deliver flow
/// increments exactly one counter so that deltas surface where messages are
/// lost. Exposed via `GET /diagnostics/gossip`.
#[derive(Debug, Default)]
pub struct PubSubStats {
    #[cfg(test)]
    pub(crate) refused_senders: std::sync::Mutex<Vec<(String, AgentId)>>,
    /// Successful `publish()` calls (encoded + handed to PlumTree).
    pub publish_total: AtomicU64,
    /// `publish()` that failed at encoding/signing or PlumTree handoff.
    pub publish_failed: AtomicU64,
    /// Messages received from PlumTree (pre-decode, per topic).
    pub incoming_total: AtomicU64,
    /// Messages that decoded successfully + passed trust filter.
    pub incoming_decoded: AtomicU64,
    /// Messages that failed decode (malformed, unsupported version) or were
    /// dropped by the identity guard: unsigned (V1) or unverified sender.
    /// A revoked or Blocked sender is `incoming_sender_refused`,
    /// not a decode failure.
    pub incoming_decode_failed: AtomicU64,
    /// Verified payloads dropped because the sender is revoked or Blocked.
    ///
    /// Not a decode failure. The subscriber task logs the first refusal in
    /// each 30s window at debug.
    pub incoming_sender_refused: AtomicU64,
    sender_refusal_logged_at_ms: AtomicU64,
    /// Messages dropped during a revocation resync. Not a decode
    /// failure: the frame was valid. It is not queued for later delivery.
    pub incoming_withheld: AtomicU64,
    /// Messages successfully handed to a local subscriber channel.
    pub delivered_to_subscriber: AtomicU64,
    /// Messages dropped because a subscriber channel was full (the subscriber
    /// itself is kept), isolating the dispatcher from a slow local consumer.
    pub slow_subscriber_dropped: AtomicU64,
    slow_subscriber_logged_at_ms: AtomicU64,
    /// A **decoded message** could not be handed to its subscriber because the
    /// channel was closed (`TrySendError::Closed`).
    ///
    /// Every increment here is paired with an `incoming_decoded` increment,
    /// which is what makes it valid to subtract from `incoming_decoded` in
    /// `decode_to_delivery_drops`. Full-channel drops are excluded so they
    /// surface in `decode_to_delivery_drops`, and ending a subscription is
    /// counted in `subscriber_task_ended`.
    pub subscriber_channel_closed: AtomicU64,
    /// Subscription forwarding tasks that ended because the receiver was
    /// dropped while no message was in flight (the `tx.closed()` arm).
    ///
    /// A pure lifecycle event with no matching decode, so it must never be
    /// subtracted from `incoming_decoded`.
    pub subscriber_task_ended: AtomicU64,
    /// Local publishes that fanned out to zero eager peers (`fan_out == 0`).
    /// Exposed as `gossip_publish_zero_fanout` at `GET /diagnostics/gossip`.
    pub publish_zero_fanout: AtomicU64,
}

/// Snapshot of [`PubSubStats`] for JSON serialization.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PubSubStatsSnapshot {
    pub publish_total: u64,
    pub publish_failed: u64,
    pub incoming_total: u64,
    pub incoming_decoded: u64,
    pub incoming_decode_failed: u64,
    /// Verified payloads dropped because the sender is revoked or Blocked.
    pub incoming_sender_refused: u64,
    /// Messages dropped during a revocation resync. Not queued.
    pub incoming_withheld: u64,
    pub delivered_to_subscriber: u64,
    pub slow_subscriber_dropped: u64,
    pub subscriber_channel_closed: u64,
    /// Subscription forwarding tasks that ended on a dropped receiver. A
    /// lifecycle count, never a message loss count.
    pub subscriber_task_ended: u64,
    /// Local publishes whose eager-peer fan-out was zero.
    pub publish_zero_fanout: u64,
    /// `incoming_total - incoming_decoded - incoming_decode_failed -
    /// incoming_sender_refused - incoming_withheld` — messages that entered
    /// the pipeline but did not reach a decision yet (usually 0, non-zero
    /// means a worker panicked or the decode task is blocked).
    pub in_flight_decode: i64,
    /// `incoming_decoded - delivered_to_subscriber - subscriber_channel_closed`
    /// — messages decoded but never handed off (drop signal).
    ///
    /// Includes full-channel drops for a lagging (kept) subscriber
    /// (`slow_subscriber_dropped`), so a non-zero value can mean a slow local
    /// consumer. Every term is per-message, so this cannot go negative:
    /// subscription lifecycle events land in `subscriber_task_ended` and are
    /// excluded here.
    pub decode_to_delivery_drops: i64,
}

impl PubSubStats {
    /// Take an atomic snapshot of every counter.
    pub fn snapshot(&self) -> PubSubStatsSnapshot {
        let publish_total = self.publish_total.load(Ordering::Relaxed);
        let publish_failed = self.publish_failed.load(Ordering::Relaxed);
        let incoming_total = self.incoming_total.load(Ordering::Relaxed);
        let incoming_decoded = self.incoming_decoded.load(Ordering::Relaxed);
        let incoming_decode_failed = self.incoming_decode_failed.load(Ordering::Relaxed);
        let incoming_sender_refused = self.incoming_sender_refused.load(Ordering::Relaxed);
        let incoming_withheld = self.incoming_withheld.load(Ordering::Relaxed);
        let delivered_to_subscriber = self.delivered_to_subscriber.load(Ordering::Relaxed);
        let slow_subscriber_dropped = self.slow_subscriber_dropped.load(Ordering::Relaxed);
        let subscriber_channel_closed = self.subscriber_channel_closed.load(Ordering::Relaxed);
        let subscriber_task_ended = self.subscriber_task_ended.load(Ordering::Relaxed);
        let publish_zero_fanout = self.publish_zero_fanout.load(Ordering::Relaxed);
        let in_flight_decode = incoming_total as i64
            - incoming_decoded as i64
            - incoming_decode_failed as i64
            - incoming_sender_refused as i64
            - incoming_withheld as i64;
        let decode_to_delivery_drops = incoming_decoded as i64
            - delivered_to_subscriber as i64
            - subscriber_channel_closed as i64;
        PubSubStatsSnapshot {
            publish_total,
            publish_failed,
            incoming_total,
            incoming_decoded,
            incoming_decode_failed,
            incoming_sender_refused,
            incoming_withheld,
            delivered_to_subscriber,
            slow_subscriber_dropped,
            subscriber_channel_closed,
            subscriber_task_ended,
            publish_zero_fanout,
            in_flight_decode,
            decode_to_delivery_drops,
        }
    }
}

/// Inbound frames and bytes per (topic class, PlumTree message kind),
/// counted off the already-decoded [`saorsa_gossip_pubsub::InspectedMessageHeader`] before any signature
/// work. Exposed as
/// `inbound_by_topic` on the `GET /diagnostics/gossip` snapshot.
///
/// Frames whose header does not decode are unclassifiable and are not
/// counted (PlumTree still rejects them and warns).
#[derive(Debug)]
pub struct InboundByTopicStats {
    slots: [InboundSlot; INBOUND_CLASS_NAMES.len() * INBOUND_KIND_NAMES.len()],
}

#[derive(Debug, Default)]
struct InboundSlot {
    frames: AtomicU64,
    bytes: AtomicU64,
}

const INBOUND_CLASS_NAMES: [&str; 5] = ["announce_blob", "caps", "dm_bus", "presence", "other"];

const INBOUND_KIND_NAMES: [&str; 12] = [
    "eager",
    "ihave",
    "iwant",
    "ping",
    "ack",
    "find",
    "presence",
    "anti_entropy",
    "shuffle",
    "prune",
    "graft",
    "idontwant",
];

static KNOWN_INBOUND_CLASSES: LazyLock<HashMap<TopicId, usize>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    let mut add = |name: &str, class: usize| {
        map.insert(TopicId::from_entity(name.as_bytes()), class);
    };
    add(crate::announce_blob::ANNOUNCE_BLOB_TOPIC, 0);
    for name in [
        crate::dm_capability::DM_CAPABILITY_TOPIC,
        crate::dm_capability::DM_CAPABILITY_TARGETED_REQUEST_TOPIC,
        crate::dm_capability::DM_CAPABILITY_TARGETED_RESPONSE_TOPIC,
        crate::dm_capability::DM_CAPABILITY_DIGEST_TOPIC,
    ] {
        add(name, 1);
    }
    add(crate::dm_inbox::DM_BUS_TOPIC, 2);
    add(crate::presence::GLOBAL_PRESENCE_TOPIC_NAME, 3);
    map
});

fn inbound_topic_class(topic: &TopicId) -> usize {
    KNOWN_INBOUND_CLASSES
        .get(topic)
        .copied()
        .unwrap_or(INBOUND_CLASS_NAMES.len() - 1)
}

fn inbound_kind_index(kind: MessageKind) -> usize {
    match kind {
        MessageKind::Eager => 0,
        MessageKind::IHave => 1,
        MessageKind::IWant => 2,
        MessageKind::Ping => 3,
        MessageKind::Ack => 4,
        MessageKind::Find => 5,
        MessageKind::Presence => 6,
        MessageKind::AntiEntropy => 7,
        MessageKind::Shuffle => 8,
        MessageKind::Prune => 9,
        MessageKind::Graft => 10,
        MessageKind::IDontWant => 11,
    }
}

/// Snapshot of [`InboundByTopicStats`] for JSON serialization.
///
/// Serializes as `{ class: { kind: { "frames": n, "bytes": n } } }`;
/// untouched class/kind pairs are omitted so a fresh daemon renders `{}`.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct InboundByTopicSnapshot(
    BTreeMap<&'static str, BTreeMap<&'static str, InboundKindCounters>>,
);

#[derive(Debug, Clone, Copy, serde::Serialize)]
struct InboundKindCounters {
    frames: u64,
    bytes: u64,
}

impl Default for InboundByTopicStats {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| InboundSlot::default()),
        }
    }
}

impl InboundByTopicStats {
    fn record(&self, inspected: &saorsa_gossip_pubsub::InspectedMessageHeader, frame_len: u64) {
        let slot = &self.slots[inbound_topic_class(&inspected.topic) * INBOUND_KIND_NAMES.len()
            + inbound_kind_index(inspected.kind)];
        slot.frames.fetch_add(1, Ordering::Relaxed);
        slot.bytes.fetch_add(frame_len, Ordering::Relaxed);
    }

    fn snapshot(&self) -> InboundByTopicSnapshot {
        let mut classes: BTreeMap<&'static str, BTreeMap<&'static str, InboundKindCounters>> =
            BTreeMap::new();
        for (index, slot) in self.slots.iter().enumerate() {
            let (frames, bytes) = (
                slot.frames.load(Ordering::Relaxed),
                slot.bytes.load(Ordering::Relaxed),
            );
            if frames == 0 && bytes == 0 {
                continue;
            }
            let class = INBOUND_CLASS_NAMES[index / INBOUND_KIND_NAMES.len()];
            let kind = INBOUND_KIND_NAMES[index % INBOUND_KIND_NAMES.len()];
            classes
                .entry(class)
                .or_default()
                .insert(kind, InboundKindCounters { frames, bytes });
        }
        InboundByTopicSnapshot(classes)
    }
}

/// Inbound SG hop-local control frames: Wave 2 unsigned control batches
/// and key-cache control frames. `inbound_by_topic` excludes them because
/// they carry no application topic. Exposed as `inbound_hop_local_control`
/// on the `GET /diagnostics/gossip` snapshot.
#[derive(Debug, Default)]
pub struct HopLocalControlStats {
    frames: AtomicU64,
    bytes: AtomicU64,
}

/// Snapshot of [`HopLocalControlStats`] for JSON serialization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct HopLocalControlSnapshot {
    /// Hop-local control frames received whose header decoded.
    pub frames: u64,
    /// Wire bytes of those frames.
    pub bytes: u64,
}

impl HopLocalControlStats {
    fn record(&self, frame_len: u64) {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.bytes.fetch_add(frame_len, Ordering::Relaxed);
    }

    fn snapshot(&self) -> HopLocalControlSnapshot {
        HopLocalControlSnapshot {
            frames: self.frames.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }
}

#[must_use]
pub(crate) fn observe_zero_fanout_publish(
    stats: &PubSubStats,
    last_warn_by_group: &mut HashMap<String, Instant>,
    group_id: &str,
    fan_out: u32,
    peer_count: usize,
    now: Instant,
    window: Duration,
) -> bool {
    if fan_out != 0 {
        return false;
    }
    stats.publish_zero_fanout.fetch_add(1, Ordering::Relaxed);
    if peer_count == 0 {
        return false;
    }
    should_emit_zero_fanout_warn(last_warn_by_group, group_id, now, window)
}

#[must_use]
pub(crate) fn should_emit_zero_fanout_warn(
    last_warn_by_group: &mut HashMap<String, Instant>,
    group_id: &str,
    now: Instant,
    window: Duration,
) -> bool {
    if let Some(prev) = last_warn_by_group.get(group_id) {
        if now.duration_since(*prev) < window {
            return false;
        }
    }
    last_warn_by_group.insert(group_id.to_string(), now);
    true
}

const MSG_V2_PREFIX: &[u8] = b"x0x-msg-v2";

const VERSION_V2: u8 = 0x02;

const VERSION_V3: u8 = 0x03;

const MSG_V3_PREFIX: &[u8] = b"x0x-msg-v3";
const MAX_V3_ENVELOPE_BYTES: usize = 1024 * 1024;

pub(crate) fn max_signed_v3_payload_bytes(topic: &str) -> Option<usize> {
    let header = 1usize
        .checked_add(32)?
        .checked_add(2 + ML_DSA_65_PUBKEY_LEN)?
        .checked_add(2 + ML_DSA_65_SIG_LEN)?
        .checked_add(2 + topic.len())?;
    MAX_V3_ENVELOPE_BYTES.checked_sub(header)
}
const ML_DSA_65_PUBKEY_LEN: usize = 1952;
const ML_DSA_65_SIG_LEN: usize = 3309;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedVersion {
    V2,
    V3,
}

impl SignedVersion {
    fn byte(self) -> u8 {
        match self {
            Self::V2 => VERSION_V2,
            Self::V3 => VERSION_V3,
        }
    }

    fn signing_payload(
        self,
        author: &[u8; 32],
        topic: &[u8],
        payload: &[u8],
    ) -> NetworkResult<Vec<u8>> {
        match self {
            Self::V2 => Ok(build_signing_payload(author, topic, payload)),
            Self::V3 => {
                let len = u16::try_from(topic.len())
                    .map_err(|_| NetworkError::SerializationError("Topic too long".to_string()))?;
                let mut signed =
                    Vec::with_capacity(MSG_V3_PREFIX.len() + 32 + 2 + topic.len() + payload.len());
                signed.extend_from_slice(MSG_V3_PREFIX);
                signed.extend_from_slice(author);
                signed.extend_from_slice(&len.to_be_bytes());
                signed.extend_from_slice(topic);
                signed.extend_from_slice(payload);
                Ok(signed)
            }
        }
    }
}

/// Signing context for message authentication.
///
/// Holds the agent identity and key material needed to sign outgoing
/// pub/sub messages. Created from an [`crate::identity::AgentKeypair`]
/// and shared via `Arc` across the pub/sub manager.
pub struct SigningContext {
    /// The agent's 32-byte identifier.
    pub agent_id: AgentId,
    /// The agent's ML-DSA-65 public key bytes (for embedding in messages).
    pub public_key_bytes: Vec<u8>,
    secret_key_bytes: Vec<u8>,
}

impl std::fmt::Debug for SigningContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningContext")
            .field("agent_id", &self.agent_id)
            .field("public_key_bytes_len", &self.public_key_bytes.len())
            .field("secret_key", &"<REDACTED>")
            .finish()
    }
}

impl SigningContext {
    /// Create a signing context from an agent keypair.
    pub fn from_keypair(kp: &crate::identity::AgentKeypair) -> Self {
        let (pub_bytes, sec_bytes) = kp.to_bytes();
        Self {
            agent_id: kp.agent_id(),
            public_key_bytes: pub_bytes,
            secret_key_bytes: sec_bytes,
        }
    }

    /// Sign a message using the agent's ML-DSA-65 secret key.
    pub fn sign(&self, message: &[u8]) -> NetworkResult<Vec<u8>> {
        let secret_key =
            ant_quic::MlDsaSecretKey::from_bytes(&self.secret_key_bytes).map_err(|e| {
                NetworkError::SerializationError(format!("invalid secret key: {:?}", e))
            })?;
        let signature =
            ant_quic::crypto::raw_public_keys::pqc::sign_with_ml_dsa(&secret_key, message)
                .map_err(|e| {
                    NetworkError::SerializationError(format!("signing failed: {:?}", e))
                })?;
        Ok(signature.as_bytes().to_vec())
    }
}

/// Message published to the pub/sub system.
///
/// Messages may be signed (v2 or v3) or unsigned (v1 legacy). The `sender` and
/// `verified` fields indicate the authentication state. A subscription only
/// yields gossip messages with a `sender` whose signature verified.
///
/// The gossip transport id is not a field of this struct. Subscription
/// delivery carries it beside the message so it stays distinct from this
/// envelope, from `HistoryRecord.msg_id`, and from the ADR 0029 application id.
#[derive(Debug, Clone)]
pub struct PubSubMessage {
    /// The topic this message was published on.
    pub topic: String,
    /// The message payload.
    pub payload: Bytes,
    /// Sender's AgentId (`None` for unsigned legacy v1 messages).
    pub sender: Option<AgentId>,
    /// Sender's ML-DSA-65 public key bytes (included in signed messages).
    pub sender_public_key: Option<Vec<u8>>,
    /// Whether the ML-DSA-65 signature was verified.
    pub verified: bool,
    /// Trust level from the local contact store (populated during incoming handling).
    pub trust_level: Option<TrustLevel>,
    /// The raw V2 or V3 wire envelope bytes for signed messages (`None` for v1).
    ///
    /// ADR 0028: an authority relays the requester-authored predecessor
    /// envelope unchanged to active witnesses. The relay is a courier, not an
    /// author — these bytes carry the requester's ML-DSA-65 signature and
    /// must be forwarded verbatim, never reconstructed from decoded fields.
    pub raw_envelope: Option<Bytes>,
}

/// Outcome of attempting terminal-only local delivery to subscribers of one topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalLocalDelivery {
    /// Delivered to `n` (`n > 0`) live local subscriber channels.
    Delivered(usize),
    /// Topic has no active local subscriber (or all subscribers were closed/full).
    NoSubscribers,
    /// Sender was revoked or blocked by local trust/revocation policy.
    Refused,
    /// Delivery withheld because the authoritative revocation set requires
    /// resync and this topic is not a revocation recovery topic.
    WithheldResync,
}

use crate::network::upload_cap::{strip_pubsub_priority_hint, SG_KEY_CACHE_V3_MARKER};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TransportMsgId(pub(crate) [u8; 32]);

impl TransportMsgId {
    #[cfg(test)]
    pub(crate) fn as_bytes(self) -> [u8; 32] {
        self.0
    }

    pub(crate) fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct PubSubNotification {
    pub message: PubSubMessage,
    pub transport_msg_id: Option<TransportMsgId>,
}

impl PubSubNotification {
    fn bare(message: PubSubMessage) -> Self {
        Self {
            message,
            transport_msg_id: None,
        }
    }

    pub(crate) fn with_transport_id(
        message: PubSubMessage,
        transport_msg_id: Option<TransportMsgId>,
    ) -> Self {
        Self {
            message,
            transport_msg_id,
        }
    }
}

struct StampedDelivery {
    encoded_payload: Bytes,
    transport_msg_id: Option<TransportMsgId>,
}

/// Header id of a frame PlumTree has just delivered to a local subscriber.
///
/// PlumTree verified the signature before that delivery, including the
/// duplicate drop that happens before verification. This read does not hash
/// the payload and does not verify again. v1 and key-cache v3 frames yield
/// no id.
fn transport_id_from_admitted_frame(frame: &[u8]) -> Option<TransportMsgId> {
    let frame = strip_pubsub_priority_hint(frame)?;
    if frame.starts_with(SG_KEY_CACHE_V3_MARKER) {
        return None;
    }
    let message: saorsa_gossip_pubsub::GossipMessage = postcard::from_bytes(frame).ok()?;
    if message.header.version != 2 || message.header.kind != MessageKind::Eager {
        return None;
    }
    Some(TransportMsgId(message.header.msg_id))
}

fn lock_std<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn live_slot(deliveries: &TopicDeliveryMap, topic_id: TopicId) -> Option<Arc<TopicDelivery>> {
    let slot = lock_std(deliveries).get(&topic_id).cloned()?;
    slot.alive.load(Ordering::Acquire).then_some(slot)
}

struct LiveSender {
    id: u64,
    tx: mpsc::Sender<PubSubNotification>,
    skip_buffered: bool,
    admitted: Arc<AtomicBool>,
    admit_notify: Arc<tokio::sync::Notify>,
}

struct SenderAdmission {
    admitted: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl SenderAdmission {
    async fn wait(&self) {
        loop {
            if self.admitted.load(Ordering::Acquire) {
                return;
            }
            self.notify.notified().await;
        }
    }
}

struct TopicDelivery {
    senders: Mutex<Vec<LiveSender>>,
    next_sender_id: AtomicU64,
    changed: tokio::sync::Notify,
    ready: tokio::sync::watch::Sender<bool>,
    alive: AtomicBool,
    #[cfg(test)]
    forwarder_stopped: AtomicBool,
    stats: Arc<PubSubStats>,
    drain: Mutex<()>,
    plumtree_rx: Mutex<Option<mpsc::UnboundedReceiver<(PeerId, Bytes)>>>,
    stamped_tx: mpsc::UnboundedSender<StampedDelivery>,
    stamped_rx: Mutex<Option<mpsc::UnboundedReceiver<StampedDelivery>>>,
}

impl TopicDelivery {
    fn new(stats: Arc<PubSubStats>) -> Arc<Self> {
        let (ready, _) = tokio::sync::watch::channel(false);
        let (stamped_tx, stamped_rx) = mpsc::unbounded_channel();
        Arc::new(Self {
            senders: Mutex::new(Vec::new()),
            next_sender_id: AtomicU64::new(1),
            changed: tokio::sync::Notify::new(),
            ready,
            alive: AtomicBool::new(true),
            #[cfg(test)]
            forwarder_stopped: AtomicBool::new(false),
            stats,
            drain: Mutex::new(()),
            plumtree_rx: Mutex::new(None),
            stamped_tx,
            stamped_rx: Mutex::new(Some(stamped_rx)),
        })
    }

    fn install_plumtree_rx(&self, rx: mpsc::UnboundedReceiver<(PeerId, Bytes)>) {
        *lock_std(&self.plumtree_rx) = Some(rx);
    }

    fn plumtree_rx_installed(&self) -> bool {
        lock_std(&self.plumtree_rx).is_some()
    }

    fn take_stamped_rx(&self) -> Option<mpsc::UnboundedReceiver<StampedDelivery>> {
        lock_std(&self.stamped_rx).take()
    }

    fn enqueue_stamped(&self, encoded_payload: Bytes, transport_msg_id: Option<TransportMsgId>) {
        let _ = self.stamped_tx.send(StampedDelivery {
            encoded_payload,
            transport_msg_id,
        });
    }

    fn pump_unstamped(&self) {
        for encoded_payload in self.drain_admitted() {
            self.enqueue_stamped(encoded_payload, None);
        }
    }

    fn drain_admitted(&self) -> Vec<Bytes> {
        let mut rx = lock_std(&self.plumtree_rx);
        let Some(rx) = rx.as_mut() else {
            return Vec::new();
        };
        let mut produced = Vec::new();
        while let Ok((_peer, encoded_payload)) = rx.try_recv() {
            produced.push(encoded_payload);
        }
        produced
    }

    fn insert(
        self: &Arc<Self>,
        tx: mpsc::Sender<PubSubNotification>,
        skip_buffered: bool,
    ) -> (u64, SenderAdmission) {
        let id = self.next_sender_id.fetch_add(1, Ordering::Relaxed);
        let admitted = Arc::new(AtomicBool::new(!skip_buffered));
        let admit_notify = Arc::new(tokio::sync::Notify::new());
        let admission = SenderAdmission {
            admitted: Arc::clone(&admitted),
            notify: Arc::clone(&admit_notify),
        };
        lock_std(&self.senders).push(LiveSender {
            id,
            tx,
            skip_buffered,
            admitted,
            admit_notify,
        });
        self.changed.notify_one();
        (id, admission)
    }

    fn detach_sender(&self, id: u64) {
        let mut senders = lock_std(&self.senders);
        let before = senders.len();
        senders.retain(|sender| sender.id != id);
        if senders.len() == before {
            return;
        }
        drop(senders);
        self.stats
            .subscriber_task_ended
            .fetch_add(1, Ordering::Relaxed);
        self.changed.notify_one();
    }

    fn mark_ready(&self) {
        // `send` drops the value when no receiver exists yet.
        self.ready.send_replace(true);
    }
}

type TopicDeliveryMap = Mutex<HashMap<TopicId, Arc<TopicDelivery>>>;

struct ClaimedDelivery {
    slot: Arc<TopicDelivery>,
    sender_id: u64,
    own: bool,
    admission: SenderAdmission,
}

struct OwnerSetup {
    deliveries: Arc<TopicDeliveryMap>,
    topic_id: TopicId,
    slot: Arc<TopicDelivery>,
    sender_id: u64,
    started: bool,
    plumtree: Arc<PlumtreePubSub<PubSubTransport>>,
    contacts: Arc<std::sync::OnceLock<Arc<RwLock<ContactStore>>>>,
    revocation_set: Arc<std::sync::OnceLock<Arc<RwLock<crate::revocation::RevocationSet>>>>,
    group_identity: Arc<std::sync::OnceLock<GroupIdentityContext>>,
    stats: Arc<PubSubStats>,
    sub_topic: String,
    local_agent: Option<AgentId>,
    leaf_push_dedupe: Arc<Mutex<crate::leaf_protocol::LeafPushDedupeCache>>,
}

impl Drop for OwnerSetup {
    fn drop(&mut self) {
        if self.started {
            return;
        }
        self.slot.detach_sender(self.sender_id);
        let others_remain = !lock_std(&self.slot.senders).is_empty();
        if !others_remain {
            force_close_topic_delivery(&self.deliveries, self.topic_id);
            self.slot.mark_ready();
            return;
        }
        let slot = Arc::clone(&self.slot);
        let deliveries = Arc::clone(&self.deliveries);
        let topic_id = self.topic_id;
        let plumtree = Arc::clone(&self.plumtree);
        let contacts = Arc::clone(&self.contacts);
        let revocation_set = Arc::clone(&self.revocation_set);
        let group_identity = Arc::clone(&self.group_identity);
        let stats = Arc::clone(&self.stats);
        let sub_topic = self.sub_topic.clone();
        let local_agent = self.local_agent;
        let leaf_push_dedupe = Arc::clone(&self.leaf_push_dedupe);
        tokio::spawn(async move {
            if !slot.plumtree_rx_installed() {
                let plumtree_rx = plumtree.subscribe_ready(topic_id).await;
                slot.install_plumtree_rx(plumtree_rx);
                let _drain = lock_std(&slot.drain);
                slot.pump_unstamped();
            }
            let Some(stamped_rx) = slot.take_stamped_rx() else {
                slot.mark_ready();
                return;
            };
            slot.mark_ready();
            run_delivery_forwarder(
                slot,
                deliveries,
                topic_id,
                stats,
                contacts,
                revocation_set,
                group_identity,
                sub_topic,
                local_agent,
                leaf_push_dedupe,
                stamped_rx,
            )
            .await;
        });
    }
}

#[cfg(test)]
struct ForwarderDone(Arc<TopicDelivery>);

#[cfg(test)]
impl Drop for ForwarderDone {
    fn drop(&mut self) {
        self.0.forwarder_stopped.store(true, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_delivery_forwarder(
    slot: Arc<TopicDelivery>,
    deliveries: Arc<TopicDeliveryMap>,
    topic_id: TopicId,
    stats: Arc<PubSubStats>,
    contacts: Arc<std::sync::OnceLock<Arc<RwLock<ContactStore>>>>,
    revocation_set: Arc<std::sync::OnceLock<Arc<RwLock<crate::revocation::RevocationSet>>>>,
    group_identity: Arc<std::sync::OnceLock<GroupIdentityContext>>,
    sub_topic: String,
    local_agent: Option<AgentId>,
    leaf_push_dedupe: Arc<Mutex<crate::leaf_protocol::LeafPushDedupeCache>>,
    mut stamped_rx: mpsc::UnboundedReceiver<StampedDelivery>,
) {
    #[cfg(test)]
    let _forwarder_done = ForwarderDone(Arc::clone(&slot));
    let env = ForwardEnv {
        stats: &stats,
        contacts: &contacts,
        revocation_set: &revocation_set,
        group_identity: &group_identity,
        sub_topic: &sub_topic,
        local_agent,
        leaf_push_dedupe: &leaf_push_dedupe,
    };
    loop {
        if !slot.alive.load(Ordering::Acquire) {
            return;
        }
        tokio::select! {
            biased;
            _ = slot.changed.notified() => {
                if !slot.alive.load(Ordering::Acquire) {
                    return;
                }
                loop {
                    match stamped_rx.try_recv() {
                        Ok(stamped) => {
                            forward_plumtree_payload(
                                &slot,
                                &env,
                                stamped.encoded_payload,
                                stamped.transport_msg_id,
                            )
                            .await;
                        }
                        Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
                        Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                            force_close_topic_delivery(&deliveries, topic_id);
                            return;
                        }
                    }
                }
                admit_buffered_joiners(&slot);
                if !slot.alive.load(Ordering::Acquire)
                    || shutdown_delivery_if_idle(&deliveries, topic_id, &slot)
                {
                    tracing::debug!(
                        topic = %sub_topic,
                        "[4/6 pubsub] subscriber receiver dropped — ending forwarding task"
                    );
                    return;
                }
            }
            received = stamped_rx.recv() => {
                let Some(stamped) = received else {
                    force_close_topic_delivery(&deliveries, topic_id);
                    return;
                };
                forward_plumtree_payload(
                    &slot,
                    &env,
                    stamped.encoded_payload,
                    stamped.transport_msg_id,
                )
                .await;
                if !slot.alive.load(Ordering::Acquire)
                    || shutdown_delivery_if_idle(&deliveries, topic_id, &slot)
                {
                    return;
                }
            }
        }
    }
}

fn force_close_topic_delivery(deliveries: &TopicDeliveryMap, topic_id: TopicId) {
    let slot = {
        let mut map = lock_std(deliveries);
        let Some(slot) = map.remove(&topic_id) else {
            return;
        };
        slot.alive.store(false, Ordering::Release);
        slot.changed.notify_one();
        slot
    };
    let senders = std::mem::take(&mut *lock_std(&slot.senders));
    for sender in &senders {
        sender.admitted.store(true, Ordering::Release);
        sender.admit_notify.notify_one();
    }
    drop(senders);
}

fn admit_buffered_joiners(slot: &TopicDelivery) {
    let mut senders = lock_std(&slot.senders);
    for sender in senders.iter_mut() {
        if !sender.skip_buffered {
            continue;
        }
        sender.skip_buffered = false;
        sender.admitted.store(true, Ordering::Release);
        sender.admit_notify.notify_one();
    }
}

fn established_recipient_ids(slot: &TopicDelivery) -> Vec<u64> {
    lock_std(&slot.senders)
        .iter()
        .filter(|sender| !sender.skip_buffered)
        .map(|sender| sender.id)
        .collect()
}

fn shutdown_delivery_if_idle(
    deliveries: &TopicDeliveryMap,
    topic_id: TopicId,
    slot: &Arc<TopicDelivery>,
) -> bool {
    let mut map = lock_std(deliveries);
    let mut senders = lock_std(&slot.senders);
    senders.retain(|sender| !sender.tx.is_closed());
    if !senders.is_empty() {
        return false;
    }
    slot.alive.store(false, Ordering::Release);
    if map
        .get(&topic_id)
        .is_some_and(|current| Arc::ptr_eq(current, slot))
    {
        map.remove(&topic_id);
    }
    true
}

fn count_undecoded_deliveries(stats: &PubSubStats, sub_topic: &str, waiting: u64) {
    if waiting == 0 {
        return;
    }
    stats.incoming_total.fetch_add(waiting, Ordering::Relaxed);
    stats
        .incoming_decode_failed
        .fetch_add(waiting, Ordering::Relaxed);
    tracing::warn!(
        topic = %sub_topic,
        "[4/6 pubsub] decode_for_delivery returned None, skipping"
    );
}

struct ForwardEnv<'a> {
    stats: &'a PubSubStats,
    contacts: &'a std::sync::OnceLock<Arc<RwLock<ContactStore>>>,
    revocation_set: &'a std::sync::OnceLock<Arc<RwLock<crate::revocation::RevocationSet>>>,
    group_identity: &'a std::sync::OnceLock<GroupIdentityContext>,
    sub_topic: &'a str,
    local_agent: Option<AgentId>,
    leaf_push_dedupe: &'a Mutex<crate::leaf_protocol::LeafPushDedupeCache>,
}

async fn forward_plumtree_payload(
    slot: &TopicDelivery,
    env: &ForwardEnv<'_>,
    encoded_payload: Bytes,
    transport_msg_id: Option<TransportMsgId>,
) {
    let recipients = established_recipient_ids(slot);
    tracing::debug!(
        topic = %env.sub_topic,
        payload_len = encoded_payload.len(),
        "[4/6 pubsub] received from PlumTree, decoding"
    );
    let installed = env.revocation_set.get();
    let identity = env.group_identity.get();
    let from_builder = identity.map(|ctx| &ctx.revoked);
    let revocation = installed.or(from_builder);
    match decode_for_delivery(encoded_payload, env.contacts.get(), revocation).await {
        DeliveryVerdict::Delivered(message) => {
            if let Some(raw) = &message.raw_envelope {
                let digest = *blake3::hash(raw).as_bytes();
                let already_via_push = env
                    .leaf_push_dedupe
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .mark_plumtree_delivered(digest, Instant::now());
                if already_via_push {
                    return;
                }
            }
            if let Some(set) = revocation {
                crate::revocation::arm_incoming_revocation_snapshot(
                    set,
                    &message.topic,
                    &message.payload,
                    message.sender.as_ref(),
                    env.local_agent.as_ref(),
                )
                .await;
            }
            let notification = PubSubNotification::with_transport_id(message, transport_msg_id);
            deliver_copied_notification(slot, env.stats, env.sub_topic, &notification, &recipients);
        }
        DeliveryVerdict::Rejected => {
            count_undecoded_deliveries(env.stats, env.sub_topic, recipients.len() as u64);
        }
        DeliveryVerdict::Refused(sender) => {
            count_refused_deliveries(env.stats, env.sub_topic, &sender, recipients.len() as u64);
        }
        DeliveryVerdict::Withheld => {
            count_withheld_deliveries(env.stats, env.sub_topic, recipients.len() as u64);
        }
    }
}

fn count_withheld_deliveries(stats: &PubSubStats, sub_topic: &str, waiting: u64) {
    if waiting == 0 {
        return;
    }
    stats.incoming_total.fetch_add(waiting, Ordering::Relaxed);
    stats
        .incoming_withheld
        .fetch_add(waiting, Ordering::Relaxed);
    tracing::debug!(
        topic = %sub_topic,
        "[4/6 pubsub] payload dropped during revocation resync"
    );
}

fn count_refused_deliveries(stats: &PubSubStats, sub_topic: &str, sender: &AgentId, waiting: u64) {
    if waiting == 0 {
        return;
    }
    stats.incoming_total.fetch_add(waiting, Ordering::Relaxed);
    stats
        .incoming_sender_refused
        .fetch_add(waiting, Ordering::Relaxed);
    #[cfg(test)]
    if let Ok(mut refused) = stats.refused_senders.lock() {
        refused.push((sub_topic.to_string(), *sender));
    }
    if sender_refusal_log_due(&stats.sender_refusal_logged_at_ms) {
        tracing::debug!(
            topic = %sub_topic,
            %sender,
            "dropping a pubsub payload from a revoked or blocked sender"
        );
    }
}

fn deliver_copied_notification(
    slot: &TopicDelivery,
    stats: &PubSubStats,
    sub_topic: &str,
    notification: &PubSubNotification,
    recipients: &[u64],
) -> usize {
    let mut senders = lock_std(&slot.senders);
    let mut index = 0;
    let mut delivered = 0usize;
    while index < senders.len() {
        if !recipients.contains(&senders[index].id) {
            index += 1;
            continue;
        }
        stats.incoming_total.fetch_add(1, Ordering::Relaxed);
        stats.incoming_decoded.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            topic = %sub_topic,
            msg_topic = %notification.message.topic,
            "[4/6 pubsub] decoded, forwarding to subscriber channel"
        );
        match senders[index].tx.try_send(notification.clone()) {
            Ok(()) => {
                stats
                    .delivered_to_subscriber
                    .fetch_add(1, Ordering::Relaxed);
                crate::gossip::per_kind::per_kind_counters().record_delivered(MessageKind::Eager);
                delivered += 1;
                index += 1;
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let dropped = stats
                    .slow_subscriber_dropped
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                if sender_refusal_log_due(&stats.slow_subscriber_logged_at_ms) {
                    tracing::warn!(
                        topic = %sub_topic,
                        slow_subscriber_dropped = dropped,
                        "[4/6 pubsub] subscriber channel full — dropping message, keeping subscriber"
                    );
                }
                index += 1;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                stats
                    .subscriber_channel_closed
                    .fetch_add(1, Ordering::Relaxed);
                tracing::info!(topic = %sub_topic, "[4/6 pubsub] subscriber channel closed");
                senders.remove(index);
            }
        }
    }
    delivered
}

/// Subscription to a topic.
///
/// Receives messages published to its topic through a channel receiver.
/// The subscription is canceled when dropped, automatically decrementing
/// topic subscriber counts in the PubSubManager.
pub struct Subscription {
    topic: String,
    topic_id: Option<TopicId>,
    receiver: mpsc::Receiver<PubSubNotification>,
    topic_ref_counts: Arc<RwLock<HashMap<String, TopicSubscriptionCount>>>,
    generation: u64,
    topic_id_by_name: Arc<std::sync::RwLock<HashMap<String, TopicId>>>,
    subscribed_topic_ids: Arc<std::sync::RwLock<HashSet<TopicId>>>,
    publisher_topics: Arc<super::participation::PublisherTopics>,
    group_topic_by_id: Arc<RwLock<HashMap<TopicId, GroupTopicBinding>>>,
    plumtree: Arc<PlumtreePubSub<PubSubTransport>>,
    group_preference_apply_locks: Arc<GroupTopicApplyLocks>,
    topic_deliveries: Arc<TopicDeliveryMap>,
    local_topics: Arc<RwLock<HashMap<String, Vec<mpsc::Sender<PubSubNotification>>>>>,
    topic_delivery: Option<Arc<TopicDelivery>>,
    sender_id: u64,
    released: bool,
    #[cfg(test)]
    drop_completed: Arc<AtomicU64>,
}

#[derive(Clone, Copy)]
struct TopicSubscriptionCount {
    count: usize,
    generation: u64,
}

struct GroupTopicApplyLocks {
    roster_update: tokio::sync::Mutex<()>,
    names: [tokio::sync::Mutex<()>; 64],
    shards: [tokio::sync::Mutex<()>; 64],
}

impl GroupTopicApplyLocks {
    fn new() -> Self {
        Self {
            roster_update: tokio::sync::Mutex::new(()),
            names: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
            shards: std::array::from_fn(|_| tokio::sync::Mutex::new(())),
        }
    }

    fn name_shard(&self, name: &str) -> &tokio::sync::Mutex<()> {
        let rank = blake3::hash(name.as_bytes());
        &self.names[usize::from(rank.as_bytes()[0]) % self.names.len()]
    }

    fn shard(&self, topic: TopicId) -> &tokio::sync::Mutex<()> {
        &self.shards[usize::from(topic.as_bytes()[0]) % self.shards.len()]
    }
}

impl Subscription {
    /// Detach this subscription and immediately free PlumTree state if no
    /// other local subscriber remains on the topic.
    pub(crate) async fn close_and_unsubscribe(mut self) {
        if let Some(slot) = self.topic_delivery.take() {
            slot.detach_sender(self.sender_id);
        }
        let _name_guard = self
            .group_preference_apply_locks
            .name_shard(&self.topic)
            .lock()
            .await;
        let _apply_guard = if let Some(topic_id) = self.topic_id {
            Some(
                self.group_preference_apply_locks
                    .shard(topic_id)
                    .lock()
                    .await,
            )
        } else {
            None
        };
        let mut counts = self.topic_ref_counts.write().await;
        let mut clear_preference = None;
        let mut removed_last = false;
        let mut should_remove_last = false;
        if let Some(state) = counts.get_mut(&self.topic) {
            if state.generation == self.generation {
                if state.count > 1 {
                    state.count -= 1;
                    self.released = true;
                } else {
                    should_remove_last = true;
                }
            } else {
                self.released = true;
            }
        } else {
            self.released = true;
        }
        if should_remove_last {
            let mut group_topics = if self.topic_id.is_some() {
                Some(self.group_topic_by_id.write().await)
            } else {
                None
            };
            removed_last = true;
            counts.remove(&self.topic);
            self.topic_id_by_name
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.topic);
            if let Some(topic_id) = self.topic_id {
                self.publisher_topics
                    .note_unsubscribed(topic_id, Instant::now());
                self.subscribed_topic_ids
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&topic_id);
                if group_topics
                    .as_mut()
                    .is_some_and(|g| g.remove(&topic_id).is_some())
                {
                    clear_preference = Some(topic_id);
                }
            }
            self.released = true;
        }
        drop(counts);
        if removed_last {
            if is_local_topic(&self.topic) {
                self.local_topics.write().await.remove(&self.topic);
            }
            if let Some(topic_id) = self.topic_id {
                force_close_topic_delivery(&self.topic_deliveries, topic_id);
            }
            if let Some(topic_id) = clear_preference {
                self.plumtree
                    .set_topic_preferred_eager_set(topic_id, &[])
                    .await;
            }
            if let Some(topic_id) = self.topic_id {
                if let Err(e) = self.plumtree.unsubscribe(topic_id).await {
                    tracing::debug!(
                        "PlumTree unsubscribe failed for topic '{}': {e}",
                        self.topic
                    );
                }
            }
        }
        #[cfg(test)]
        self.drop_completed.fetch_add(1, Ordering::Relaxed);
    }

    /// Get the topic for this subscription.
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Receive the next message on this subscription.
    ///
    /// # Returns
    ///
    /// The next message, or `None` if the subscription has been canceled.
    pub async fn recv(&mut self) -> Option<PubSubMessage> {
        self.recv_notification().await.map(|note| note.message)
    }

    pub(crate) async fn recv_notification(&mut self) -> Option<PubSubNotification> {
        self.receiver.recv().await
    }

    pub(crate) async fn recv_from_either(&mut self, other: &mut Self) -> Option<PubSubMessage> {
        recv_from_either(&mut self.receiver, &mut other.receiver)
            .await
            .map(|note| note.message)
    }
}

async fn recv_from_either<T>(
    first: &mut mpsc::Receiver<T>,
    second: &mut mpsc::Receiver<T>,
) -> Option<T> {
    tokio::select! {
        Some(message) = first.recv() => Some(message),
        Some(message) = second.recv() => Some(message),
        else => None,
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        if let Some(slot) = self.topic_delivery.take() {
            slot.detach_sender(self.sender_id);
        }
        let topic = self.topic.clone();
        let topic_id = self.topic_id;
        let generation = self.generation;
        let topic_ref_counts = self.topic_ref_counts.clone();
        let topic_id_by_name = self.topic_id_by_name.clone();
        let subscribed_topic_ids = self.subscribed_topic_ids.clone();
        let publisher_topics = self.publisher_topics.clone();
        let group_topic_by_id = self.group_topic_by_id.clone();
        let plumtree = self.plumtree.clone();
        let group_preference_apply_locks = self.group_preference_apply_locks.clone();
        #[cfg(test)]
        let drop_completed = self.drop_completed.clone();

        tokio::spawn(async move {
            let _name_guard = group_preference_apply_locks.name_shard(&topic).lock().await;
            let _apply_guard = if let Some(topic_id) = topic_id {
                Some(group_preference_apply_locks.shard(topic_id).lock().await)
            } else {
                None
            };
            let mut counts = topic_ref_counts.write().await;
            let mut clear_preference = None;
            if let Some(state) = counts.get_mut(&topic) {
                if state.generation != generation {
                    #[cfg(test)]
                    drop_completed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if state.count > 1 {
                    state.count -= 1;
                } else {
                    counts.remove(&topic);
                    topic_id_by_name
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&topic);
                    if let Some(topic_id) = topic_id {
                        publisher_topics.note_unsubscribed(topic_id, Instant::now());
                        subscribed_topic_ids
                            .write()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&topic_id);
                        if group_topic_by_id.write().await.remove(&topic_id).is_some() {
                            clear_preference = Some(topic_id);
                        }
                    }
                }
            }
            drop(counts);
            if let Some(topic_id) = clear_preference {
                plumtree.set_topic_preferred_eager_set(topic_id, &[]).await;
            }
            #[cfg(test)]
            drop_completed.fetch_add(1, Ordering::Relaxed);
        });
    }
}

#[derive(Clone, PartialEq, Eq)]
struct GroupEagerRoster {
    metadata_topic: String,
    active_agents: Vec<AgentId>,
}

#[cfg(test)]
pub(crate) struct GroupRostersWriteGuard<'a>(
    #[allow(dead_code)] tokio::sync::RwLockWriteGuard<'a, HashMap<String, GroupEagerRoster>>,
);

#[derive(Clone)]
struct GroupTopicBinding {
    name: String,
    active_agents: Vec<AgentId>,
}

const MAX_PINNED_MACHINES_PER_AGENT: usize = 8;

/// The last roster feed and the machines resolved for its members.
#[derive(Default)]
struct GroupDeliveryFeed {
    rosters: Vec<GroupGossipRoster>,
    pins: HashMap<AgentId, PinnedMachines>,
}

/// Machines stay pinned after the binding cache evicts them, so that eviction
/// cannot cut a member off.
#[derive(Clone, Default)]
struct PinnedMachines {
    verified: Vec<MachineId>,
    /// Used only until a live binding is seen.
    evidence: Option<MachineId>,
}

struct GroupIdentityContext {
    bindings: crate::dm_inbox::AuthenticatedMachineBindings,
    revoked: Arc<RwLock<crate::revocation::RevocationSet>>,
    moves: Arc<RwLock<crate::key_move::MoveState>>,
}

/// Window (seconds) during which an already-known gossip neighbour
/// reconnecting does not trigger a fresh re-announce.
pub(crate) const KNOWN_NEIGHBOUR_WINDOW_SECS: u64 = 600;
const MAX_KNOWN_NEIGHBOUR_HISTORY: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NeighbourChange {
    None,
    ReturningNeighbour,
    NewNeighbour,
}

#[derive(Debug, Default)]
pub(crate) struct GossipNeighbourSignal {
    notify: tokio::sync::Notify,
    has_new_neighbour: AtomicBool,
}

impl GossipNeighbourSignal {
    pub(crate) fn notify(&self, change: NeighbourChange) {
        if change == NeighbourChange::None {
            return;
        }
        if change == NeighbourChange::NewNeighbour {
            self.has_new_neighbour.store(true, Ordering::Release);
        }
        self.notify.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn notify_one(&self) {
        self.notify(NeighbourChange::ReturningNeighbour);
    }

    pub(crate) async fn notified(&self) -> NeighbourChange {
        self.notify.notified().await;
        if self.has_new_neighbour.swap(false, Ordering::AcqRel) {
            NeighbourChange::NewNeighbour
        } else {
            NeighbourChange::ReturningNeighbour
        }
    }
}

#[derive(Debug)]
pub(crate) struct GossipNeighbourTracker {
    known_window: Duration,
    active: HashSet<PeerId>,
    recently_seen: HashMap<PeerId, Instant>,
    known_history: HashSet<PeerId>,
    known_history_order: VecDeque<PeerId>,
}

impl Default for GossipNeighbourTracker {
    fn default() -> Self {
        Self::new(Duration::from_secs(KNOWN_NEIGHBOUR_WINDOW_SECS))
    }
}

impl GossipNeighbourTracker {
    pub(crate) fn new(known_window: Duration) -> Self {
        Self {
            known_window,
            active: HashSet::new(),
            recently_seen: HashMap::new(),
            known_history: HashSet::new(),
            known_history_order: VecDeque::new(),
        }
    }

    fn record_history(&mut self, peer: PeerId) {
        if self.known_history.insert(peer) {
            self.known_history_order.push_back(peer);
            while self.known_history.len() > MAX_KNOWN_NEIGHBOUR_HISTORY {
                if let Some(oldest) = self.known_history_order.pop_front() {
                    self.known_history.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    fn classify_peer(&self, peer: &PeerId, now: Instant) -> NeighbourChange {
        if self.active.contains(peer) {
            return NeighbourChange::None;
        }
        if self
            .recently_seen
            .get(peer)
            .is_some_and(|&seen| now.saturating_duration_since(seen) < self.known_window)
        {
            return NeighbourChange::None;
        }
        if self.known_history.contains(peer) {
            NeighbourChange::ReturningNeighbour
        } else {
            NeighbourChange::NewNeighbour
        }
    }

    pub(crate) fn update(&mut self, current: &[PeerId], now: Instant) -> NeighbourChange {
        let mut change = NeighbourChange::None;
        for peer in current {
            change = change.max(self.classify_peer(peer, now));
        }
        self.active = current.iter().copied().collect();
        for &peer in current {
            self.recently_seen.insert(peer, now);
            self.record_history(peer);
        }
        self.recently_seen.retain(|peer, seen| {
            self.active.contains(peer) || now.saturating_duration_since(*seen) < self.known_window
        });
        change
    }

    pub(crate) fn note_neighbour(&mut self, peer: PeerId, now: Instant) -> NeighbourChange {
        let change = self.classify_peer(&peer, now);
        self.active.insert(peer);
        self.recently_seen.insert(peer, now);
        self.record_history(peer);
        change
    }
}

pub struct PubSubManager {
    network: Arc<NetworkNode>,
    plumtree: Arc<PlumtreePubSub<PubSubTransport>>,
    transport: Arc<PubSubTransport>,
    egress_config: GossipConfig,
    active_egress_config: std::sync::RwLock<Option<LeafEgressConfig>>,
    auto_promoted_budget: AtomicBool,
    effective_byte_policy_raw: AtomicU8,
    egress_meter: Mutex<EgressMeter>,
    eager_ceiling_initialized: tokio::sync::OnceCell<()>,
    topic_ref_counts: Arc<RwLock<HashMap<String, TopicSubscriptionCount>>>,
    next_subscription_generation: AtomicU64,
    signing: Arc<SigningContext>,
    contacts: Arc<std::sync::OnceLock<Arc<tokio::sync::RwLock<ContactStore>>>>,
    revocation_set:
        Arc<std::sync::OnceLock<Arc<tokio::sync::RwLock<crate::revocation::RevocationSet>>>>,
    stats: Arc<PubSubStats>,
    inbound_by_topic: InboundByTopicStats,
    inbound_hop_local_control: HopLocalControlStats,
    local_topics: Arc<RwLock<HashMap<String, Vec<mpsc::Sender<PubSubNotification>>>>>,
    topic_deliveries: Arc<TopicDeliveryMap>,
    topic_producers: Arc<Mutex<HashMap<TopicId, Arc<AtomicUsize>>>>,
    recovery_producers: Arc<AtomicUsize>,
    #[cfg(test)]
    admitted_transport_id_reads: Arc<AtomicU64>,
    membership_holds: Arc<RwLock<HashMap<String, tokio::task::JoinHandle<()>>>>,
    dm_inbox_owners: Mutex<DmInboxOwnerRegistry>,
    leaf_push_dedupe: Arc<Mutex<crate::leaf_protocol::LeafPushDedupeCache>>,
    participation: AtomicU8,
    participation_reason: std::sync::RwLock<String>,
    auto_promote_public: AtomicBool,
    auto_promoted: AtomicBool,
    auto_promote_blocked_reason: std::sync::RwLock<Option<String>>,
    site_promoter_elected: AtomicBool,
    #[cfg(test)]
    reject_runtime_leaf_egress: AtomicBool,
    passthrough_refresh_runs: AtomicU64,
    topic_id_by_name: Arc<std::sync::RwLock<HashMap<String, TopicId>>>,
    group_rosters: RwLock<HashMap<String, GroupEagerRoster>>,
    reconnect_partners: Arc<super::reconnect_partners::ReconnectPartners>,
    group_delivery: Arc<GroupDeliveryPolicy>,
    group_delivery_feed: tokio::sync::Mutex<GroupDeliveryFeed>,
    group_authority: std::sync::OnceLock<crate::owner_trust::OwnerTrust>,
    group_topic_by_id: Arc<RwLock<HashMap<TopicId, GroupTopicBinding>>>,
    group_identity: Arc<std::sync::OnceLock<GroupIdentityContext>>,
    group_preference_apply_locks: Arc<GroupTopicApplyLocks>,
    #[cfg(test)]
    drop_completed: Arc<AtomicU64>,
    #[cfg(test)]
    subscribe_after_registration_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    subscribe_before_claim_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    after_claim_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    before_admission_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    after_publish_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    after_producer_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    roster_after_swap_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    #[cfg(test)]
    register_after_roster_read_pause:
        std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    subscribed_topic_ids: Arc<std::sync::RwLock<HashSet<TopicId>>>,
    relay_fanout: Arc<super::relay_fanout::RelayFanout>,
    unsubscribed_refused_frames: AtomicU64,
    unsubscribed_refused_bytes: AtomicU64,
    unsubscribed_refused_graft_equiv: AtomicU64,
    publisher_topics: Arc<super::participation::PublisherTopics>,
    local_publish_topics: super::participation::BoundedTopicSet,
    zero_fanout_warns: Mutex<HashMap<String, Instant>>,
    plumtree_mesh_peers: std::sync::Mutex<HashSet<PeerId>>,
    gossip_neighbour_tracker: std::sync::Mutex<GossipNeighbourTracker>,
    gossip_neighbour_signal: Arc<GossipNeighbourSignal>,
    #[cfg(test)]
    refreshed_topic_ids: std::sync::Mutex<Vec<TopicId>>,
    #[cfg(test)]
    known_topic_override: std::sync::Mutex<Option<Vec<TopicId>>>,
    #[cfg(test)]
    fanout_report_override: Mutex<Option<u32>>,
    #[cfg(test)]
    fanout_counts_override: Mutex<Option<saorsa_gossip_pubsub::FanoutCounts>>,
}

pub(crate) struct PublishFanoutOutcome {
    fan_out: u32,
    envelope: Option<Bytes>,
    target: Option<TargetedPublishOutcome>,
    observed_counts: Option<saorsa_gossip_pubsub::FanoutCounts>,
}

impl PublishFanoutOutcome {
    pub(crate) fn succeeded_fanout(&self) -> u32 {
        self.observed_counts
            .map_or(0, |c| u32::try_from(c.succeeded).unwrap_or(u32::MAX))
    }

    #[cfg(test)]
    fn observed_fanout(self) -> (u32, Option<saorsa_gossip_pubsub::FanoutCounts>) {
        (self.fan_out, self.observed_counts)
    }
}

#[cfg(test)]
#[path = "pubsub/group_delivery_tests.rs"]
mod group_delivery_tests;

#[cfg(test)]
#[path = "pubsub/issue901_tests.rs"]
mod issue901_tests;
#[cfg(test)]
#[path = "pubsub/revocation_relay_tests.rs"]
mod revocation_relay_tests;

#[cfg(test)]
mod observed_fanout_controls {
    use super::PublishFanoutOutcome;
    use saorsa_gossip_pubsub::FanoutCounts;

    #[test]
    fn retains_actual_counts_separately_from_report_override() {
        for succeeded in [0, 1, 2] {
            let counts = FanoutCounts {
                attempted: 2,
                succeeded,
                ..Default::default()
            };
            let outcome = PublishFanoutOutcome {
                fan_out: 7,
                envelope: None,
                target: None,
                observed_counts: Some(counts),
            };
            assert_eq!(
                outcome.succeeded_fanout(),
                u32::try_from(succeeded).unwrap()
            );
            assert_eq!(outcome.observed_fanout(), (7, Some(counts)));
        }
    }

    #[test]
    fn unavailable_is_not_an_observed_zero() {
        let outcome = |counts| PublishFanoutOutcome {
            fan_out: 0,
            envelope: None,
            target: None,
            observed_counts: counts,
        };
        assert_eq!(outcome(None).succeeded_fanout(), 0);
        assert_eq!(outcome(None).observed_fanout(), (0, None));
        assert_eq!(
            outcome(Some(FanoutCounts::default())).observed_fanout(),
            (0, Some(FanoutCounts::default()))
        );
        assert_ne!(
            outcome(None).observed_fanout(),
            outcome(Some(FanoutCounts::default())).observed_fanout()
        );
    }
}

/// Topic-name prefix marking a topic as local-only.
///
/// Topics starting with this prefix are delivered exclusively to
/// subscribers on the same daemon — they never enter the PlumTree EAGER
/// set, IHAVE digests, or any other remote relay path. Because such
/// topics are never registered with PlumTree, an inbound gossip frame
/// referencing one has no subscription to deliver into and is dropped.
pub const LOCAL_TOPIC_PREFIX: &str = "local:";

/// True when `topic` is a same-daemon-only topic.
#[must_use]
pub fn is_local_topic(topic: &str) -> bool {
    topic.starts_with(LOCAL_TOPIC_PREFIX)
}

#[cfg(test)]
fn peek_pubsub_header(frame: &[u8]) -> Option<MessageHeader> {
    crate::network::upload_cap::decode_pubsub_message_header(frame)
}

impl std::fmt::Debug for PubSubManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PubSubManager")
            .field("network", &self.network)
            .field("topic_count", &"<dynamic>")
            .field("signing_enabled", &true)
            .finish_non_exhaustive()
    }
}

/// PlumTree eager-degree ceiling for Full (and relay) participation.
///
/// saorsa-gossip promotes lazy peers to eager up to
/// `MIN_EAGER_DEGREE.min(ceiling)`, with `MIN_EAGER_DEGREE = 6` (sg 0.5.97).
/// Under #674 design C1 this ceiling was 6, equal to sg's floor, so it only
/// bounded the all-cooled rescue path (stopping growth toward sg's stock 12)
/// and never changed the steady-state degree. At 3 the ceiling sits BELOW
/// sg's floor, so it now sets the steady-state eager degree of every Full
/// topic without a preferred eager set to 3 (#2187, Wave 1). A topic owner's
/// preferred eager set (group rosters) still raises the per-topic ceiling to
/// the size of that set inside sg.
///
/// Why 3 (#2187): the E0-b egress attribution (x0x#2189) found that 88% of
/// EAGER sends are `relay_forward` + `anti_entropy_push` + `iwant_reply`.
/// `relay_forward` scales linearly with eager degree, so halving the degree
/// from 6 to 3 halves relay-forward egress; PlumTree's lazy IHAVE/IWANT path
/// still repairs any message the thinner eager tree misses.
///
/// Risk: sg's rescue and degree-maintenance behaviour with a ceiling below
/// its own floor of 6 is untested territory upstream. The Wave 1 soak
/// watches delivery rate, delivery p95 and message-cache RSS for this
/// change; revisit the value if any of those regress, and revisit it if a
/// future saorsa-gossip changes `MIN_EAGER_DEGREE`.
const FULL_EAGER_DEGREE_CEILING: usize = 3;
// Compile-time pin (#2187): the Wave 1 value is a deliberate contract, so a
// change to it must be a deliberate edit of this assert as well. The steady-
// state degree is also pinned at runtime by
// `full_participation_eager_fanout_is_capped_at_ceiling_with_twelve_candidates`.
const _: () = assert!(
    FULL_EAGER_DEGREE_CEILING == 3,
    "FULL_EAGER_DEGREE_CEILING must be 3 (#2187 Wave 1: halves relay_forward egress; see x0x#2189)"
);

fn drain_all_unstamped(deliveries: &TopicDeliveryMap) {
    let mut slots: Vec<(TopicId, Arc<TopicDelivery>)> = lock_std(deliveries)
        .iter()
        .filter(|(_, slot)| slot.alive.load(Ordering::Acquire))
        .map(|(topic_id, slot)| (*topic_id, Arc::clone(slot)))
        .collect();
    slots.sort_by_key(|(topic_id, _)| *topic_id.as_bytes());
    for (_, slot) in slots {
        let _drain = lock_std(&slot.drain);
        slot.pump_unstamped();
    }
}

struct ProducerFlight {
    map: Arc<Mutex<HashMap<TopicId, Arc<AtomicUsize>>>>,
    topic: TopicId,
    counter: Arc<AtomicUsize>,
}

impl Drop for ProducerFlight {
    fn drop(&mut self) {
        let mut map = lock_std(&self.map);
        let previous = self.counter.fetch_sub(1, Ordering::AcqRel);
        if previous == 1
            && map
                .get(&self.topic)
                .is_some_and(|current| Arc::ptr_eq(current, &self.counter))
            && self.counter.load(Ordering::Acquire) == 0
        {
            map.remove(&self.topic);
        }
    }
}

struct ProducerDrain {
    armed: bool,
    topic: TopicId,
    deliveries: Arc<TopicDeliveryMap>,
    slot: Option<Arc<TopicDelivery>>,
    frame: Option<Bytes>,
    recovery: Arc<AtomicUsize>,
    flight: Option<ProducerFlight>,
    #[cfg(test)]
    reads: Arc<AtomicU64>,
}

impl ProducerDrain {
    fn finish(&mut self, stamp: bool) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let live = live_slot(&self.deliveries, self.topic);
        let unchanged = match (&self.slot, &live) {
            (Some(old), Some(current)) => Arc::ptr_eq(old, current),
            (None, None) => true,
            _ => false,
        };
        let mut targets = Vec::new();
        if let Some(old) = &self.slot {
            targets.push(Arc::clone(old));
        }
        if let Some(current) = &live {
            let seen = self
                .slot
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, current));
            if !seen {
                targets.push(Arc::clone(current));
            }
        }
        for slot in targets {
            let on_entry_slot = self
                .slot
                .as_ref()
                .is_some_and(|old| Arc::ptr_eq(old, &slot));
            let _drain = lock_std(&slot.drain);
            let mut produced = slot.drain_admitted();
            let alone = self
                .flight
                .as_ref()
                .is_some_and(|flight| flight.counter.load(Ordering::Acquire) == 1);
            let quiet = self.recovery.load(Ordering::Acquire) == 0;
            let stamp_this = stamp && unchanged && on_entry_slot && alone && quiet;
            let stamped = if stamp_this && produced.len() == 1 {
                produced.pop()
            } else {
                None
            };
            if let Some(payload) = stamped {
                match self.frame.as_deref() {
                    Some(frame) => {
                        #[cfg(test)]
                        self.reads.fetch_add(1, Ordering::Relaxed);
                        let transport_msg_id = transport_id_from_admitted_frame(frame);
                        slot.enqueue_stamped(payload, transport_msg_id);
                    }
                    None => slot.enqueue_stamped(payload, None),
                }
            } else {
                for payload in produced {
                    slot.enqueue_stamped(payload, None);
                }
            }
        }
        self.flight.take();
    }
}

impl Drop for ProducerDrain {
    fn drop(&mut self) {
        self.finish(false);
        self.flight.take();
    }
}

struct RecoveryOmit {
    armed: bool,
    deliveries: Arc<TopicDeliveryMap>,
    depth: Arc<AtomicUsize>,
}

impl RecoveryOmit {
    fn finish(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        drain_all_unstamped(&self.deliveries);
        self.depth.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for RecoveryOmit {
    fn drop(&mut self) {
        self.finish();
    }
}

impl PubSubManager {
    pub(crate) async fn shutdown(&self) {
        let handles: Vec<_> = self.membership_holds.write().await.drain().collect();
        for (_, handle) in &handles {
            handle.abort();
        }
        for (_, handle) in handles {
            let _ = handle.await;
        }
        let report = self.plumtree.shutdown().await;
        tracing::debug!(
            joined = report.joined,
            aborted = report.aborted,
            "PlumTree background shutdown completed"
        );
    }

    /// Install the live security views used to authorize roster preferences.
    ///
    /// `AgentBuilder::build` passes the agent's revocation set here and does
    /// not call `set_revocation_set`. It does call `set_contacts` with the
    /// agent's contact store. Delivery uses this revocation set when the
    /// delivery lock is empty, so a bare agent drops a revoked sender.
    /// `set_revocation_set` wins once it has run. A later
    /// `set_contacts` with a different contact store has no effect (first
    /// caller wins). x0xd passes the same revocation `Arc` and the same
    /// contact store.
    pub fn set_group_identity_context(
        &self,
        bindings: crate::dm_inbox::AuthenticatedMachineBindings,
        revoked: Arc<RwLock<crate::revocation::RevocationSet>>,
        moves: Arc<RwLock<crate::key_move::MoveState>>,
    ) {
        let _ = self.group_identity.set(GroupIdentityContext {
            bindings,
            revoked,
            moves,
        });
    }

    pub(crate) fn reconnect_partners(&self) -> &Arc<super::reconnect_partners::ReconnectPartners> {
        &self.reconnect_partners
    }

    pub(crate) fn try_partner(
        &self,
        agents: &[AgentId],
        now: tokio::time::Instant,
    ) -> super::reconnect_partners::PartnerMatch {
        use super::reconnect_partners::{PartnerMatch, PartnerUnsureReason};

        let mut lock_failed = false;
        match self.group_rosters.try_read() {
            Ok(rosters) => {
                if rosters
                    .values()
                    .any(|r| agents.iter().any(|a| r.active_agents.contains(a)))
                {
                    return PartnerMatch::Group;
                }
            }
            Err(_) => {
                lock_failed = true;
            }
        }

        let mut any_unsettled = false;
        match self.reconnect_partners.try_crdt_partner(agents, now) {
            Ok((true, _)) => return PartnerMatch::Crdt,
            Ok((false, unsettled)) => any_unsettled = unsettled,
            Err(()) => lock_failed = true,
        }

        if lock_failed {
            PartnerMatch::Unsure(PartnerUnsureReason::Lock)
        } else if !self.reconnect_partners.is_ready() {
            PartnerMatch::Unsure(PartnerUnsureReason::NotReady)
        } else if !self.reconnect_partners.rosters_published() {
            PartnerMatch::Unsure(PartnerUnsureReason::RostersUnpublished)
        } else if any_unsettled {
            PartnerMatch::Unsure(PartnerUnsureReason::UnsettledTopic)
        } else {
            PartnerMatch::NotPartner
        }
    }

    #[cfg(test)]
    pub(crate) async fn write_lock_group_rosters_for_test(&self) -> GroupRostersWriteGuard<'_> {
        GroupRostersWriteGuard(self.group_rosters.write().await)
    }

    /// Replace committed group rosters. The daemon calls this after group
    /// commits and at startup; transport connection changes are read live on
    /// each ordinary peer refresh.
    ///
    /// Every group counts as restricted. [`Self::replace_group_rosters_with_policy`]
    /// also takes public groups.
    pub async fn replace_group_rosters(&self, rosters: Vec<(String, String, Vec<AgentId>)>) {
        self.replace_group_rosters_with_policy(
            rosters
                .into_iter()
                .map(
                    |(stable_group_id, metadata_topic, active_agents)| GroupGossipRoster {
                        stable_group_id,
                        metadata_topic,
                        active_agents,
                        restricted: true,
                    },
                )
                .collect(),
        )
        .await;
    }

    /// Replace committed group rosters, each with its delivery policy.
    pub async fn replace_group_rosters_with_policy(&self, rosters: Vec<GroupGossipRoster>) {
        self.replace_group_rosters_with_policy_and_held_back(rosters, false)
            .await;
    }

    pub(crate) async fn replace_group_rosters_with_policy_and_held_back(
        &self,
        rosters: Vec<GroupGossipRoster>,
        any_held_back_without_hint: bool,
    ) {
        // Held to the end, so that admissions and eager preferences always come
        // from the same call.
        let _writer_guard = self.group_preference_apply_locks.roster_update.lock().await;
        let next = rosters
            .iter()
            .map(|roster| {
                (
                    roster.stable_group_id.clone(),
                    GroupEagerRoster {
                        metadata_topic: roster.metadata_topic.clone(),
                        active_agents: roster.active_agents.clone(),
                    },
                )
            })
            .collect::<HashMap<_, _>>();
        self.group_delivery_feed.lock().await.rosters = rosters;
        self.refresh_group_admissions().await;
        self.network.upload_cap().replace_group_metadata_topics(
            next.values()
                .map(|r| TopicId::from_entity(r.metadata_topic.as_bytes())),
        );
        let mut current = self.group_rosters.write().await;
        if *current == next {
            self.reconnect_partners
                .set_rosters_published(!any_held_back_without_hint);
            return;
        }
        let changed_groups: HashSet<String> = current
            .keys()
            .chain(next.keys())
            .filter(|id| current.get(*id) != next.get(*id))
            .cloned()
            .collect();
        let mut changed_metadata_topics = HashSet::new();
        for id in &changed_groups {
            if let Some(roster) = current.get(id) {
                changed_metadata_topics.insert(roster.metadata_topic.clone());
            }
            if let Some(roster) = next.get(id) {
                changed_metadata_topics.insert(roster.metadata_topic.clone());
            }
        }
        *current = next;
        self.reconnect_partners
            .set_rosters_published(!any_held_back_without_hint);
        drop(current);
        #[cfg(test)]
        {
            let pause = self
                .roster_after_swap_pause
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some((entered, release)) = pause {
                entered.wait().await;
                release.wait().await;
            }
        }
        let known = self
            .topic_id_by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut affected_topics = HashSet::new();
        for (name, topic_id) in known {
            if !Self::topic_affected_by_roster_change(
                &name,
                &changed_groups,
                &changed_metadata_topics,
            ) {
                continue;
            }
            let _topic_guard = self
                .group_preference_apply_locks
                .shard(topic_id)
                .lock()
                .await;
            if self
                .topic_id_by_name
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&name)
                == Some(&topic_id)
            {
                self.register_group_topic_locked(&name, topic_id).await;
                affected_topics.insert(topic_id);
            }
        }
        let existing: Vec<TopicId> = self
            .group_topic_by_id
            .read()
            .await
            .keys()
            .copied()
            .collect();
        for topic_id in existing {
            let _topic_guard = self
                .group_preference_apply_locks
                .shard(topic_id)
                .lock()
                .await;
            let name = self
                .group_topic_by_id
                .read()
                .await
                .get(&topic_id)
                .map(|binding| binding.name.clone());
            if let Some(name) = name.filter(|name| {
                Self::topic_affected_by_roster_change(
                    name,
                    &changed_groups,
                    &changed_metadata_topics,
                )
            }) {
                self.register_group_topic_locked(&name, topic_id).await;
                affected_topics.insert(topic_id);
            }
        }
        let peers = self.transport.connected_peer_ids().await;
        let mut ordered_peers = None;
        for topic_id in affected_topics {
            self.apply_topic_peers_from_snapshot(topic_id, &peers, &mut ordered_peers)
                .await;
        }
    }

    /// The authority view that resolves a member with no live binding from its
    /// ADR 0089 evidence.
    pub(crate) fn set_group_authority(&self, authority: crate::owner_trust::OwnerTrust) {
        let _ = self.group_authority.set(authority);
    }

    /// Resolve the roster feed against the current bindings, revocations and
    /// key moves, and evict the peers that lost admission. Peers that gained
    /// it join through the ordinary peer refresh.
    async fn refresh_group_admissions(&self) {
        if !self.group_delivery.tracks() {
            return;
        }
        let mut feed = self.group_delivery_feed.lock().await;
        let GroupDeliveryFeed { rosters, pins } = &mut *feed;
        let members: HashSet<AgentId> = rosters
            .iter()
            .filter(|roster| roster.restricted)
            .flat_map(|roster| roster.active_agents.iter().copied())
            .collect();
        pins.retain(|agent, _| members.contains(agent));
        let mut resolved = HashMap::with_capacity(members.len());
        if let Some(identity) = self.group_identity.get() {
            for agent in members {
                let pin = pins.entry(agent).or_default();
                resolved.insert(agent, self.resolve_member(identity, agent, pin).await);
            }
        }
        let groups = rosters
            .iter()
            .map(|roster| {
                let mut group = GroupAdmission {
                    restricted: roster.restricted,
                    agents: roster.active_agents.iter().copied().collect(),
                    ..GroupAdmission::default()
                };
                if roster.restricted {
                    for agent in &roster.active_agents {
                        match resolved.get(agent) {
                            Some(machines) if !machines.is_empty() => {
                                group
                                    .machines
                                    .extend(machines.iter().map(|m| PeerId::new(m.0)));
                            }
                            _ if *agent != self.signing.agent_id => {
                                group.without_binding.insert(*agent);
                            }
                            _ => {}
                        }
                    }
                }
                (roster.stable_group_id.clone(), group)
            })
            .collect();
        let changed = self.group_delivery.replace_groups(groups);
        if self.group_delivery.enforces() {
            for topic in changed {
                self.plumtree.reapply_topic_peer_filter(topic).await;
            }
        }
        let swept = self.group_delivery.observed_topics_to_sweep();
        if !swept.is_empty() {
            let known: HashSet<TopicId> = self.plumtree.all_topic_ids().await.into_iter().collect();
            self.group_delivery
                .forget_observed(swept.into_iter().filter(|topic| !known.contains(topic)));
        }
    }

    async fn resolve_member(
        &self,
        identity: &GroupIdentityContext,
        agent: AgentId,
        pin: &mut PinnedMachines,
    ) -> Vec<MachineId> {
        let mut verified = {
            let cache = identity.bindings.read().await;
            let mut machines: Vec<MachineId> = cache
                .peek(&agent)
                .map(|binding| binding.machine_id)
                .into_iter()
                .collect();
            machines.extend(cache.machines_accepted_for(&agent));
            machines
        };
        verified.append(&mut pin.verified);
        let mut seen = HashSet::new();
        verified.retain(|machine| seen.insert(*machine));
        // A revoked or moved machine must neither hold a pin nor hide the
        // evidence for the machine that replaced it.
        for machine in verified {
            if pin.verified.len() < MAX_PINNED_MACHINES_PER_AGENT
                && Self::group_pairing_allowed(identity, &agent, &machine).await
            {
                pin.verified.push(machine);
            }
        }
        if !pin.verified.is_empty() {
            pin.evidence = None;
            return pin.verified.clone();
        }
        if agent != self.signing.agent_id {
            if let Some(authority) = self.group_authority.get() {
                if let crate::owner_trust::NonblockingEval::Done(Some(machine)) =
                    authority.try_evidence_machine(&agent)
                {
                    pin.evidence = Some(machine);
                }
            }
        }
        match pin.evidence {
            Some(machine) if Self::group_pairing_allowed(identity, &agent, &machine).await => {
                vec![machine]
            }
            _ => Vec::new(),
        }
    }

    /// Subscribed topic ids that the Leaf Filter protocol may carry.
    #[doc(hidden)]
    #[must_use]
    pub fn leaf_filter_topic_ids(&self) -> Vec<[u8; 32]> {
        self.group_delivery
            .without_withheld(self.subscribed_topic_ids_snapshot())
    }

    /// Whether the Leaf Filter protocol must not carry `topic_id`.
    #[doc(hidden)]
    #[must_use]
    pub fn withholds_from_leaf_filter(&self, topic_id: &[u8; 32]) -> bool {
        self.group_delivery
            .withholds_from_leaf_filter(&TopicId::new(*topic_id))
    }

    /// Whether `sender` may push a frame on the open topic `topic_id`. Counts
    /// a refusal.
    #[doc(hidden)]
    #[must_use]
    pub fn admits_leaf_push(&self, topic_id: &[u8; 32], sender: &AgentId) -> bool {
        self.leaf_push_admission(topic_id, sender) == PushAdmission::Admitted
    }

    /// [`Self::admits_leaf_push`], with a pending topic told apart.
    pub(crate) fn leaf_push_admission(
        &self,
        topic_id: &[u8; 32],
        sender: &AgentId,
    ) -> PushAdmission {
        self.group_delivery
            .leaf_push_admission(&TopicId::new(*topic_id), sender)
    }

    /// Whether `sender` may have this node publish on `topic`. Counts a refusal.
    #[doc(hidden)]
    #[must_use]
    pub fn admits_lightpush(&self, topic: &str, sender: &AgentId) -> bool {
        let topic_id = TopicId::from_entity(topic.as_bytes());
        self.group_delivery
            .admits_lightpush(topic, &topic_id, sender)
    }

    /// Group store delivery counters for `GET /diagnostics/gossip`.
    #[must_use]
    pub fn group_delivery_stats(&self) -> GroupDeliveryStats {
        let wave2 = self.plumtree.wave2_stats();
        let mut stats = self.group_delivery.stats();
        stats.refused_inbound = wave2.peer_filter_inbound_dropped;
        stats.blocked_outbound = wave2.peer_filter_outbound_blocked;
        stats.prunes_sent = wave2.peer_filter_prune_sent;
        stats
    }

    /// How the store topic `topic` is delivered now.
    pub async fn group_store_delivery(&self, topic: &str) -> GroupStoreDelivery {
        let connected = self.transport.connected_peer_ids().await;
        self.group_delivery.store_delivery(
            &TopicId::from_entity(topic.as_bytes()),
            &connected,
            &self.signing.agent_id,
        )
    }

    fn topic_affected_by_roster_change(
        name: &str,
        changed_groups: &HashSet<String>,
        changed_metadata_topics: &HashSet<String>,
    ) -> bool {
        changed_metadata_topics.contains(name)
            || store_topic_group_id(name).is_some_and(|id| changed_groups.contains(id))
    }

    async fn register_group_topic(&self, name: &str, topic_id: TopicId) {
        let _topic_guard = self
            .group_preference_apply_locks
            .shard(topic_id)
            .lock()
            .await;
        self.register_group_topic_locked(name, topic_id).await;
    }

    async fn register_group_topic_locked(&self, name: &str, topic_id: TopicId) {
        if self.group_delivery.note_opened(name, topic_id) == Classified::NewlyLimited
            && self.group_delivery.enforces()
        {
            self.plumtree.reapply_topic_peer_filter(topic_id).await;
        }
        let rosters = self.group_rosters.read().await;
        let binding = match store_topic_group_id(name) {
            Some(id) => rosters.get(id).map(|roster| roster.active_agents.clone()),
            None => Self::sole_metadata_roster(&rosters, name),
        };
        #[cfg(test)]
        {
            let pause = self
                .register_after_roster_read_pause
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some((entered, release)) = pause {
                entered.wait().await;
                release.wait().await;
            }
        }
        if let Some(active_agents) = binding {
            self.group_topic_by_id.write().await.insert(
                topic_id,
                GroupTopicBinding {
                    name: name.to_string(),
                    active_agents,
                },
            );
        } else {
            self.clear_group_topic_preference_locked(topic_id).await;
        }
        drop(rosters);
    }

    fn sole_metadata_roster(
        rosters: &HashMap<String, GroupEagerRoster>,
        name: &str,
    ) -> Option<Vec<AgentId>> {
        let mut claims = rosters
            .values()
            .filter(|roster| roster.metadata_topic == name);
        match (claims.next(), claims.next()) {
            (Some(roster), None) => Some(roster.active_agents.clone()),
            _ => None,
        }
    }

    async fn clear_group_topic_preference_locked(&self, topic_id: TopicId) {
        if self
            .group_topic_by_id
            .write()
            .await
            .remove(&topic_id)
            .is_some()
        {
            self.plumtree
                .set_topic_preferred_eager_set(topic_id, &[])
                .await;
        }
    }

    fn group_preferred_eager_cap(&self) -> usize {
        if self.participation().forwards_passthrough() {
            FULL_EAGER_DEGREE_CEILING
        } else if self.egress_config.leaf_max_eager_degree > 0 {
            self.egress_config.leaf_max_eager_degree
        } else {
            FULL_EAGER_DEGREE_CEILING
        }
    }

    #[cfg(test)]
    async fn preferred_roster_peers(&self, topic: TopicId, connected: &[PeerId]) -> Vec<PeerId> {
        let mut ranked = self.ranked_roster_peers(topic, connected).await;
        ranked.truncate(self.group_preferred_eager_cap());
        ranked
    }

    async fn ranked_roster_peers(&self, topic: TopicId, connected: &[PeerId]) -> Vec<PeerId> {
        let agents = self
            .group_topic_by_id
            .read()
            .await
            .get(&topic)
            .map(|binding| binding.active_agents.clone());
        let (Some(agents), Some(identity)) = (agents, self.group_identity.get()) else {
            return Vec::new();
        };
        let connected_set: HashSet<PeerId> = connected.iter().copied().collect();
        let local = self.transport.local_peer_id();
        let mut ranked = Vec::new();
        let mut seen = HashSet::new();
        let machines = crate::dm_inbox::authenticated_roster_machine_bindings(
            &identity.bindings,
            &agents,
            &self.signing.agent_id,
        )
        .await;
        for (agent, machine) in agents.into_iter().zip(machines) {
            if let Some(machine) = machine {
                if !Self::group_pairing_allowed(identity, &agent, &machine).await {
                    continue;
                }
                let peer = PeerId::new(machine.0);
                if peer != local && connected_set.contains(&peer) && seen.insert(peer) {
                    let mut hasher = blake3::Hasher::new();
                    hasher.update(topic.as_bytes());
                    hasher.update(local.as_bytes());
                    hasher.update(peer.as_bytes());
                    ranked.push((*hasher.finalize().as_bytes(), peer));
                }
            }
        }
        ranked.sort_unstable_by_key(|(rank, peer)| (*rank, *peer.as_bytes()));
        ranked.into_iter().map(|(_, peer)| peer).collect()
    }

    async fn group_pairing_allowed(
        identity: &GroupIdentityContext,
        agent: &AgentId,
        machine: &MachineId,
    ) -> bool {
        let revoked = identity.revoked.read().await;
        if revoked.is_agent_revoked(agent) || revoked.is_machine_revoked(machine) {
            return false;
        }
        let moves = identity.moves.read().await;
        if crate::key_move::enforce_pairing(&revoked, moves.placement_view(), agent, machine)
            .is_some()
        {
            return false;
        }
        true
    }
    /// Create a new pub/sub manager.
    ///
    /// # Arguments
    ///
    /// * `network` - The network node (implements GossipTransport)
    /// * `signing` - Required signing context for message authentication.
    ///   Every network publish carries a signed V2 or V3 inner envelope.
    ///
    /// # Returns
    ///
    /// A new `PubSubManager` instance.
    ///
    /// An absent signing context is a compile-time error:
    ///
    /// ```compile_fail,E0308
    /// # use std::sync::Arc;
    /// # use x0x::{gossip::PubSubManager, network::NetworkNode};
    /// # fn without_signer(network: Arc<NetworkNode>) {
    /// let _ = PubSubManager::new(network, None);
    /// # }
    /// ```
    pub fn new(network: Arc<NetworkNode>, signing: Arc<SigningContext>) -> NetworkResult<Self> {
        Self::new_with_oracle(network, signing, None)
    }

    /// Same as [`Self::new_with_oracle`] with an explicit participation mode.
    ///
    /// ```compile_fail,E0308
    /// # use std::sync::Arc;
    /// # use x0x::{gossip::{PubSubManager, ParticipationMode}, network::NetworkNode};
    /// # fn without_signer(network: Arc<NetworkNode>) {
    /// let _ = PubSubManager::new_with_participation(
    ///     network, None, None, ParticipationMode::Leaf, "test",
    /// );
    /// # }
    /// ```
    pub fn new_with_participation(
        network: Arc<NetworkNode>,
        signing: Arc<SigningContext>,
        oracle: Option<Arc<dyn PeerHealthOracle>>,
        participation: ParticipationMode,
        participation_reason: impl Into<String>,
    ) -> NetworkResult<Self> {
        let manager = Self::new_with_oracle(network, signing, oracle)?;
        manager
            .participation
            .store(participation.as_u8(), Ordering::Relaxed);
        *manager
            .participation_reason
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = participation_reason.into();
        manager.install_inbound_topic_filter();
        Ok(manager)
    }

    /// Update participation mode at runtime.
    ///
    /// Sequentially updates participation atomic + reason, inbound topic
    /// filter, leaf egress budget / effective byte policy, and eager degree
    /// ceiling.
    pub async fn set_participation(&self, mode: ParticipationMode, reason: impl Into<String>) {
        self.participation.store(mode.as_u8(), Ordering::Release);
        self.set_participation_reason(&reason.into());
        self.set_auto_promote_blocked_reason(None);
        self.install_inbound_topic_filter();

        let mut cfg = self.egress_config.clone();
        cfg.participation = mode;
        let requested = leaf_egress_config(&cfg).map(|base| {
            clamp_shed_normal_egress_to_cap(base, self.network.upload_cap().site_egress_clamp_bps())
        });
        if let Err(err) = self.install_runtime_leaf_egress(requested, false, "participation") {
            tracing::warn!(?mode, reason = %err, "participation transition kept prior leaf egress budget");
        }

        let degree = if mode.forwards_passthrough() {
            FULL_EAGER_DEGREE_CEILING
        } else {
            self.egress_config.leaf_max_eager_degree
        };
        self.plumtree.set_eager_degree_ceiling(degree).await;
    }

    /// Current participation mode.
    #[must_use]
    pub fn participation(&self) -> ParticipationMode {
        ParticipationMode::from_u8(self.participation.load(Ordering::Relaxed))
    }

    /// Current effective byte policy (runtime-updated on participation transitions).
    #[must_use]
    pub fn effective_byte_policy(&self) -> LeafBytePolicy {
        match self.effective_byte_policy_raw.load(Ordering::Relaxed) {
            x if x == LeafBytePolicy::ShedNormal as u8 => LeafBytePolicy::ShedNormal,
            _ => LeafBytePolicy::ObserveOnly,
        }
    }

    pub fn set_auto_promote_state(&self, enabled: bool, promoted: bool) {
        self.auto_promote_public.store(enabled, Ordering::Relaxed);
        self.auto_promoted.store(promoted, Ordering::Release);
    }

    /// Update single-promoter-per-site election state and deferral reason.
    ///
    /// When `deferred_by_site_peer` is true, records `site_peer_lower_machine_id`
    /// in `participation.auto_promote_blocked_reason`. When false, clears that
    /// reason only if it was previously set to `site_peer_lower_machine_id`,
    /// preserving any runtime egress/relay failure reason.
    pub fn set_site_promoter_state(&self, elected: bool, deferred_by_site_peer: bool) {
        self.site_promoter_elected.store(elected, Ordering::Relaxed);
        let mut guard = self
            .auto_promote_blocked_reason
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if deferred_by_site_peer {
            *guard = Some(crate::network::site_budget::SITE_PROMOTER_DEFERRED_REASON.to_string());
        } else if guard.as_deref()
            == Some(crate::network::site_budget::SITE_PROMOTER_DEFERRED_REASON)
        {
            *guard = None;
        }
    }

    /// Apply a [`AutoPromoteTransition`] for an auto-promotable `Leaf` node.
    ///
    /// Promotion keeps `Leaf` gossip participation and the upload cap, enables
    /// bounded community MASQUE relay serving, and installs the ruled
    /// `256/512 KiB/s` `shed_normal` egress budget unless the operator already
    /// configured an explicit `shed_normal` budget with a non-zero hard limit
    /// (which is kept as-is, with a warning if below the 256/512 KiB/s floor).
    /// Promotion takes effect only on a `Leaf` node with auto-promotion
    /// enabled, when relay serving is allowed (no explicit
    /// `relay_service_enabled`, usable quota), the `shed_normal` Leaf egress
    /// budget installs cleanly, and relay serving starts. If egress budget
    /// installation or relay activation fails, promotion fails closed: the node
    /// stays in its baseline `Leaf` state with relay serving off and records
    /// the reason in `participation.auto_promote_blocked_reason`. Demotion
    /// undoes a promotion that took effect and restores the baseline Leaf
    /// egress budget. Returns `true` only when the promotion state changed.
    pub async fn apply_auto_promote_transition(
        &self,
        transition: AutoPromoteTransition,
        auto_promote_enabled: bool,
        explicit_relay_service: Option<bool>,
        explicit_upload_mbps: Option<f64>,
    ) -> bool {
        if self.participation() != ParticipationMode::Leaf {
            return false;
        }
        let promoted = self.auto_promoted.load(Ordering::Relaxed);
        match transition {
            AutoPromoteTransition::None => false,
            AutoPromoteTransition::Promote => {
                if promoted || !auto_promote_enabled {
                    return false;
                }
                let quota = crate::network::compute_community_relay_quota(explicit_upload_mbps);
                if !crate::network::should_auto_enable_community_relay(
                    explicit_relay_service,
                    auto_promote_enabled,
                    true,
                    quota,
                ) {
                    return false;
                }
                let plan = auto_promoted_egress_plan(&self.egress_config);
                let clamped_config = clamp_shed_normal_egress_to_cap(
                    plan.config,
                    self.network.upload_cap().site_egress_clamp_bps(),
                );
                if let Err(reason) = self.install_runtime_leaf_egress(
                    Some(clamped_config),
                    plan.auto_promoted_budget,
                    "auto-promotion",
                ) {
                    self.set_auto_promote_blocked_reason(Some(reason.clone()));
                    tracing::warn!(
                        target: "x0x::auto_promote",
                        reason = %reason,
                        "auto-promotion blocked: failed to install shed_normal leaf egress budget"
                    );
                    return false;
                }
                if plan.below_promoted_floor {
                    tracing::warn!(
                        target: "x0x::auto_promote",
                        configured_soft_bytes_per_sec = plan.config.soft_bytes_per_second,
                        configured_hard_bytes_per_sec = plan.config.hard_bytes_per_second,
                        promoted_soft_bytes_per_sec = AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC,
                        promoted_hard_bytes_per_sec = AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC,
                        "keeping explicit shed_normal egress budget below auto-promoted 256/512 KiB/s floor"
                    );
                }
                if !self
                    .network
                    .set_relay_service_enabled_with_quota(true, quota)
                    .await
                {
                    let mut cfg = self.egress_config.clone();
                    cfg.participation = self.participation();
                    let baseline = leaf_egress_config(&cfg).map(|base| {
                        clamp_shed_normal_egress_to_cap(
                            base,
                            self.network.upload_cap().site_egress_clamp_bps(),
                        )
                    });
                    let _ = self.install_runtime_leaf_egress(
                        baseline,
                        false,
                        "auto-promotion rollback",
                    );
                    self.set_auto_promote_blocked_reason(Some(
                        "community_relay_unavailable".to_string(),
                    ));
                    tracing::warn!(
                        target: "x0x::auto_promote",
                        "auto-promotion could not enable community MASQUE relay (QUIC node unavailable)"
                    );
                    return false;
                }
                self.set_auto_promote_blocked_reason(None);
                self.set_participation_reason(AUTO_PROMOTED_RELAY_REASON);
                self.set_auto_promote_state(auto_promote_enabled, true);
                true
            }
            AutoPromoteTransition::Demote => {
                if !promoted {
                    return false;
                }
                let mut cfg = self.egress_config.clone();
                cfg.participation = self.participation();
                let baseline = leaf_egress_config(&cfg).map(|base| {
                    clamp_shed_normal_egress_to_cap(
                        base,
                        self.network.upload_cap().site_egress_clamp_bps(),
                    )
                });
                {
                    let mut active = self
                        .active_egress_config
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let _ = self.install_runtime_leaf_egress_locked(
                        &mut active,
                        baseline,
                        false,
                        "auto-demotion",
                    );
                    self.set_auto_promote_state(auto_promote_enabled, false);
                }
                self.set_auto_promote_blocked_reason(None);
                self.set_participation_reason("default_leaf");
                if !self.network.set_relay_service_enabled(false).await {
                    tracing::warn!(
                        target: "x0x::auto_promote",
                        "auto-demotion could not disable community MASQUE relay (QUIC node unavailable)"
                    );
                }
                true
            }
        }
    }

    /// Clamp an already-active `ShedNormal` Leaf egress hard limit to
    /// `effective_cap_bps` without ever switching an `ObserveOnly` node to
    /// `ShedNormal`.
    pub fn sync_leaf_egress_to_upload_cap(&self, effective_cap_bps: Option<u64>) {
        let mut active = self
            .active_egress_config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.participation() != ParticipationMode::Leaf {
            return;
        }
        let promoted = self.auto_promoted.load(Ordering::Acquire);
        let (desired, auto_promoted_budget) = if promoted {
            let plan = auto_promoted_egress_plan(&self.egress_config);
            (
                Some(clamp_shed_normal_egress_to_cap(
                    plan.config,
                    effective_cap_bps,
                )),
                plan.auto_promoted_budget,
            )
        } else {
            if self.egress_config.byte_policy != LeafBytePolicy::ShedNormal {
                return;
            }
            let mut cfg = self.egress_config.clone();
            cfg.participation = ParticipationMode::Leaf;
            let Some(base) = leaf_egress_config(&cfg) else {
                return;
            };
            (
                Some(clamp_shed_normal_egress_to_cap(base, effective_cap_bps)),
                false,
            )
        };
        if let Err(err) = self.install_runtime_leaf_egress_locked(
            &mut active,
            desired,
            auto_promoted_budget,
            "site-budget-clamp",
        ) {
            tracing::warn!(
                reason = %err,
                "site-budget leaf egress clamp kept prior leaf egress budget"
            );
        }
    }

    fn apply_plumtree_leaf_egress(&self, desired: Option<LeafEgressConfig>) -> bool {
        #[cfg(test)]
        if self.reject_runtime_leaf_egress.load(Ordering::Relaxed) {
            return false;
        }
        self.plumtree.configure_leaf_egress(desired)
    }

    fn install_runtime_leaf_egress(
        &self,
        desired: Option<LeafEgressConfig>,
        auto_promoted_budget: bool,
        context: &str,
    ) -> Result<(), String> {
        let mut active = self
            .active_egress_config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.install_runtime_leaf_egress_locked(&mut active, desired, auto_promoted_budget, context)
    }

    fn install_runtime_leaf_egress_locked(
        &self,
        active: &mut Option<LeafEgressConfig>,
        desired: Option<LeafEgressConfig>,
        auto_promoted_budget: bool,
        context: &str,
    ) -> Result<(), String> {
        if same_leaf_egress_config(*active, desired) {
            self.effective_byte_policy_raw
                .store(effective_byte_policy(desired) as u8, Ordering::Release);
            self.auto_promoted_budget
                .store(auto_promoted_budget, Ordering::Release);
            return Ok(());
        }
        if self.apply_plumtree_leaf_egress(desired) {
            *active = desired;
            self.effective_byte_policy_raw
                .store(effective_byte_policy(desired) as u8, Ordering::Release);
            self.auto_promoted_budget
                .store(auto_promoted_budget, Ordering::Release);
            Ok(())
        } else {
            let reason = match desired {
                Some(cfg) => format!(
                    "leaf_egress_rejected: saorsa-gossip rejected {context} leaf egress budget \
                     (policy={}, soft={} B/s, hard={} B/s, burst={} B)",
                    effective_byte_policy(desired).as_str(),
                    cfg.soft_bytes_per_second,
                    cfg.hard_bytes_per_second,
                    cfg.burst_bytes,
                ),
                None => format!(
                    "leaf_egress_rejected: saorsa-gossip rejected clearing leaf egress budget during {context}"
                ),
            };
            tracing::warn!(
                target: "x0x::auto_promote",
                context,
                reason = %reason,
                "saorsa-gossip rejected runtime leaf egress reconfiguration"
            );
            Err(reason)
        }
    }

    fn set_auto_promote_blocked_reason(&self, reason: Option<String>) {
        *self
            .auto_promote_blocked_reason
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = reason;
    }

    fn live_egress_limits(&self) -> (u64, u64, u64) {
        if let Some(active) = *self
            .active_egress_config
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            (
                active.soft_bytes_per_second,
                active.hard_bytes_per_second,
                active.burst_bytes,
            )
        } else {
            (
                self.egress_config.leaf_egress_soft_bytes_per_sec,
                self.egress_config.leaf_egress_hard_bytes_per_sec,
                self.egress_config.leaf_egress_burst_bytes,
            )
        }
    }

    fn set_participation_reason(&self, reason: &str) {
        *self
            .participation_reason
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = reason.to_string();
    }

    fn install_inbound_topic_filter(&self) {
        self.install_refused_topic_filter();
        if self.participation().forwards_passthrough() {
            self.plumtree.set_inbound_topic_filter(None);
            return;
        }
        let subscribed = Arc::clone(&self.subscribed_topic_ids);
        let published = Arc::clone(&self.publisher_topics);
        self.plumtree
            .set_inbound_topic_filter(Some(Arc::new(move |topic| {
                leaf_accepts_topic(&subscribed, &published, topic)
            })));
    }

    fn install_topic_peer_filter(&self) {
        let policy = Arc::clone(&self.group_delivery);
        self.plumtree
            .set_topic_peer_filter(policy.enforces().then(|| {
                Arc::new(move |topic: &TopicId, peer: &PeerId| policy.admits(topic, peer))
                    as saorsa_gossip_pubsub::TopicPeerFilter
            }));
    }

    /// Topics sg drops pre-verify and answers with a rate-limited wire PRUNE
    /// (#2487). The closure reads the skip flag and the subscribed set live;
    /// participation changes re-install it through
    /// `install_inbound_topic_filter`.
    fn install_refused_topic_filter(&self) {
        let dm_bus = TopicId::from_entity(crate::dm_inbox::DM_BUS_TOPIC.as_bytes());
        let relay_fanout = Arc::clone(&self.relay_fanout);
        let leaf = (!self.participation().forwards_passthrough()).then(|| {
            (
                Arc::clone(&self.subscribed_topic_ids),
                Arc::clone(&self.publisher_topics),
            )
        });
        self.plumtree
            .set_refused_topic_filter(Some(Arc::new(move |topic| {
                let accepts = |t: &TopicId| {
                    leaf.as_ref().is_some_and(|(subscribed, published)| {
                        leaf_accepts_topic(subscribed, published, t)
                    })
                };
                refused_topic(
                    topic,
                    &dm_bus,
                    relay_fanout.skip_legacy_dm_bus(),
                    leaf.is_some()
                        .then_some(&accepts as &dyn Fn(&TopicId) -> bool),
                )
            })));
    }

    /// Construct a [`PubSubManager`] with an explicit SWIM peer-health
    /// oracle. X0X-0073b cooling-decision branches (Suspect grace, Dead
    /// escalation) and X0X-0074 admission Suspect/Dead drops require the
    /// oracle to be wired — without it, the snapshot stays empty and
    /// those branches never engage in production.
    ///
    /// Use `new_with_oracle(network, signing, Some(membership.swim_arc()))`
    /// from the runtime to thread the existing HyParView SWIM detector
    /// into pub-sub. Use [`Self::new`] only when running pub-sub in
    /// isolation (tests, single-binary tools).
    ///
    /// ```compile_fail,E0308
    /// # use std::sync::Arc;
    /// # use x0x::{gossip::PubSubManager, network::NetworkNode};
    /// # fn without_signer(network: Arc<NetworkNode>) {
    /// let _ = PubSubManager::new_with_oracle(network, None, None);
    /// # }
    /// ```
    pub fn new_with_oracle(
        network: Arc<NetworkNode>,
        signing: Arc<SigningContext>,
        oracle: Option<Arc<dyn PeerHealthOracle>>,
    ) -> NetworkResult<Self> {
        let peer_id = saorsa_gossip_transport::GossipTransport::local_peer_id(network.as_ref());
        let plumtree_signing_key = network.pubsub_signing_key();

        let transport = Arc::new(PubSubTransport::new(Arc::clone(&network)));
        let plumtree_inner =
            PlumtreePubSub::new(peer_id, Arc::clone(&transport), plumtree_signing_key);
        plumtree_inner.set_signature_policy(SignaturePolicy::RejectV1);
        if plumtree_inner.signature_policy() != SignaturePolicy::RejectV1 {
            return Err(NetworkError::NodeCreation(
                "mandatory outer signature policy RejectV1 could not be installed".to_string(),
            ));
        }
        let plumtree_inner = match oracle {
            Some(oracle) => plumtree_inner.with_health_oracle(oracle),
            None => plumtree_inner,
        };
        let plumtree = Arc::new(plumtree_inner);
        register_x0x_topic_priorities(plumtree.admission().registry());
        // #674 C2/C3: the relay fan-out policy owns every per-topic
        // validator registration from here on. Storm control registers its
        // content classifiers as the base layer through the same handle,
        // so the composite (which never widens Drop/DeliverOnly) clobbers
        // nothing — sg's `set_topic_validator` replaces any prior
        // validator for a topic, so two independent callers cannot both
        // hold the slot.
        let subscribed_topic_ids: Arc<std::sync::RwLock<HashSet<TopicId>>> =
            Arc::new(std::sync::RwLock::new(HashSet::new()));
        let relay_fanout = super::relay_fanout::RelayFanout::new_with_upload_cap(
            Arc::clone(&subscribed_topic_ids),
            Arc::clone(network.upload_cap()),
        );
        let group_delivery = GroupDeliveryPolicy::new(GroupDelivery::default());
        relay_fanout.set_group_delivery(Arc::clone(&group_delivery));
        {
            let plumtree = Arc::downgrade(&plumtree);
            group_delivery.set_reapply_hook(move |topic| {
                if let Some(plumtree) = plumtree.upgrade() {
                    tokio::spawn(async move { plumtree.reapply_topic_peer_filter(topic).await });
                }
            });
        }
        let group_identity = Arc::new(std::sync::OnceLock::<GroupIdentityContext>::new());
        let waits_for_resync = {
            let group_identity = Arc::clone(&group_identity);
            Arc::new(move |carrier| {
                group_identity.get().is_some_and(|context| {
                    // A validator cannot await. Delivery is the safe answer
                    // while a writer holds the set.
                    context
                        .revoked
                        .try_read()
                        .map_or(true, |set| set.carrier_closed(carrier))
                })
            })
        };
        crate::storm_control::register_announce_validators(
            plumtree.as_ref(),
            &relay_fanout,
            waits_for_resync,
        );
        {
            let registry_plumtree = Arc::downgrade(&plumtree);
            relay_fanout.set_relayed_inbox_priority_hook(move |topic| {
                if let Some(plumtree) = registry_plumtree.upgrade() {
                    plumtree
                        .admission()
                        .registry()
                        .register(topic, TopicPriority::Critical);
                }
            });
        }

        {
            let sweep_fanout = Arc::downgrade(&relay_fanout);
            let sweep_plumtree = Arc::downgrade(&plumtree);
            tokio::spawn(async move {
                let mut sweep = tokio::time::interval(std::time::Duration::from_secs(
                    super::relay_fanout::RELAY_TOPIC_EVICT_POLL_SECS,
                ));
                loop {
                    sweep.tick().await;
                    let (Some(fanout), Some(plumtree)) =
                        (sweep_fanout.upgrade(), sweep_plumtree.upgrade())
                    else {
                        break;
                    };
                    fanout.evict_idle_topics(plumtree.as_ref());
                }
            });
        }

        let recovery_producers = Arc::new(AtomicUsize::new(0));
        #[cfg(test)]
        let reads = Arc::new(AtomicU64::new(0));

        let local_agent_id = signing.agent_id;
        let manager = Self {
            network,
            plumtree,
            transport,
            egress_config: GossipConfig::default(),
            active_egress_config: std::sync::RwLock::new(None),
            auto_promoted_budget: AtomicBool::new(false),
            effective_byte_policy_raw: AtomicU8::new(LeafBytePolicy::ObserveOnly as u8),
            egress_meter: Mutex::new(EgressMeter::default()),
            eager_ceiling_initialized: tokio::sync::OnceCell::new(),
            topic_ref_counts: Arc::new(RwLock::new(HashMap::new())),
            next_subscription_generation: AtomicU64::new(1),
            signing,
            contacts: Arc::new(std::sync::OnceLock::new()),
            revocation_set: Arc::new(std::sync::OnceLock::new()),
            stats: Arc::new(PubSubStats::default()),
            inbound_by_topic: InboundByTopicStats::default(),
            inbound_hop_local_control: HopLocalControlStats::default(),
            local_topics: Arc::new(RwLock::new(HashMap::new())),
            topic_deliveries: Arc::new(Mutex::new(HashMap::new())),
            topic_producers: Arc::new(Mutex::new(HashMap::new())),
            recovery_producers,
            #[cfg(test)]
            admitted_transport_id_reads: reads,
            membership_holds: Arc::new(RwLock::new(HashMap::new())),
            dm_inbox_owners: Mutex::new(DmInboxOwnerRegistry::default()),
            leaf_push_dedupe: Arc::new(
                Mutex::new(crate::leaf_protocol::LeafPushDedupeCache::new()),
            ),
            participation: AtomicU8::new(ParticipationMode::Leaf.as_u8()),
            participation_reason: std::sync::RwLock::new("default_leaf".to_string()),
            auto_promote_public: AtomicBool::new(false),
            auto_promoted: AtomicBool::new(false),
            auto_promote_blocked_reason: std::sync::RwLock::new(None),
            site_promoter_elected: AtomicBool::new(false),
            #[cfg(test)]
            reject_runtime_leaf_egress: AtomicBool::new(false),
            passthrough_refresh_runs: AtomicU64::new(0),
            topic_id_by_name: Arc::new(std::sync::RwLock::new(HashMap::new())),
            group_rosters: RwLock::new(HashMap::new()),
            reconnect_partners: Arc::new(super::reconnect_partners::ReconnectPartners::new(
                local_agent_id,
            )),
            group_delivery,
            group_delivery_feed: tokio::sync::Mutex::new(GroupDeliveryFeed::default()),
            group_authority: std::sync::OnceLock::new(),
            group_topic_by_id: Arc::new(RwLock::new(HashMap::new())),
            group_identity,
            group_preference_apply_locks: Arc::new(GroupTopicApplyLocks::new()),
            #[cfg(test)]
            drop_completed: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            subscribe_after_registration_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            subscribe_before_claim_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            after_claim_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_admission_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            after_publish_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            after_producer_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            roster_after_swap_pause: std::sync::Mutex::new(None),
            #[cfg(test)]
            register_after_roster_read_pause: std::sync::Mutex::new(None),
            subscribed_topic_ids,
            relay_fanout,
            unsubscribed_refused_frames: AtomicU64::new(0),
            unsubscribed_refused_bytes: AtomicU64::new(0),
            unsubscribed_refused_graft_equiv: AtomicU64::new(0),
            publisher_topics: Arc::default(),
            local_publish_topics: super::participation::BoundedTopicSet::default(),
            plumtree_mesh_peers: std::sync::Mutex::new(HashSet::new()),
            gossip_neighbour_tracker: std::sync::Mutex::new(GossipNeighbourTracker::default()),
            gossip_neighbour_signal: Arc::new(GossipNeighbourSignal::default()),
            #[cfg(test)]
            refreshed_topic_ids: std::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            known_topic_override: std::sync::Mutex::new(None),
            zero_fanout_warns: Mutex::new(HashMap::new()),
            #[cfg(test)]
            fanout_report_override: Mutex::new(None),
            #[cfg(test)]
            fanout_counts_override: Mutex::new(None),
        };
        manager.install_inbound_topic_filter();
        Ok(manager)
    }

    /// Apply the validated Leaf byte budget before starting pub/sub traffic.
    ///
    /// Standalone users of the public constructors must call this method to
    /// install accounting or opt-in shedding. The manager's resolved
    /// participation mode is authoritative: a Full manager ignores a
    /// `shed_normal` request and reports the effective observe-only policy.
    ///
    /// # Errors
    ///
    /// Returns [`NetworkError::NodeCreation`] if saorsa-gossip refuses the
    /// budget this node just normalized. That is an x0x/sg contract
    /// disagreement, not operator error, so it must fail loudly rather than
    /// leave the daemon running with silently absent accounting.
    pub async fn configure_egress(&mut self, config: &GossipConfig) -> NetworkResult<()> {
        self.egress_config = config.clone();
        self.egress_config.participation = self.participation();
        self.install_inbound_topic_filter();
        self.group_delivery.set_mode(config.group_delivery);
        self.install_topic_peer_filter();
        if let Some(warning) = self.egress_config.normalize_egress_budget() {
            tracing::warn!("{warning}");
        }
        self.relay_fanout
            .set_budget(config.relay_fanout_budget_msgs_per_sec);
        self.relay_fanout
            .set_byte_budget(config.relay_fanout_budget_bytes_per_sec);
        let wanted = sg_content_bound_msg_id_policy(config.content_bound_msg_id_policy);
        self.plumtree.set_content_bound_msg_id_policy(wanted);
        if self.plumtree.content_bound_msg_id_policy() != wanted {
            return Err(NetworkError::NodeCreation(format!(
                "content_bound_msg_id_policy \"{}\" could not be installed",
                config.content_bound_msg_id_policy.as_str()
            )));
        }
        tracing::info!(
            "[gossip] content_bound_msg_id_policy = \"{}\"",
            self.content_bound_msg_id_policy()
        );
        let accepted = leaf_egress_config(&self.egress_config);
        if !self.plumtree.configure_leaf_egress(accepted) {
            return Err(NetworkError::NodeCreation(
                "saorsa-gossip rejected the normalized Leaf egress budget".to_string(),
            ));
        }
        *self
            .active_egress_config
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = accepted;
        self.auto_promoted_budget.store(false, Ordering::Release);
        self.set_auto_promote_blocked_reason(None);
        let eff = effective_byte_policy(accepted);
        self.effective_byte_policy_raw
            .store(eff as u8, Ordering::Release);
        if self.egress_config.byte_policy != eff {
            tracing::warn!(
                "[gossip] byte_policy = \"{}\" ignored: shedding needs a Leaf node with a \
                 non-zero leaf_egress_hard_bytes_per_sec; effective policy is \"{}\"",
                self.egress_config.byte_policy.as_str(),
                eff.as_str()
            );
        }
        self.ensure_eager_ceiling().await;
        Ok(())
    }

    async fn ensure_eager_ceiling(&self) {
        self.eager_ceiling_initialized
            .get_or_init(|| async {
                let degree = if self.participation().forwards_passthrough() {
                    FULL_EAGER_DEGREE_CEILING
                } else {
                    self.egress_config.leaf_max_eager_degree
                };
                self.plumtree.set_eager_degree_ceiling(degree).await;
            })
            .await;
    }

    pub(crate) fn sample_egress(&self) {
        let now = Instant::now();
        let outbound_by_topic = self.plumtree.outbound_by_topic_stats();
        let (soft, hard, burst) = self.live_egress_limits();
        let mut config = self.egress_config.clone();
        config.participation = self.participation();
        config.leaf_egress_soft_bytes_per_sec = soft;
        config.leaf_egress_hard_bytes_per_sec = hard;
        config.leaf_egress_burst_bytes = burst;
        self.egress_meter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sample(
                now,
                &outbound_by_topic,
                &self.subscribed_topic_keys(),
                &config,
            );
    }

    pub(crate) fn sample_upload_cap(&self) {
        self.network.upload_cap().sample(Instant::now());
    }

    /// Topic-ID display string → subscribed name, for egress reports.
    fn topic_names_by_id(&self) -> HashMap<String, String> {
        let names = self
            .topic_id_by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut by_id = HashMap::new();
        for (name, id) in names.iter() {
            // Several names can share an ID only by hash collision; keep the
            // smallest so the report is deterministic.
            by_id
                .entry(id.to_string())
                .and_modify(|current: &mut String| {
                    if name < current {
                        current.clone_from(name);
                    }
                })
                .or_insert_with(|| name.clone());
        }
        by_id
    }

    /// The #1964 sustained-exceed warning: `Some` while the Leaf hard
    /// egress budget has been exceeded on every 1 s sample for at least
    /// [`super::SUSTAINED_EGRESS_EXCEED_SECS`], `None` otherwise (including
    /// on Full nodes and with a zero hard budget, where no budget applies).
    pub fn egress_budget_warning(&self) -> Option<super::EgressBudgetWarning> {
        let names = self.topic_names_by_id();
        let (_, hard, _) = self.live_egress_limits();
        self.egress_meter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .warning(hard, self.effective_byte_policy().as_str(), &names)
    }

    /// Named subscription/outbound diagnostics. Names use stored IDs, including
    /// raw DM inbox IDs; unknown or no-longer-subscribed rows stay unknown-hex.
    pub fn egress_diagnostics(&self) -> serde_json::Value {
        self.egress_diagnostics_with_extra_names(&HashMap::new())
    }

    pub(crate) fn egress_diagnostics_with_extra_names(
        &self,
        extra_names: &HashMap<String, String>,
    ) -> serde_json::Value {
        // Before the name and meter locks below: it takes both itself.
        let sustained = self.egress_budget_warning();
        let names = self
            .topic_id_by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut subscribed = names
            .iter()
            .map(|(name, id)| (name.clone(), id.to_string()))
            .collect::<Vec<_>>();
        subscribed.sort();
        let topics = subscribed
            .iter()
            .map(|(name, id)| serde_json::json!({"name": name, "topic_id_hex8": id}))
            .collect::<Vec<_>>();
        let stages = serde_json::to_value(self.plumtree.stage_stats()).unwrap_or_default();
        let rows = stages["outbound_by_topic"]
            .as_object()
            .map(|rows| {
                rows.iter()
                    .map(|(id, counters)| {
                        let mut matching = subscribed
                            .iter()
                            .filter(|(_, topic)| topic == id)
                            .map(|(name, _)| name.clone())
                            .collect::<Vec<_>>();
                        if matching.is_empty() {
                            if let Some(extra) = extra_names.get(id) {
                                matching.push(extra.clone());
                            }
                        }
                        serde_json::json!({
                            "topic_id_hex8": id,
                            "name": matching.first().map(String::as_str).unwrap_or("unknown-hex"),
                            "names": matching,
                            "outbound": counters,
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let (soft, hard, burst) = self.live_egress_limits();
        let meter = self
            .egress_meter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        serde_json::json!({
            "subscribed_topics": topics,
            "outbound_by_topic_named": rows,
            "egress_budget": {
                "leaf_max_eager_degree": self.egress_config.leaf_max_eager_degree,
                "leaf_egress_soft_bytes_per_sec": soft,
                "leaf_egress_hard_bytes_per_sec": hard,
                "leaf_egress_burst_bytes": burst,
                "max_serialized_frame_bytes": MAX_LEAF_GOSSIP_FRAME_BYTES,
                "applies_to_leaf": !self.participation().forwards_passthrough(),
                "auto_promoted_budget": self.auto_promoted_budget.load(Ordering::Relaxed),
                "sustained_cap_status": "experimental: published sg ceiling API; sustained-cap and field acceptance pending",
                "byte_policy": self.effective_byte_policy().as_str(),
                "byte_policy_requested": self.egress_config.byte_policy.as_str(),
                "byte_policy_semantics": "effective policy accepted by saorsa-gossip; observe_only also covers 'no accounting configured' (Full/relay, or a zero hard rate) because neither sheds",
                "leaf_egress": self.plumtree.leaf_egress_snapshot(),
                "window_secs": 60,
                "sample_age_secs": meter.sampled_at.map(|at| at.elapsed().as_secs_f64()),
                "subscribed_outbound_bytes_per_sec_60s": meter.rate,
                "egress_budget_soft_exceeded": meter.soft_exceeded,
                "egress_budget_hard_exceeded": meter.hard_exceeded,
                "sustained_hard_exceeded": sustained,
                "sustained_hard_exceeded_semantics": "null unless every 1 s sample over at least sustained_threshold_secs (first to last sample, not to the read; a gap over 5 s between samples restarts the run) had the 60 s rate above the Leaf hard budget; clears on the first sample back under it (#1964)",
                "sustained_threshold_secs": super::SUSTAINED_EGRESS_EXCEED_SECS,
                "exceed_count_unit": "runtime samples above threshold (nominally 1s)",
                "rate_semantics": "1s sampled subscribed-topic send-attempt bytes, all kinds including repair; 60s denominator including warm-up",
                "per_topic_meter_limit": "sg may omit topics beyond its bounded meter; rate is observed bytes, not a hard bound",
                "repair": {
                    "tracking_overflow": self.transport.repair_tracking_overflow.load(Ordering::Relaxed),
                    "iwant_matched_eager_attempt_msgs": self.transport.repair_msgs.load(Ordering::Relaxed),
                    "iwant_matched_eager_attempt_bytes": self.transport.repair_bytes.load(Ordering::Relaxed),
                    "semantics": "subset of eager counters matching v2 in-flight IWANT peer/topic/message IDs (unverified frame fields; PlumTree verifies the IWANT itself, #656); includes coincident same-message forwards, not confirmed delivery; anti_entropy stays separate"
                }
            },
            "key_cache": serde_json::to_value(self.plumtree.key_cache_stats())
                .unwrap_or_default(),
        })
    }

    /// Relay fan-out snapshot for `GET /diagnostics/gossip`,
    /// beside `pubsub_stages` / `inbound_by_topic`.
    ///
    /// `lazy_msgs` and `withheld_eager_peers` mirror sg's meters
    /// (`stage_stats().validator.lazy_forward` global + per topic,
    /// `lazy_ihave_withheld_peers`); `forward_msgs` is x0x-side because sg
    /// meters only non-default validator verdicts. Byte accounting notes:
    /// the IWANT serve path never records publish origin, so
    /// `participation.relay_bytes` systematically understates relay egress
    /// once `LazyForward` is live — read `pubsub_stages.outbound_by_kind`
    /// `eager` (serves) + `ihave` (announces) alongside it. And
    /// `participation.relay_msgs` changed meaning at sg 0.5.78→0.5.79 (the
    /// relay origin meter now counts only fan-outs that attempt ≥1 peer),
    /// so pre-0.5.79 baselines are not comparable.
    pub fn relay_fanout_diagnostics(&self) -> serde_json::Value {
        let stages = self.plumtree.stage_stats();
        let lazy_by_topic: std::collections::BTreeMap<&str, u64> = stages
            .validator
            .by_topic
            .iter()
            .map(|(topic, meter)| (topic.as_str(), meter.lazy_forward))
            .collect();
        serde_json::json!({
            "topics": self.relay_fanout.registered_topics(),
            "forward_msgs": self.relay_fanout.forward_msgs(),
            "unsigned_inner_v1_dropped": self.relay_fanout.unsigned_inner_v1_dropped(),
            "legacy_dm_bus_dropped": self.relay_fanout.legacy_dm_bus_dropped(),
            "relayed_dm_inbox_critical_topics": self.relay_fanout.relayed_inbox_priority_topics(),
            "relayed_dm_inbox_critical_saturated": self.relay_fanout.relayed_inbox_priority_saturated(),
            "lazy_msgs": stages.validator.lazy_forward,
            "withheld_eager_peers": stages.lazy_ihave_withheld_peers,
            "lazy_msgs_by_topic": lazy_by_topic,
            "budget_msgs_per_sec": self.relay_fanout.effective_budget(),
            "budget_bytes_per_sec": self.relay_fanout.effective_byte_budget(),
            "byte_budget_lazy_msgs": self.relay_fanout.byte_budget_lazy_msgs(),
        })
    }

    pub fn install_leaf_push_tap(
        &self,
        tx: tokio::sync::mpsc::Sender<([u8; 32], bytes::Bytes, Option<crate::identity::AgentId>)>,
        dropped_counter: Arc<AtomicU64>,
        has_subscribers: Arc<AtomicBool>,
    ) {
        self.relay_fanout
            .install_leaf_push_tap(tx, dropped_counter, has_subscribers);
    }

    /// Claim local delivery for an inbound `X0XFLT` Push envelope against the
    /// shared PlumTree/Leaf-Push deduplication cache.
    #[must_use]
    pub fn claim_leaf_push_delivery(&self, raw_envelope: &[u8], now: Instant) -> bool {
        let digest = *blake3::hash(raw_envelope).as_bytes();
        self.leaf_push_dedupe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .claim_leaf_push_delivery(digest, now)
    }

    /// Release a Leaf Push delivery claim when terminal local delivery did not
    /// deliver to any live subscriber.
    pub fn release_leaf_push_claim(&self, raw_envelope: &[u8]) {
        let digest = *blake3::hash(raw_envelope).as_bytes();
        self.leaf_push_dedupe
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .release_leaf_push_claim(digest);
    }

    /// Outer saorsa-gossip signature policy for `GET /diagnostics/gossip`.
    ///
    /// Explicit string mapping (not `Debug`) so operators and harnesses can
    /// assert the modern-only RejectV1 boundary without parsing Rust enums.
    #[must_use]
    pub fn outer_signature_policy(&self) -> &'static str {
        match self.plumtree.signature_policy() {
            SignaturePolicy::RejectV1 => "reject_v1",
            SignaturePolicy::AcceptV1 => "accept_v1",
        }
    }

    /// Installed saorsa-gossip content-bound `msg_id` policy, in the
    /// `[gossip] content_bound_msg_id_policy` TOML spelling.
    #[must_use]
    pub fn content_bound_msg_id_policy(&self) -> &'static str {
        match self.plumtree.content_bound_msg_id_policy() {
            SgContentBoundMsgIdPolicy::AcceptOnly => ContentBoundMsgIdPolicy::AcceptOnly,
            SgContentBoundMsgIdPolicy::PublishV3 => ContentBoundMsgIdPolicy::PublishV3,
            SgContentBoundMsgIdPolicy::RequireV3 => ContentBoundMsgIdPolicy::RequireV3,
        }
        .as_str()
    }

    /// Cumulative outer v1 (header-only-signed) receipts since startup.
    ///
    /// Counts rejected frames under RejectV1 as well — evidence of contact
    /// with the sunset boundary, not acceptance.
    #[must_use]
    pub fn outer_v1_receipts(&self) -> u64 {
        self.plumtree.v1_receipt_count()
    }

    /// Snapshot of Leaf vs Full participation for `GET /diagnostics/gossip`.
    #[must_use]
    pub fn participation_snapshot(&self) -> ParticipationSnapshot {
        let runs = self.passthrough_refresh_runs.load(Ordering::Relaxed);
        let metering = self.relay_metering();
        ParticipationSnapshot {
            mode: self.participation(),
            reason: self
                .participation_reason
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            passthrough_refresh_runs: runs,
            passthrough_refresh_ran: runs > 0,
            unsubscribed_refused_frames: self.unsubscribed_refused_frames.load(Ordering::Relaxed),
            unsubscribed_refused_bytes: self.unsubscribed_refused_bytes.load(Ordering::Relaxed),
            unsubscribed_refused_graft_equiv: self
                .unsubscribed_refused_graft_equiv
                .load(Ordering::Relaxed),
            relay_bytes: metering.relay_bytes,
            relay_msgs: metering.relay_msgs,
            epidemic_forward_bytes: metering.epidemic_forward_bytes,
            epidemic_forward_msgs: metering.epidemic_forward_msgs,
            own_publish_bytes: metering.own_publish_bytes,
            own_publish_msgs: metering.own_publish_msgs,
            repair_bytes: metering.repair_bytes,
            repair_msgs: metering.repair_msgs,
            relay_bytes_semantics: RELAY_BYTES_SEMANTICS,
            auto_promote_public: self.auto_promote_public.load(Ordering::Relaxed),
            auto_promoted: self.auto_promoted.load(Ordering::Relaxed),
            auto_promote_blocked_reason: self
                .auto_promote_blocked_reason
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            site_promoter_elected: self.site_promoter_elected.load(Ordering::Relaxed),
        }
    }

    /// Whether a topic (by its 32-byte ID) is currently subscribed.
    #[must_use]
    pub fn is_topic_subscribed_by_id(&self, id: &[u8; 32]) -> bool {
        let topic_id = TopicId::new(*id);
        self.subscribed_topic_ids
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&topic_id)
    }

    /// Snapshot of subscribed topic IDs as raw 32-byte arrays.
    #[must_use]
    pub fn subscribed_topic_ids_snapshot(&self) -> Vec<[u8; 32]> {
        self.subscribed_topic_ids
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|tid| *tid.as_bytes())
            .collect()
    }

    /// Inject an already-verified origin-signed V2/V3 envelope onto gossip
    /// verbatim without re-signing under the local agent key.
    pub async fn inject_verified_carrier_payload(
        &self,
        topic_id_bytes: &[u8; 32],
        decoded: &PubSubMessage,
        encoded: Bytes,
    ) -> crate::error::NetworkResult<()> {
        self.inject_verified(topic_id_bytes, decoded, encoded, None)
            .await
    }

    /// `lightpush_requester` is the sender of a LightPush request, who need not
    /// be the author of the envelope.
    pub(crate) async fn inject_verified(
        &self,
        topic_id_bytes: &[u8; 32],
        decoded: &PubSubMessage,
        encoded: Bytes,
        lightpush_requester: Option<&AgentId>,
    ) -> crate::error::NetworkResult<()> {
        if !decoded.verified {
            return Err(NetworkError::ConnectionFailed(
                "carrier envelope not verified".to_string(),
            ));
        }

        let expected = TopicId::from_entity(decoded.topic.as_bytes());
        if expected.as_bytes() != topic_id_bytes {
            return Err(NetworkError::ConnectionFailed(
                "carrier envelope topic does not match injection topic".to_string(),
            ));
        }

        let Some(sender) = decoded.sender else {
            return Err(NetworkError::ConnectionFailed(
                "carrier envelope sender missing".to_string(),
            ));
        };
        if let Some(rev_set) = self.revocation_set.get() {
            let set = rev_set.read().await;
            if set.is_agent_revoked(&sender) {
                return Err(NetworkError::ConnectionFailed(
                    "carrier envelope sender is revoked".to_string(),
                ));
            }
        }
        if let Some(store) = self.contacts.get() {
            let guard = store.read().await;
            if guard.is_revoked(&sender) || guard.trust_level(&sender) == TrustLevel::Blocked {
                return Err(NetworkError::ConnectionFailed(
                    "carrier envelope sender is blocked".to_string(),
                ));
            }
        }

        let topic_id = TopicId::new(*topic_id_bytes);
        let fits = match lightpush_requester {
            Some(requester) => {
                self.group_delivery
                    .observe_lightpush(&decoded.topic, topic_id, requester)
            }
            None => self
                .group_delivery
                .observe_frame(decoded.topic.as_bytes(), topic_id),
        };
        if !fits {
            return Err(NetworkError::ConnectionFailed(
                "group store topic table is full".to_string(),
            ));
        }
        self.register_dynamic_topic_priority(&decoded.topic, topic_id);
        self.initialize_topic_peers(topic_id).await;

        self.publish_plumtree_and_pump(topic_id, encoded, None)
            .await
            .map(|_| ())
            .map_err(|e| NetworkError::ConnectionFailed(format!("carrier inject failed: {e}")))
    }

    /// Inject a pre-signed (verbatim carrier) payload onto gossip without
    /// re-signing under the local agent key.
    ///
    /// Verifies the envelope is a valid origin-signed V2 (`0x02`) or V3 (`0x03`)
    /// message with exact topic binding and non-revoked/non-blocked sender
    /// before publishing. Initialises topic peers so fan-out works for topics
    /// the relay has not previously touched.
    pub async fn inject_carrier_payload(
        &self,
        topic_id_bytes: &[u8; 32],
        encoded: Bytes,
    ) -> crate::error::NetworkResult<()> {
        let decoded = decode_verified_signed_envelope(&encoded).map_err(|e| {
            NetworkError::ConnectionFailed(format!("carrier envelope verification failed: {e}"))
        })?;
        self.inject_verified_carrier_payload(topic_id_bytes, &decoded, encoded)
            .await
    }

    fn subscribed_topic_keys(&self) -> HashSet<String> {
        self.subscribed_topic_ids
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    fn relay_metering(&self) -> super::participation::RelayMetering {
        let stages = self.plumtree.stage_stats();
        classify_outbound_relay_json(
            &serde_json::to_value(&stages.outbound_by_topic).unwrap_or_default(),
            &self.subscribed_topic_keys(),
            &self.local_publish_topics.keys(),
        )
        .split_by_origin(super::participation::NodeOutboundMeters::from_stages(
            &stages,
        ))
    }

    /// Snapshot of drop-detection counters for the gossip pipeline.
    ///
    /// Surfaced at `GET /diagnostics/gossip` — deltas between stages are the
    /// drop signal the test harness uses to prove 100 % delivery under load.
    pub fn stats(&self) -> PubSubStatsSnapshot {
        self.stats.snapshot()
    }

    #[cfg(test)]
    pub(crate) fn refused_senders_for_test(&self) -> Vec<(String, AgentId)> {
        self.stats
            .refused_senders
            .lock()
            .map(|refused| refused.clone())
            .unwrap_or_default()
    }

    /// Record a `fan_out == 0` publish and return whether to `warn!`.
    ///
    /// Increments [`PubSubStats::publish_zero_fanout`]. Skips the warn when
    /// `peer_count == 0` (solo / first-node). Otherwise rate-limits to once
    /// per group per 30s cooldown window.
    #[must_use]
    pub fn observe_zero_fanout(&self, group_id: &str, fan_out: u32, peer_count: usize) -> bool {
        let mut last = self
            .zero_fanout_warns
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        observe_zero_fanout_publish(
            &self.stats,
            &mut last,
            group_id,
            fan_out,
            peer_count,
            Instant::now(),
            ZERO_FANOUT_WARN_WINDOW,
        )
    }

    #[cfg(test)]
    pub fn set_fanout_report_override(&self, fan_out: Option<u32>) {
        *self
            .fanout_report_override
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = fan_out;
    }

    #[cfg(test)]
    fn apply_fanout_override(&self, fan_out: u32) -> u32 {
        self.fanout_report_override
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .unwrap_or(fan_out)
    }

    #[cfg(test)]
    pub(crate) fn set_fanout_counts_override(
        &self,
        counts: Option<saorsa_gossip_pubsub::FanoutCounts>,
    ) {
        *self
            .fanout_counts_override
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = counts;
    }

    #[cfg(test)]
    fn apply_fanout_counts_override(
        &self,
        counts: Option<saorsa_gossip_pubsub::FanoutCounts>,
    ) -> Option<saorsa_gossip_pubsub::FanoutCounts> {
        self.fanout_counts_override
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .or(counts)
    }

    /// Snapshot of low-level PlumTree PubSub stage timings.
    ///
    /// Surfaced at `GET /diagnostics/gossip` so soak runs can identify which
    /// phase of inbound PubSub handling owns dispatcher wall-clock time.
    pub fn stage_stats(&self) -> saorsa_gossip_pubsub::PubSubStageStatsSnapshot {
        self.plumtree.stage_stats()
    }

    /// Snapshot of inbound frames/bytes per (topic class, PlumTree kind).
    ///
    /// Surfaced at `GET /diagnostics/gossip` as `inbound_by_topic`
    /// so inbound cost can be attributed to a topic class directly instead
    /// of being inferred from message-cache eviction rates.
    #[must_use]
    pub fn inbound_by_topic_snapshot(&self) -> InboundByTopicSnapshot {
        self.inbound_by_topic.snapshot()
    }

    /// Snapshot of inbound SG hop-local control frames/bytes.
    #[must_use]
    pub fn inbound_hop_local_control_snapshot(&self) -> HopLocalControlSnapshot {
        self.inbound_hop_local_control.snapshot()
    }

    /// Snapshot of SG Wave 2 counters (unsigned control batches, PRUNE,
    /// GRAFT, IDONTWANT, v3 content-bound).
    #[must_use]
    pub fn wave2_stats(&self) -> saorsa_gossip_pubsub::Wave2StatsSnapshot {
        self.plumtree.wave2_stats()
    }

    /// Active peer sessions with confirmed two-phase Wave 2
    /// (`Control::Capabilities`) negotiation, from saorsa-gossip's
    /// `confirmed_wave2_session_count()` (#2468).
    #[must_use]
    pub fn confirmed_wave2_session_count(&self) -> usize {
        self.plumtree.confirmed_wave2_session_count()
    }

    /// Attach a contact store for trust-based message filtering.
    ///
    /// When set, incoming messages from `Blocked` senders are silently
    /// dropped (and NOT re-broadcast). Messages from other senders are
    /// annotated with their trust level.
    ///
    /// Call this once after construction. A second call is a no-op (first
    /// caller wins), including a later call with a different store.
    /// `AgentBuilder::build` calls this with the agent's contact store when
    /// a gossip runtime exists. Delivery reads the store when it decodes
    /// each payload, so a subscription opened before this call still drops
    /// `Blocked` senders.
    pub fn set_contacts(&self, store: Arc<tokio::sync::RwLock<ContactStore>>) {
        let _ = self.contacts.set(store);
    }
    /// Attach the authoritative gossiped revocation set.
    ///
    /// When set, payloads delivered via the subscribe path whose sender is in
    /// the revocation set are dropped before reaching subscribers — closing
    /// the window between a gossiped revocation arriving and the eviction
    /// loop setting `trust = Blocked`. Call once after construction. A second
    /// call is a no-op (first caller wins), matching `set_contacts`. When
    /// this lock is empty, delivery uses the set from
    /// `set_group_identity_context` instead. That is the set
    /// `AgentBuilder::build` installs. A later call here replaces that
    /// fallback. Delivery reads the chosen set when it decodes each payload,
    /// so a subscription opened before this call still drops revoked senders.
    pub fn set_revocation_set(
        &self,
        set: Arc<tokio::sync::RwLock<crate::revocation::RevocationSet>>,
    ) {
        let _ = self.revocation_set.set(set);
    }

    /// Whether `sender` is revoked in the authoritative revocation set or
    /// revoked/blocked in the local contact store.
    pub async fn is_sender_revoked_or_blocked(&self, sender: &AgentId) -> bool {
        let revocation = self
            .revocation_set
            .get()
            .or_else(|| self.group_identity.get().map(|ctx| &ctx.revoked));
        if let Some(rev_set) = revocation {
            if rev_set.read().await.is_agent_revoked(sender) {
                return true;
            }
        }
        if let Some(store) = self.contacts.get() {
            let guard = store.read().await;
            if guard.is_revoked(sender) || guard.trust_level(sender) == TrustLevel::Blocked {
                return true;
            }
        }
        false
    }

    /// Deliver one already-verified V4 payload strictly to local subscribers of
    /// `topic_id`, never forwarding or re-emitting onto the gossip mesh.
    ///
    /// Applies the same revocation-set, revocation-resync, and contact-store
    /// trust checks as the PlumTree subscribe path, and stamps
    /// `raw_envelope = None` so terminal batch items cannot be re-emitted.
    pub async fn deliver_terminal_local(
        &self,
        topic_id: TopicId,
        sender: AgentId,
        sender_public_key: Vec<u8>,
        payload: Bytes,
        msg_id: [u8; 32],
    ) -> TerminalLocalDelivery {
        let Some(slot) = self.live_topic_delivery(topic_id) else {
            return TerminalLocalDelivery::NoSubscribers;
        };
        let sub_topic = self
            .topic_id_by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find_map(|(name, id)| (*id == topic_id).then(|| name.clone()));
        let Some(sub_topic) = sub_topic else {
            return TerminalLocalDelivery::NoSubscribers;
        };
        let recipients = established_recipient_ids(&slot);
        if recipients.is_empty() {
            return TerminalLocalDelivery::NoSubscribers;
        }
        let revocation = self
            .revocation_set
            .get()
            .or_else(|| self.group_identity.get().map(|ctx| &ctx.revoked));
        if let Some(rev_set) = revocation {
            let set = rev_set.read().await;
            if set.is_agent_revoked(&sender) {
                count_refused_deliveries(&self.stats, &sub_topic, &sender, recipients.len() as u64);
                return TerminalLocalDelivery::Refused;
            }
            if set.revocation_resync_required()
                && !crate::revocation::is_revocation_recovery_topic(&sub_topic)
            {
                count_withheld_deliveries(&self.stats, &sub_topic, recipients.len() as u64);
                return TerminalLocalDelivery::WithheldResync;
            }
        }
        let mut trust_level = None;
        if let Some(store) = self.contacts.get() {
            let guard = store.read().await;
            if guard.is_revoked(&sender) {
                count_refused_deliveries(&self.stats, &sub_topic, &sender, recipients.len() as u64);
                return TerminalLocalDelivery::Refused;
            }
            let trust = guard.trust_level(&sender);
            drop(guard);
            if trust == TrustLevel::Blocked {
                count_refused_deliveries(&self.stats, &sub_topic, &sender, recipients.len() as u64);
                return TerminalLocalDelivery::Refused;
            }
            trust_level = Some(trust);
        }
        if let Some(set) = revocation {
            crate::revocation::arm_incoming_revocation_snapshot(
                set,
                &sub_topic,
                &payload,
                Some(&sender),
                Some(&self.signing.agent_id),
            )
            .await;
        }
        let message = PubSubMessage {
            topic: sub_topic.clone(),
            payload,
            sender: Some(sender),
            sender_public_key: Some(sender_public_key),
            verified: true,
            trust_level,
            raw_envelope: None,
        };
        let notification =
            PubSubNotification::with_transport_id(message, Some(TransportMsgId(msg_id)));
        let sent =
            deliver_copied_notification(&slot, &self.stats, &sub_topic, &notification, &recipients);
        if sent > 0 {
            TerminalLocalDelivery::Delivered(sent)
        } else {
            TerminalLocalDelivery::NoSubscribers
        }
    }

    /// Hand `message` straight to local subscribers, skipping the
    /// `decode_for_delivery` guard, so a test can check what a subscriber does
    /// with a message the guard would drop. Returns the delivered count.
    #[cfg(test)]
    pub(crate) fn deliver_unguarded_for_test(&self, message: PubSubMessage) -> usize {
        let topic = message.topic.clone();
        let Some(slot) = self.live_topic_delivery(TopicId::from_entity(topic.as_bytes())) else {
            return 0;
        };
        let recipients = established_recipient_ids(&slot);
        let notification = PubSubNotification::bare(message);
        deliver_copied_notification(&slot, &self.stats, &topic, &notification, &recipients)
    }

    /// Subscribe to a topic.
    ///
    /// Creates a new subscription to receive messages published to the
    /// given topic. The subscription is canceled when the returned
    /// `Subscription` is dropped.
    pub async fn subscribe(&self, topic: String) -> Subscription {
        let topic_id = TopicId::from_entity(topic.as_bytes());
        self.subscribe_topic_id(topic, topic_id).await
    }

    async fn retain_topic_subscription(&self, topic: &str) -> u64 {
        let mut counts = self.topic_ref_counts.write().await;
        match counts.entry(topic.to_owned()) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                state.count += 1;
                state.generation
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                let generation = self
                    .next_subscription_generation
                    .fetch_add(1, Ordering::Relaxed);
                entry.insert(TopicSubscriptionCount {
                    count: 1,
                    generation,
                });
                generation
            }
        }
    }

    /// Subscribe to a topic with an explicit transport `TopicId`.
    ///
    /// Most callers use [`Self::subscribe`], which derives the transport id
    /// from the topic string. DM inbox topics are specified as raw
    /// domain-separated `TopicId`s, while still carrying a stable string topic
    /// name inside the signed x0x payload.
    pub async fn subscribe_topic_id(&self, topic: String, topic_id: TopicId) -> Subscription {
        if is_local_topic(&topic) {
            let (tx, rx) = mpsc::channel(10_000);
            let _name_guard = self
                .group_preference_apply_locks
                .name_shard(&topic)
                .lock()
                .await;
            self.local_topics
                .write()
                .await
                .entry(topic.clone())
                .or_default()
                .push(tx);
            let generation = self.retain_topic_subscription(&topic).await;
            return Subscription {
                topic,
                topic_id: None,
                receiver: rx,
                topic_ref_counts: Arc::clone(&self.topic_ref_counts),
                generation,
                topic_id_by_name: Arc::clone(&self.topic_id_by_name),
                subscribed_topic_ids: Arc::clone(&self.subscribed_topic_ids),
                publisher_topics: Arc::clone(&self.publisher_topics),
                group_topic_by_id: Arc::clone(&self.group_topic_by_id),
                plumtree: Arc::clone(&self.plumtree),
                group_preference_apply_locks: Arc::clone(&self.group_preference_apply_locks),
                topic_deliveries: Arc::clone(&self.topic_deliveries),
                local_topics: Arc::clone(&self.local_topics),
                topic_delivery: None,
                sender_id: 0,
                released: false,
                #[cfg(test)]
                drop_completed: Arc::clone(&self.drop_completed),
            };
        }

        self.register_dynamic_topic_priority(&topic, topic_id);
        let generation = {
            let _name_guard = self
                .group_preference_apply_locks
                .name_shard(&topic)
                .lock()
                .await;
            let _topic_guard = self
                .group_preference_apply_locks
                .shard(topic_id)
                .lock()
                .await;
            let generation = self.retain_topic_subscription(&topic).await;
            self.topic_id_by_name
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(topic.clone(), topic_id);
            self.register_group_topic_locked(&topic, topic_id).await;
            generation
        };
        #[cfg(test)]
        {
            let pause = self
                .subscribe_after_registration_pause
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some((entered, release)) = pause {
                entered.wait().await;
                release.wait().await;
            }
        }
        self.initialize_topic_peers(topic_id).await;

        let (tx, rx) = mpsc::channel(10_000);

        let active_generation = {
            let _name_guard = self
                .group_preference_apply_locks
                .name_shard(&topic)
                .lock()
                .await;
            let _topic_guard = self
                .group_preference_apply_locks
                .shard(topic_id)
                .lock()
                .await;
            let current_generation = self
                .topic_ref_counts
                .read()
                .await
                .get(&topic)
                .map(|state| state.generation);
            if current_generation == Some(generation) {
                self.subscribed_topic_ids
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(topic_id);
                true
            } else if current_generation.is_none() {
                self.plumtree
                    .set_topic_preferred_eager_set(topic_id, &[])
                    .await;
                force_close_topic_delivery(&self.topic_deliveries, topic_id);
                let _ = self.plumtree.unsubscribe(topic_id).await;
                false
            } else {
                // A newer subscription owns this topic. This stale generation
                // must not remove its SG receiver and preference.
                false
            }
        };
        if !active_generation {
            drop(tx);
            return Subscription {
                topic,
                topic_id: None,
                receiver: rx,
                topic_ref_counts: self.topic_ref_counts.clone(),
                generation,
                topic_id_by_name: Arc::clone(&self.topic_id_by_name),
                subscribed_topic_ids: Arc::clone(&self.subscribed_topic_ids),
                publisher_topics: Arc::clone(&self.publisher_topics),
                group_topic_by_id: Arc::clone(&self.group_topic_by_id),
                plumtree: Arc::clone(&self.plumtree),
                group_preference_apply_locks: Arc::clone(&self.group_preference_apply_locks),
                topic_deliveries: Arc::clone(&self.topic_deliveries),
                local_topics: Arc::clone(&self.local_topics),
                topic_delivery: None,
                sender_id: 0,
                released: false,
                #[cfg(test)]
                drop_completed: Arc::clone(&self.drop_completed),
            };
        }
        self.relay_fanout
            .ensure_registered(self.plumtree.as_ref(), topic_id);
        {
            let plumtree = Arc::clone(&self.plumtree);
            tokio::spawn(async move {
                if let Err(e) = plumtree.trigger_anti_entropy(topic_id).await {
                    tracing::debug!("subscribe-time anti-entropy trigger failed: {e}");
                }
            });
        }

        #[cfg(test)]
        Self::wait_test_pause(&self.subscribe_before_claim_pause).await;
        let _claim_name = self
            .group_preference_apply_locks
            .name_shard(&topic)
            .lock()
            .await;
        let _claim_topic = self
            .group_preference_apply_locks
            .shard(topic_id)
            .lock()
            .await;
        let still_current = self
            .topic_ref_counts
            .read()
            .await
            .get(&topic)
            .is_some_and(|state| state.generation == generation);
        if !still_current {
            drop(_claim_name);
            drop(_claim_topic);
            drop(tx);
            return Subscription {
                topic,
                topic_id: None,
                receiver: rx,
                topic_ref_counts: self.topic_ref_counts.clone(),
                generation,
                topic_id_by_name: Arc::clone(&self.topic_id_by_name),
                subscribed_topic_ids: Arc::clone(&self.subscribed_topic_ids),
                publisher_topics: Arc::clone(&self.publisher_topics),
                group_topic_by_id: Arc::clone(&self.group_topic_by_id),
                plumtree: Arc::clone(&self.plumtree),
                group_preference_apply_locks: Arc::clone(&self.group_preference_apply_locks),
                topic_deliveries: Arc::clone(&self.topic_deliveries),
                local_topics: Arc::clone(&self.local_topics),
                topic_delivery: None,
                sender_id: 0,
                released: false,
                #[cfg(test)]
                drop_completed: Arc::clone(&self.drop_completed),
            };
        }
        let claimed = Self::claim_topic_delivery(&self.topic_deliveries, &self.stats, topic_id, tx);
        if claimed.own {
            let contacts = Arc::clone(&self.contacts);
            let revocation_set = Arc::clone(&self.revocation_set);
            let group_identity = Arc::clone(&self.group_identity);
            let local_agent = Some(self.signing.agent_id);
            let mut setup = OwnerSetup {
                deliveries: Arc::clone(&self.topic_deliveries),
                topic_id,
                slot: Arc::clone(&claimed.slot),
                sender_id: claimed.sender_id,
                started: false,
                plumtree: Arc::clone(&self.plumtree),
                contacts: Arc::clone(&contacts),
                revocation_set: Arc::clone(&revocation_set),
                group_identity: Arc::clone(&group_identity),
                stats: Arc::clone(&self.stats),
                sub_topic: topic.clone(),
                local_agent,
                leaf_push_dedupe: Arc::clone(&self.leaf_push_dedupe),
            };
            #[cfg(test)]
            Self::wait_test_pause(&self.after_claim_pause).await;
            let plumtree_rx = self.plumtree.subscribe_ready(topic_id).await;
            claimed.slot.install_plumtree_rx(plumtree_rx);
            {
                let _drain = lock_std(&claimed.slot.drain);
                claimed.slot.pump_unstamped();
            }
            let stamped_rx = claimed.slot.take_stamped_rx().unwrap_or_else(|| {
                let (_, rx) = mpsc::unbounded_channel();
                rx
            });
            let slot = Arc::clone(&claimed.slot);
            let deliveries = Arc::clone(&self.topic_deliveries);
            let stats = Arc::clone(&self.stats);
            let sub_topic = topic.clone();
            let leaf_push_dedupe = Arc::clone(&self.leaf_push_dedupe);
            tokio::spawn(async move {
                run_delivery_forwarder(
                    slot,
                    deliveries,
                    topic_id,
                    stats,
                    contacts,
                    revocation_set,
                    group_identity,
                    sub_topic,
                    local_agent,
                    leaf_push_dedupe,
                    stamped_rx,
                )
                .await;
            });
            claimed.slot.mark_ready();
            setup.started = true;
            drop(_claim_name);
            drop(_claim_topic);
        } else {
            drop(_claim_name);
            drop(_claim_topic);
            claimed.admission.wait().await;
        }

        Subscription {
            topic,
            topic_id: Some(topic_id),
            receiver: rx,
            topic_ref_counts: self.topic_ref_counts.clone(),
            generation,
            topic_id_by_name: Arc::clone(&self.topic_id_by_name),
            subscribed_topic_ids: Arc::clone(&self.subscribed_topic_ids),
            publisher_topics: Arc::clone(&self.publisher_topics),
            group_topic_by_id: Arc::clone(&self.group_topic_by_id),
            plumtree: Arc::clone(&self.plumtree),
            group_preference_apply_locks: Arc::clone(&self.group_preference_apply_locks),
            topic_deliveries: Arc::clone(&self.topic_deliveries),
            local_topics: Arc::clone(&self.local_topics),
            topic_delivery: Some(Arc::clone(&claimed.slot)),
            sender_id: claimed.sender_id,
            released: false,
            #[cfg(test)]
            drop_completed: Arc::clone(&self.drop_completed),
        }
    }

    /// Publish a message to a topic.
    ///
    /// Network messages are signed with ML-DSA-65 and encoded in V2 format.
    /// `local:` topics stay on this daemon and do not produce wire frames.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding or signing fails.
    pub async fn publish(&self, topic: String, payload: Bytes) -> NetworkResult<()> {
        self.publish_with_fanout(topic, payload).await.map(|_| ())
    }

    /// Publish to a topic and return the eager-peer fan-out count.
    ///
    /// `0` means PlumTree handed the message to no remote eager peers
    /// (solo node, or every eligible peer cooled/excluded). Local ledger
    /// writes are a separate fact — this count is delivery opportunity.
    pub async fn publish_with_fanout(&self, topic: String, payload: Bytes) -> NetworkResult<u32> {
        let topic_id = TopicId::from_entity(topic.as_bytes());
        Ok(self
            .publish_topic_id_with_fanout_and_envelope(topic, topic_id, payload, SignedVersion::V2)
            .await?
            .fan_out)
    }

    /// Publish to a topic and return how many remote eager peers confirmed
    /// transport delivery (`FanoutCounts.succeeded`).
    ///
    /// [`Self::publish_with_fanout`] counts attempted dispatches, which can be
    /// non-zero when every eager send fails or times out.
    pub(crate) async fn publish_with_succeeded_fanout(
        &self,
        topic: String,
        payload: Bytes,
    ) -> NetworkResult<u32> {
        let topic_id = TopicId::from_entity(topic.as_bytes());
        Ok(self
            .publish_topic_id_with_fanout_and_envelope(topic, topic_id, payload, SignedVersion::V2)
            .await?
            .succeeded_fanout())
    }

    #[cfg(test)]
    pub(crate) async fn publish_with_observed_fanout(
        &self,
        topic: String,
        payload: Bytes,
    ) -> NetworkResult<(u32, Option<saorsa_gossip_pubsub::FanoutCounts>)> {
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let outcome = self
            .publish_topic_id_with_fanout_and_envelope(topic, topic_id, payload, SignedVersion::V2)
            .await?;
        Ok(outcome.observed_fanout())
    }

    /// Publish to a topic and return the signed V2 envelope bytes.
    ///
    /// ADR 0028: the authority relays the requester-authored predecessor
    /// envelope unchanged to active witnesses. The caller needs the exact V2
    /// wire bytes (including the requester's ML-DSA-65 signature) to offer to
    /// the authority for relay. Returns `None` only for `local:` topics.
    pub async fn publish_and_get_envelope(
        &self,
        topic: String,
        payload: Bytes,
    ) -> NetworkResult<Option<Bytes>> {
        let topic_id = TopicId::from_entity(topic.as_bytes());
        self.publish_topic_id_with_envelope(topic, topic_id, payload)
            .await
    }

    /// Publish to a topic with an explicit transport `TopicId`.
    ///
    /// The signed x0x payload still embeds `topic`; only the underlying
    /// PlumTree topic id is supplied by the caller.
    pub async fn publish_topic_id(
        &self,
        topic: String,
        topic_id: TopicId,
        payload: Bytes,
    ) -> NetworkResult<()> {
        self.publish_topic_id_with_envelope(topic, topic_id, payload)
            .await
            .map(|_| ())
    }

    #[cfg(test)]
    pub(crate) async fn publish_topic_id_with_fanout_for_test(
        &self,
        topic: String,
        topic_id: TopicId,
        payload: Bytes,
    ) -> NetworkResult<u32> {
        let outcome = self
            .publish_topic_id_with_fanout_and_envelope(topic, topic_id, payload, SignedVersion::V2)
            .await?;
        Ok(outcome.fan_out)
    }

    /// Publish to a topic with an explicit transport `TopicId`, returning the
    /// signed V2 envelope bytes (`None` only for `local:` topics).
    ///
    /// The signed x0x payload still embeds `topic`; only the underlying
    /// PlumTree topic id is supplied by the caller.
    pub async fn publish_topic_id_with_envelope(
        &self,
        topic: String,
        topic_id: TopicId,
        payload: Bytes,
    ) -> NetworkResult<Option<Bytes>> {
        self.publish_topic_id_with_fanout_and_envelope(topic, topic_id, payload, SignedVersion::V2)
            .await
            .map(|outcome| outcome.envelope)
    }

    /// Publish a topic-bound V3 inner envelope for the Signed KV pairing.
    ///
    /// This requires an author signing context and a network topic. It never
    /// falls back to V2 or unsigned local delivery. It does not register a
    /// compatibility topic, issue a grant, or enable legacy transport. Callers
    /// must separately establish the Signed policy and audited receive/apply
    /// path before adoption (ADR-0063). Existing publishers remain on V2.
    pub async fn publish_signed_kv_v3(
        &self,
        topic: String,
        payload: Bytes,
    ) -> NetworkResult<Bytes> {
        if is_local_topic(&topic) {
            return Err(NetworkError::SerializationError(
                "Signed KV V3 requires a network topic".to_string(),
            ));
        }
        let topic_id = TopicId::from_entity(topic.as_bytes());
        self.publish_topic_id_with_fanout_and_envelope(topic, topic_id, payload, SignedVersion::V3)
            .await?
            .envelope
            .ok_or_else(|| NetworkError::SerializationError("Missing V3 envelope".to_string()))
    }

    async fn estimated_local_publish_wire_bytes(&self, encoded_len: usize) -> u64 {
        let eager_ceiling = if self.participation().forwards_passthrough() {
            FULL_EAGER_DEGREE_CEILING
        } else {
            self.egress_config.leaf_max_eager_degree
        };
        let connected_peers = self.transport.connected_peer_ids().await.len();
        estimate_local_publish_wire_bytes(encoded_len, connected_peers, eager_ceiling)
    }

    pub(crate) async fn pace_upload(
        &self,
        upload_class: crate::network::upload_cap::UploadClass,
        estimated_bytes: u64,
    ) {
        if !self.network.upload_cap().is_enabled()
            || matches!(
                upload_class,
                crate::network::upload_cap::UploadClass::NeverWait
                    | crate::network::upload_cap::UploadClass::ForwardedGossip
            )
        {
            return;
        }
        let scaled_bytes = self
            .estimated_local_publish_wire_bytes(
                usize::try_from(estimated_bytes).unwrap_or(usize::MAX),
            )
            .await;
        self.network
            .upload_cap()
            .pace_local_publish(upload_class, scaled_bytes)
            .await;
    }

    pub(crate) async fn publish_topic_id_with_class(
        &self,
        topic: String,
        topic_id: TopicId,
        payload: Bytes,
        upload_class: crate::network::upload_cap::UploadClass,
        already_paced: bool,
    ) -> NetworkResult<()> {
        self.publish_topic_id_with_fanout_and_envelope_classed(
            topic,
            topic_id,
            payload,
            SignedVersion::V2,
            Some(upload_class),
            already_paced,
            None,
        )
        .await
        .map(|_| ())
    }

    /// Publish to `topic` through the standard classed V2 pipeline and
    /// concurrently send the same signed frame directly to `target` within
    /// `deadline`.
    pub(crate) async fn publish_with_target(
        &self,
        topic: String,
        payload: Bytes,
        target: PeerId,
        deadline: Duration,
    ) -> NetworkResult<TargetedPublishOutcome> {
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let outcome = self
            .publish_topic_id_with_fanout_and_envelope_classed(
                topic,
                topic_id,
                payload,
                SignedVersion::V2,
                None,
                false,
                Some((target, deadline)),
            )
            .await?;
        Ok(outcome.target.unwrap_or(TargetedPublishOutcome::Failed))
    }

    async fn publish_topic_id_with_fanout_and_envelope(
        &self,
        topic: String,
        topic_id: TopicId,
        payload: Bytes,
        version: SignedVersion,
    ) -> NetworkResult<PublishFanoutOutcome> {
        self.publish_topic_id_with_fanout_and_envelope_classed(
            topic, topic_id, payload, version, None, false, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_topic_id_with_fanout_and_envelope_classed(
        &self,
        topic: String,
        topic_id: TopicId,
        payload: Bytes,
        version: SignedVersion,
        upload_class_override: Option<crate::network::upload_cap::UploadClass>,
        already_paced: bool,
        target: Option<(PeerId, Duration)>,
    ) -> NetworkResult<PublishFanoutOutcome> {
        if is_local_topic(&topic) {
            self.publish_local(topic, payload).await?;
            return Ok(PublishFanoutOutcome {
                fan_out: 0,
                envelope: None,
                target: target.map(|_| TargetedPublishOutcome::Failed),
                observed_counts: None,
            });
        }

        #[cfg(test)]
        self.network.sim_note_publish(&topic, &payload);

        let ctx = &self.signing;
        let result = version
            .signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload)
            .and_then(|signing_payload| ctx.sign(&signing_payload))
            .and_then(|signature| {
                encode_signed(
                    version,
                    &ctx.agent_id,
                    &ctx.public_key_bytes,
                    &signature,
                    &topic,
                    &payload,
                )
            });
        let encoded = match result {
            Ok(encoded) => encoded,
            Err(err) => {
                self.stats.publish_failed.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };
        let envelope_bytes = Some(Bytes::clone(&encoded));

        self.register_dynamic_topic_priority(&topic, topic_id);
        let publish_class = if crate::network::upload_cap::is_never_wait_gossip_topic(&topic)
            || self.network.upload_cap().is_never_wait_topic(&topic_id)
        {
            crate::network::upload_cap::UploadClass::NeverWait
        } else {
            upload_class_override.unwrap_or(crate::network::upload_cap::UploadClass::BriefWait)
        };
        let payload_hash = *blake3::hash(encoded.as_ref()).as_bytes();
        self.network
            .upload_cap()
            .record_local_publish_class(payload_hash, publish_class);
        if !already_paced
            && self.network.upload_cap().is_enabled()
            && !matches!(
                publish_class,
                crate::network::upload_cap::UploadClass::NeverWait
                    | crate::network::upload_cap::UploadClass::ForwardedGossip
            )
        {
            let estimated_bytes = self.estimated_local_publish_wire_bytes(encoded.len()).await;
            self.network
                .upload_cap()
                .pace_local_publish(publish_class, estimated_bytes)
                .await;
        }
        if !self.participation().forwards_passthrough() {
            self.publisher_topics.record(topic_id, Instant::now());
        }
        self.local_publish_topics.insert(topic_id);
        self.register_group_topic(&topic, topic_id).await;
        self.initialize_topic_peers(topic_id).await;

        match self
            .publish_plumtree_and_pump(topic_id, encoded, target)
            .await
        {
            Ok((counts, target_outcome)) => {
                self.stats.publish_total.fetch_add(1, Ordering::Relaxed);
                crate::gossip::per_kind::per_kind_counters().record_published(MessageKind::Eager);
                #[cfg(test)]
                let counts = self.apply_fanout_counts_override(counts);
                let attempted = counts.map(|c| c.attempted).unwrap_or(0);
                let fan_out = u32::try_from(attempted).unwrap_or(u32::MAX);
                #[cfg(test)]
                let fan_out = self.apply_fanout_override(fan_out);
                Ok(PublishFanoutOutcome {
                    fan_out,
                    envelope: envelope_bytes,
                    target: target_outcome,
                    observed_counts: counts,
                })
            }
            Err(e) => {
                self.stats.publish_failed.fetch_add(1, Ordering::Relaxed);
                Err(NetworkError::ConnectionFailed(format!(
                    "PlumTree publish failed: {e}"
                )))
            }
        }
    }

    async fn publish_local(&self, topic: String, payload: Bytes) -> NetworkResult<()> {
        let message = PubSubMessage {
            topic: topic.clone(),
            payload,
            sender: Some(self.signing.agent_id),
            sender_public_key: Some(self.signing.public_key_bytes.clone()),
            verified: true,
            trust_level: None,
            raw_envelope: None,
        };
        let notification = PubSubNotification::bare(message);
        let mut topics = self.local_topics.write().await;
        if let Some(senders) = topics.get_mut(&topic) {
            senders.retain(|tx| match tx.try_send(notification.clone()) {
                Ok(()) => {
                    self.stats
                        .delivered_to_subscriber
                        .fetch_add(1, Ordering::Relaxed);
                    true
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.stats
                        .slow_subscriber_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    true
                }
                Err(mpsc::error::TrySendError::Closed(_)) => false,
            });
        }
        self.stats.publish_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Handle an incoming message from a peer, optionally with SG session
    /// provenance stamped from the frame's source connection.
    ///
    /// Leaf: refuse GRAFT-equivalent / eager / IHAVE / IWANT /
    /// anti-entropy frames for topics this node does not subscribe to, so
    /// PlumTree never creates pass-through state or eager-forwards them.
    /// Full nodes keep today's `handle_message` behaviour.
    ///
    /// Topic gates run on SG's public `inspect_message_header`, which
    /// recognizes both legacy postcard frames and key-cache v3 frames —
    /// v3 reaches the same inbound-by-topic counters, Leaf refusal, and
    /// relay fan-out validator registration as legacy. The reserved SG
    /// hop-local control topic stays internal to SG: x0x performs no topic
    /// accounting, Leaf gating, or relay registration on it.
    ///
    /// Only a `Some(session)` whose peer matches the dequeued peer reaches
    /// SG's authenticated dispatcher; legacy `None` frames use the ordinary
    /// dispatcher.
    pub async fn handle_incoming(
        &self,
        peer: PeerId,
        session: Option<saorsa_gossip_transport::AuthenticatedSession>,
        data: Bytes,
    ) {
        self.ensure_eager_ceiling().await;
        let inspected = saorsa_gossip_pubsub::inspect_message_header(&data);
        if let Some(header) = inspected.as_ref() {
            crate::gossip::per_kind::per_kind_counters().record_bus_dispatched(header.kind);
        }
        let ordinary_frame = inspected
            .as_ref()
            .filter(|header| !header.hop_local_control);
        if let Some(header) = ordinary_frame {
            self.inbound_by_topic.record(header, data.len() as u64);
        } else if inspected.is_some() {
            self.inbound_hop_local_control.record(data.len() as u64);
        }
        if self.refuse_leaf_unsubscribed_passthrough(ordinary_frame, &data) {
            // sg refuses the same topic and sends the rate-limited PRUNE that
            // stops the sender's EAGER push (#2487). A topic in the publisher
            // window is not refused in sg, so it must not reach sg here.
            if ordinary_frame.is_some_and(|header| {
                header.kind == MessageKind::Eager
                    && !self
                        .publisher_topics
                        .allows_iwant(&header.topic, Instant::now())
            }) {
                if let Err(e) = self.dispatch_inbound(peer, session, data).await {
                    tracing::debug!(
                        "refused EAGER dispatch from {}: {e}",
                        crate::logging::LogPeerId::from(peer)
                    );
                }
            }
            return;
        }
        // #674 C2/C3: first sight of a topic id on the inbound path
        // installs the relay fan-out composite validator. On a Full relay
        // this is the ONLY way an unconsumed topic (never passed through
        // subscribe/unsubscribe) gets the lazy-forward verdict — sg creates
        // topic state from inbound frames directly. One read-locked set
        // lookup per frame; the write path runs once per topic.
        //
        // sg drops a frame from a peer outside the group's roster and prunes
        // the sender. That frame must not install a validator or make the
        // sender count as a mesh neighbour.
        let foreign = ordinary_frame.is_some_and(|header| {
            header.kind == MessageKind::Eager
                && self.group_delivery.may_be_foreign(&header.topic)
                && super::relay_fanout::eager_frame_topic_name(&data)
                    .is_some_and(|name| self.group_delivery.is_foreign(name, &header.topic, &peer))
        });
        let peer_refused = (foreign && self.group_delivery.enforces())
            || ordinary_frame
                .is_some_and(|header| !self.group_delivery.admits_inbound(&header.topic, &peer));
        if let Some(header) = ordinary_frame.filter(|_| !peer_refused) {
            self.relay_fanout
                .ensure_registered(self.plumtree.as_ref(), header.topic);
        }
        // Legacy-only diagnostics (#656): the postcard IWANT decode below
        // does not understand v3 envelopes, so v3 repair traffic stays
        // uncounted until SG exposes a bounded wire-inspection helper.
        let _repair_scope =
            if ordinary_frame.is_some_and(|header| header.kind == MessageKind::IWant) {
                self.transport.track_iwant(peer, &data)
            } else {
                None
            };
        let hop_local = inspected
            .as_ref()
            .is_some_and(|header| header.hop_local_control);
        let dispatch_result = if hop_local {
            self.dispatch_and_drain_recovered(peer, session, data).await
        } else if let Some(topic) = ordinary_frame.map(|header| header.topic) {
            let frame = self.live_topic_delivery(topic).map(|_| Bytes::clone(&data));
            let mut drain = self.producer_drain(topic, frame);
            let dispatch = self.dispatch_inbound(peer, session, data);
            let result = if foreign {
                self.group_delivery.as_foreign(topic, peer, dispatch).await
            } else {
                dispatch.await
            };
            #[cfg(test)]
            Self::wait_test_pause(&self.after_producer_pause).await;
            // `Ok` is not admission. A replay, a post-verify duplicate, and
            // a validator drop also return `Ok` and queue nothing. The
            // drain stamps only a sole producer's single payload.
            drain.finish(result.is_ok());
            result
        } else {
            self.dispatch_inbound(peer, session, data).await
        };
        if let Err(e) = dispatch_result {
            tracing::warn!(
                "Failed to handle PlumTree pubsub message from {}: {e}",
                crate::logging::LogPeerId::from(peer)
            );
        } else if !peer_refused
            // The dispatch may have classified the topic, or the roster changed.
            && ordinary_frame
                .is_none_or(|header| self.group_delivery.admits(&header.topic, &peer))
        {
            let is_mesh_peer = {
                let sub = self
                    .subscribed_topic_ids
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if hop_local {
                    !sub.is_empty()
                } else {
                    ordinary_frame.is_some_and(|header| sub.contains(&header.topic))
                }
            };
            if is_mesh_peer {
                self.record_plumtree_mesh_peer(peer);
            }
        }
    }

    async fn dispatch_inbound(
        &self,
        peer: PeerId,
        session: Option<saorsa_gossip_transport::AuthenticatedSession>,
        data: Bytes,
    ) -> Result<(), anyhow::Error> {
        let result = match session {
            Some(session) if session.peer == peer => {
                self.plumtree
                    .handle_authenticated_message(session, data)
                    .await
            }
            Some(mismatched) => Err(anyhow::anyhow!(
                "session token peer {} does not match dequeued peer {}",
                mismatched.peer,
                peer
            )),
            None => self.plumtree.handle_message(peer, data).await,
        };
        #[cfg(test)]
        self.transport.test_event_notify.notify_waiters();
        result
    }

    async fn dispatch_and_drain_recovered(
        &self,
        peer: PeerId,
        session: Option<saorsa_gossip_transport::AuthenticatedSession>,
        data: Bytes,
    ) -> Result<(), anyhow::Error> {
        let mut omit = self.recovery_omit();
        let result = self.dispatch_inbound(peer, session, data).await;
        omit.finish();
        result
    }

    #[cfg(test)]
    async fn wait_test_pause(
        pause: &std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    ) {
        let gates = pause
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some((entered, release)) = gates {
            entered.wait().await;
            release.wait().await;
        }
    }

    fn live_topic_delivery(&self, topic_id: TopicId) -> Option<Arc<TopicDelivery>> {
        live_slot(&self.topic_deliveries, topic_id)
    }

    fn producer_drain(&self, topic: TopicId, frame: Option<Bytes>) -> ProducerDrain {
        let counter = {
            let mut map = lock_std(&self.topic_producers);
            let counter = map
                .entry(topic)
                .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
                .clone();
            counter.fetch_add(1, Ordering::AcqRel);
            counter
        };
        let slot = live_slot(&self.topic_deliveries, topic);
        if let Some(slot) = &slot {
            let _drain = lock_std(&slot.drain);
            slot.pump_unstamped();
        }
        ProducerDrain {
            armed: true,
            topic,
            deliveries: Arc::clone(&self.topic_deliveries),
            slot,
            frame,
            recovery: Arc::clone(&self.recovery_producers),
            flight: Some(ProducerFlight {
                map: Arc::clone(&self.topic_producers),
                topic,
                counter,
            }),
            #[cfg(test)]
            reads: Arc::clone(&self.admitted_transport_id_reads),
        }
    }

    fn recovery_omit(&self) -> RecoveryOmit {
        self.recovery_producers.fetch_add(1, Ordering::AcqRel);
        RecoveryOmit {
            armed: true,
            deliveries: Arc::clone(&self.topic_deliveries),
            depth: Arc::clone(&self.recovery_producers),
        }
    }

    async fn publish_plumtree_and_pump(
        &self,
        topic_id: TopicId,
        encoded: Bytes,
        target: Option<(PeerId, Duration)>,
    ) -> Result<
        (
            Option<saorsa_gossip_pubsub::FanoutCounts>,
            Option<TargetedPublishOutcome>,
        ),
        anyhow::Error,
    > {
        let mut drain = self.producer_drain(topic_id, None);
        #[cfg(test)]
        Self::wait_test_pause(&self.before_admission_pause).await;
        let result = match target {
            Some((peer, deadline)) => self
                .plumtree
                .publish_local_with_target(topic_id, encoded, peer, deadline)
                .await
                .map(|targeted| (Some(targeted.fanout), Some(targeted.target))),
            None => self
                .plumtree
                .publish_with_fanout(topic_id, encoded)
                .await
                .map(|counts| (counts, None)),
        };
        #[cfg(test)]
        Self::wait_test_pause(&self.after_publish_pause).await;
        #[cfg(test)]
        Self::wait_test_pause(&self.after_producer_pause).await;
        drain.finish(false);
        result
    }

    fn claim_topic_delivery(
        deliveries: &TopicDeliveryMap,
        stats: &Arc<PubSubStats>,
        topic_id: TopicId,
        tx: mpsc::Sender<PubSubNotification>,
    ) -> ClaimedDelivery {
        let mut map = lock_std(deliveries);
        if let Some(slot) = map.get(&topic_id).cloned() {
            if slot.alive.load(Ordering::Acquire) {
                let (sender_id, admission) = slot.insert(tx, true);
                return ClaimedDelivery {
                    slot,
                    sender_id,
                    own: false,
                    admission,
                };
            }
            map.remove(&topic_id);
        }
        let slot = TopicDelivery::new(Arc::clone(stats));
        let (sender_id, admission) = slot.insert(tx, false);
        map.insert(topic_id, Arc::clone(&slot));
        ClaimedDelivery {
            slot,
            sender_id,
            own: true,
            admission,
        }
    }

    fn refuse_leaf_unsubscribed_passthrough(
        &self,
        header: Option<&saorsa_gossip_pubsub::InspectedMessageHeader>,
        data: &[u8],
    ) -> bool {
        let Some(header) = header else {
            return false;
        };
        let subscribed = self
            .subscribed_topic_ids
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&header.topic);
        if !leaf_refuses_unsubscribed_passthrough(self.participation(), subscribed, header.kind) {
            return false;
        }
        if header.kind == MessageKind::IWant
            && self
                .publisher_topics
                .allows_iwant(&header.topic, Instant::now())
        {
            return false;
        }
        self.unsubscribed_refused_frames
            .fetch_add(1, Ordering::Relaxed);
        self.unsubscribed_refused_bytes
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        if matches!(
            header.kind,
            MessageKind::Eager | MessageKind::IHave | MessageKind::IWant
        ) {
            self.unsubscribed_refused_graft_equiv
                .fetch_add(1, Ordering::Relaxed);
        }
        tracing::debug!(
            topic = %header.topic,
            kind = ?header.kind,
            bytes = data.len(),
            "Leaf refused unsubscribed PlumTree pass-through frame (#380 C0)"
        );
        true
    }

    /// Get the number of active subscriptions (topics with at least one subscriber).
    pub async fn subscription_count(&self) -> usize {
        self.topic_ref_counts.read().await.len()
    }

    /// Unsubscribe from a topic, removing all subscriptions.
    pub async fn unsubscribe(&self, topic: &str) {
        let _name_guard = self
            .group_preference_apply_locks
            .name_shard(topic)
            .lock()
            .await;
        if is_local_topic(topic) {
            self.topic_ref_counts.write().await.remove(topic);
            self.local_topics.write().await.remove(topic);
            return;
        }
        let stored_id = self
            .topic_id_by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(topic)
            .copied();
        let topic_id = stored_id.unwrap_or_else(|| TopicId::from_entity(topic.as_bytes()));
        let _topic_guard = self
            .group_preference_apply_locks
            .shard(topic_id)
            .lock()
            .await;
        self.topic_ref_counts.write().await.remove(topic);
        self.topic_id_by_name
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(topic);
        self.publisher_topics
            .note_unsubscribed(topic_id, Instant::now());
        self.subscribed_topic_ids
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&topic_id);
        // Close local senders while this topic lock is still held, so a
        // resubscribe cannot join a receiver that PlumTree is about to drop.
        force_close_topic_delivery(&self.topic_deliveries, topic_id);
        self.clear_group_topic_preference_locked(topic_id).await;
        if let Err(e) = self.plumtree.unsubscribe(topic_id).await {
            tracing::debug!("PlumTree unsubscribe failed for topic '{topic}': {e}");
        }
    }

    /// Unsubscribe `topic` from PlumTree only when no local subscriber remains.
    pub(crate) async fn unsubscribe_if_unused(&self, topic: &str) {
        let _name_guard = self
            .group_preference_apply_locks
            .name_shard(topic)
            .lock()
            .await;
        if self.topic_ref_counts.read().await.contains_key(topic) {
            return;
        }
        if is_local_topic(topic) {
            self.local_topics.write().await.remove(topic);
            return;
        }
        let stored_id = self
            .topic_id_by_name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(topic)
            .copied();
        let topic_id = stored_id.unwrap_or_else(|| TopicId::from_entity(topic.as_bytes()));
        let _topic_guard = self
            .group_preference_apply_locks
            .shard(topic_id)
            .lock()
            .await;
        if self.topic_ref_counts.read().await.contains_key(topic) {
            return;
        }
        self.topic_id_by_name
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(topic);
        self.publisher_topics
            .note_unsubscribed(topic_id, Instant::now());
        self.subscribed_topic_ids
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&topic_id);
        force_close_topic_delivery(&self.topic_deliveries, topic_id);
        self.clear_group_topic_preference_locked(topic_id).await;
        if let Err(e) = self.plumtree.unsubscribe(topic_id).await {
            tracing::debug!("PlumTree unsubscribe failed for topic '{topic}': {e}");
        }
    }

    pub(crate) fn gossip_neighbour_notifier(&self) -> Arc<GossipNeighbourSignal> {
        Arc::clone(&self.gossip_neighbour_signal)
    }

    fn record_plumtree_mesh_peer(&self, peer: PeerId) {
        self.plumtree_mesh_peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(peer);
        let change = {
            let mut tracker = self
                .gossip_neighbour_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tracker.note_neighbour(peer, Instant::now())
        };
        self.gossip_neighbour_signal.notify(change);
    }

    /// Re-initialize PlumTree peers for all locally subscribed topics.
    ///
    /// This ensures that newly connected peers are added to the eager set
    /// for existing topics. Without this, a peer that connects after a topic
    /// is subscribed would never receive messages on that topic from this node.
    pub async fn refresh_topic_peers(&self) {
        self.refresh_topic_peers_with_active_view(&[]).await;
    }

    pub(crate) async fn refresh_topic_peers_with_active_view(&self, active_view: &[PeerId]) {
        self.refresh_group_admissions().await;
        let peers: Vec<PeerId> = self.transport.connected_peer_ids().await;

        let subscribed: Vec<String> = self.topic_ref_counts.read().await.keys().cloned().collect();
        if !peers.is_empty() && !subscribed.is_empty() {
            tracing::debug!(
                "[4/6 pubsub] refresh_topic_peers: {} connected peers, {} subscribed topics",
                peers.len(),
                subscribed.len()
            );
        }
        let subscribed_ids: HashSet<TopicId> = self
            .subscribed_topic_ids
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // The transport plane is one snapshot for this pass. Rank it once:
        // ant-quic's cache selectors clone and sort every cached peer.
        let mut ordered_peers = None;
        for topic_id in &subscribed_ids {
            self.apply_topic_peers_from_snapshot(*topic_id, &peers, &mut ordered_peers)
                .await;
        }

        // Notify after subscribed topics (including IDENTITY_ANNOUNCE_TOPIC) have
        // updated PlumTree membership, and before the passthrough early return
        // so Leaf nodes also trigger re-announce on new gossip neighbours.
        // Only confirmed PlumTree topic-mesh peers and connected HyParView
        // active-view peers count as gossip neighbours (not transport-only peers).
        let connected_set: HashSet<PeerId> = peers.iter().copied().collect();
        let gossip_neighbours = {
            let mut mesh = self
                .plumtree_mesh_peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            mesh.retain(|peer| connected_set.contains(peer));
            if subscribed_ids.is_empty() {
                Vec::new()
            } else {
                let mut neighbours: Vec<PeerId> = mesh.iter().copied().collect();
                let mut seen: HashSet<PeerId> = neighbours.iter().copied().collect();
                for &peer in active_view {
                    if connected_set.contains(&peer) && seen.insert(peer) {
                        neighbours.push(peer);
                    }
                }
                neighbours
            }
        };
        let change = {
            let mut tracker = self
                .gossip_neighbour_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tracker.update(&gossip_neighbours, Instant::now())
        };
        self.gossip_neighbour_signal.notify(change);

        if !self.participation().forwards_passthrough() {
            return;
        }
        self.passthrough_refresh_runs
            .fetch_add(1, Ordering::Relaxed);

        let all_plumtree_topics = self.known_plumtree_topics().await;
        for topic_id in all_plumtree_topics {
            if !subscribed_ids.contains(&topic_id) {
                self.apply_topic_peers_from_snapshot(topic_id, &peers, &mut ordered_peers)
                    .await;
            }
        }
    }

    async fn apply_topic_peers_from_snapshot(
        &self,
        topic_id: TopicId,
        connected_peers: &[PeerId],
        ordered_peers: &mut Option<TopicMembership>,
    ) {
        self.ensure_eager_ceiling().await;
        let membership = refresh_ordered_peers(connected_peers, ordered_peers, |peers| {
            self.topic_membership(peers)
        })
        .await;
        self.set_ordered_topic_peers(topic_id, membership).await;
    }

    async fn apply_topic_peers(&self, topic_id: TopicId, peers: Vec<PeerId>) {
        self.ensure_eager_ceiling().await;
        let membership = self.topic_membership(peers).await;
        self.set_ordered_topic_peers(topic_id, membership).await;
    }

    async fn set_ordered_topic_peers(&self, topic_id: TopicId, membership: TopicMembership) {
        #[cfg(test)]
        self.refreshed_topic_ids
            .lock()
            .expect("refresh log")
            .push(topic_id);
        self.apply_topic_membership(topic_id, membership).await;
    }

    async fn known_plumtree_topics(&self) -> Vec<TopicId> {
        #[cfg(test)]
        {
            if let Some(topics) = self
                .known_topic_override
                .lock()
                .expect("topic override")
                .clone()
            {
                return topics;
            }
        }
        self.plumtree.all_topic_ids().await
    }

    #[cfg(test)]
    fn take_refreshed_topic_ids(&self) -> Vec<TopicId> {
        std::mem::take(&mut *self.refreshed_topic_ids.lock().expect("refresh log"))
    }

    #[cfg(test)]
    fn set_known_plumtree_topics_for_test(&self, topics: Vec<TopicId>) {
        *self.known_topic_override.lock().expect("topic override") = Some(topics);
    }

    #[cfg(test)]
    async fn set_topic_peers_for_test(&self, topic_id: TopicId, peers: Vec<PeerId>) {
        self.plumtree.set_topic_peers(topic_id, peers).await;
    }

    fn register_dynamic_topic_priority(&self, topic_name: &str, topic_id: TopicId) {
        if crate::network::upload_cap::is_never_wait_gossip_topic(topic_name) {
            self.network
                .upload_cap()
                .register_never_wait_topic(topic_id);
        }
        let priority = classify_x0x_topic(topic_name);
        self.plumtree
            .admission()
            .registry()
            .register(topic_id, priority);
    }

    pub(crate) fn topic_priority_for(&self, topic: &TopicId) -> TopicPriority {
        self.plumtree.admission().registry().priority_for(topic)
    }

    async fn initialize_topic_peers(&self, topic: TopicId) {
        // This path also creates the topic, so the composite must exist
        // before any inbound frame can admit.
        self.relay_fanout
            .ensure_registered(self.plumtree.as_ref(), topic);
        self.ensure_eager_ceiling().await;
        let peers: Vec<PeerId> = self.transport.connected_peer_ids().await;
        let membership = self.topic_membership(peers).await;
        if self.participation().forwards_passthrough() {
            let membership = self.admitted_membership(topic, membership);
            let _topic_guard = self.group_preference_apply_locks.shard(topic).lock().await;
            // Add-only seed: a publish never prunes members or their
            // IWANT/cooling state.
            self.plumtree
                .initialize_topic_peers(topic, membership.into_pre_807_order())
                .await;
            self.apply_group_preference_locked(topic, &[], &[]).await;
            return;
        }
        self.apply_topic_membership(topic, membership).await;
    }

    pub(crate) async fn refresh_subscribed_topic_id(&self, topic: &str, topic_id: TopicId) {
        self.register_dynamic_topic_priority(topic, topic_id);
        self.initialize_topic_peers(topic_id).await;
        let peers: Vec<PeerId> = self.transport.connected_peer_ids().await;
        self.apply_topic_peers(topic_id, peers).await;
    }

    /// Prefer one connected Full/bootstrap peer at the front of the
    /// eager set for the given topics (durable ACK inbox + bus only).
    ///
    /// Does not walk unsubscribed pass-through topics and does not re-enable
    /// GRAFT piggyback on topics the node is not subscribed to.
    pub async fn prefer_one_full_bootstrap_eager(&self, topic_ids: &[TopicId]) {
        if topic_ids.is_empty() {
            return;
        }
        let plane: Vec<[u8; 32]> = self
            .transport
            .connected_peer_ids()
            .await
            .into_iter()
            .map(|peer| *peer.as_bytes())
            .collect();
        self.apply_preferred_eager_peer(plane, topic_ids).await;
    }

    pub(crate) fn note_dm_inbox_owner(&self, topic_id: TopicId, owner: MachineId) {
        lock_std(&self.dm_inbox_owners).note(topic_id, PeerId::new(owner.0));
    }

    fn dm_inbox_owner_on_plane(&self, topic_id: TopicId, plane: &[PeerId]) -> Option<PeerId> {
        let owner = lock_std(&self.dm_inbox_owners).get(&topic_id)?;
        plane.contains(&owner).then_some(owner)
    }

    pub(crate) async fn ensure_subscribed_topic_id(&self, topic: &str, topic_id: TopicId) {
        // #396: take the holds write lock first and re-check the refcount
        // under it, so exactly one warmer creates a hold per topic.
        let mut holds = self.membership_holds.write().await;
        if self.topic_ref_counts.read().await.contains_key(topic) {
            drop(holds);
            self.refresh_subscribed_topic_id(topic, topic_id).await;
            return;
        }
        if holds.contains_key(topic) {
            drop(holds);
            self.refresh_subscribed_topic_id(topic, topic_id).await;
            return;
        }
        let mut sub = self.subscribe_topic_id(topic.to_string(), topic_id).await;
        let hold = tokio::spawn(async move { while sub.recv().await.is_some() {} });
        holds.insert(topic.to_string(), hold);
        drop(holds);
        self.refresh_subscribed_topic_id(topic, topic_id).await;
    }

    pub(crate) fn set_skip_legacy_dm_bus(&self, skip: bool) {
        self.relay_fanout.set_skip_legacy_dm_bus(skip);
    }

    pub(crate) fn skip_legacy_dm_bus(&self) -> bool {
        self.relay_fanout.skip_legacy_dm_bus()
    }

    /// sg refused-topic counters (#2487) for `GET /diagnostics/gossip`.
    #[must_use]
    pub fn refused_topic_stats(&self) -> RefusedTopicStats {
        let wave2 = self.plumtree.wave2_stats();
        RefusedTopicStats {
            prune_sent: wave2.refused_topic_prune_sent,
            dropped: wave2.refused_topic_dropped,
        }
    }

    #[cfg(test)]
    pub(crate) fn wire_prune_received_for_test(&self) -> u64 {
        self.plumtree.wave2_stats().wire_prune_received
    }

    #[cfg(test)]
    pub(crate) async fn plumtree_topic_ids(&self) -> Vec<TopicId> {
        self.plumtree.all_topic_ids().await
    }

    #[cfg(test)]
    pub(crate) async fn is_topic_subscribed(&self, topic: &str) -> bool {
        self.topic_ref_counts.read().await.contains_key(topic)
    }

    #[cfg(test)]
    pub(crate) async fn membership_hold_count(&self) -> usize {
        self.membership_holds.read().await.len()
    }

    async fn apply_preferred_eager_peer(&self, plane: Vec<[u8; 32]>, topic_ids: &[TopicId]) {
        let peers = plane.into_iter().map(PeerId::new).collect::<Vec<_>>();
        for topic_id in topic_ids {
            self.apply_topic_peers(*topic_id, peers.clone()).await;
        }
    }

    async fn topic_membership(&self, peers: Vec<PeerId>) -> TopicMembership {
        let mut coordinators = Vec::new();
        let mut relays = Vec::new();
        if let Some(cache) = self.network.bootstrap_cache() {
            // Fetch all candidates before tie-breaking. Truncating a HashMap-
            // derived candidate list to six first would make the choice flap.
            coordinators = cache
                .select_coordinators(usize::MAX)
                .await
                .into_iter()
                .filter(|peer| peer.capabilities.supports_coordination)
                .map(|peer| peer.peer_id.0)
                .collect();
            relays = cache
                .select_relay_peers(usize::MAX)
                .await
                .into_iter()
                .filter(|peer| peer.capabilities.supports_relay)
                .map(|peer| peer.peer_id.0)
                .collect();
        }
        let mut plane = peers;
        plane.sort_by_key(|peer| *peer.as_bytes());
        plane.dedup();
        let plane_ids = plane
            .iter()
            .map(|peer| *peer.as_bytes())
            .collect::<Vec<_>>();
        let preferred_candidates = select_full_bootstrap_eager_candidates(
            &plane_ids,
            &coordinators,
            &relays,
            &self.network.config().pinned_bootstrap_peers,
        )
        .into_iter()
        .map(PeerId::new)
        .collect();
        TopicMembership {
            full: plane,
            preferred_candidates,
        }
    }

    /// Drop peers outside the roster, so that a refused bootstrap peer never
    /// takes a preferred eager seat.
    fn admitted_membership(
        &self,
        topic_id: TopicId,
        mut membership: TopicMembership,
    ) -> TopicMembership {
        if self.group_delivery.enforces() {
            for peers in [&mut membership.full, &mut membership.preferred_candidates] {
                peers.retain(|peer| self.group_delivery.admits(&topic_id, peer));
            }
        }
        membership
    }

    /// saorsa-gossip's health and cooling choices win: x0x must never retry
    /// a cooling preferred peer destructively. When the primary candidate
    /// stays lazy (cooling or score-ineligible), fall back down the ranked
    /// connected Full/bootstrap candidates so Leaf DM/ACK publishes do not
    /// lose their relay eager seat to Leaf bystanders.
    async fn apply_topic_membership(&self, topic_id: TopicId, membership: TopicMembership) {
        let membership = self.admitted_membership(topic_id, membership);
        let _topic_guard = self
            .group_preference_apply_locks
            .shard(topic_id)
            .lock()
            .await;
        if self.participation().forwards_passthrough() {
            self.plumtree
                .set_topic_peers(topic_id, membership.into_pre_807_order())
                .await;
            self.apply_group_preference_locked(topic_id, &[], &[]).await;
            return;
        }
        let owner = self.dm_inbox_owner_on_plane(topic_id, &membership.full);
        let mut candidates = Vec::with_capacity(
            membership.preferred_candidates.len() + usize::from(owner.is_some()),
        );
        if let Some(owner) = owner {
            candidates.push(owner);
        }
        for peer in membership.preferred_candidates {
            if !candidates.contains(&peer) {
                candidates.push(peer);
            }
        }
        if self.group_topic_by_id.read().await.contains_key(&topic_id) {
            // Refresh membership without a preference so the stored roster
            // preference survives until the group preference is applied.
            self.plumtree
                .set_topic_peers(topic_id, membership.full.clone())
                .await;
            self.apply_group_preference_locked(topic_id, &candidates, &membership.full)
                .await;
        } else {
            if candidates.is_empty() {
                self.plumtree
                    .set_topic_peers_with_preferred_eager(topic_id, membership.full, None)
                    .await;
                return;
            }
            let primary = candidates[0];
            let mut full = Some(membership.full);
            let last_index = candidates.len() - 1;
            let mut promoted = None;
            for (index, candidate) in candidates.iter().copied().enumerate() {
                let connected = if index == last_index {
                    full.take().unwrap_or_default()
                } else {
                    full.as_ref().cloned().unwrap_or_default()
                };
                if self
                    .plumtree
                    .set_topic_peers_with_preferred_eager(topic_id, connected, Some(candidate))
                    .await
                {
                    promoted = Some(candidate);
                    break;
                }
            }
            match promoted {
                Some(fallback) if fallback != primary => {
                    tracing::debug!(
                        topic = ?topic_id,
                        primary = ?(*primary.as_bytes()),
                        fallback = ?(*fallback.as_bytes()),
                        "primary preferred eager peer stays lazy (cooling/eligibility); promoted fallback Full/bootstrap peer"
                    );
                }
                None => {
                    tracing::debug!(
                        topic = ?topic_id,
                        preferred = ?(*primary.as_bytes()),
                        candidates = candidates.len(),
                        "#774: preferred Full/bootstrap peer stays lazy (cooling/eligibility); no retry"
                    );
                }
                Some(_) => {}
            }
        }
    }

    /// `bootstrap` is ranked. The first candidate that saorsa-gossip holds
    /// eager shares the capped preference with the roster; if none is eligible
    /// the primary keeps the preference.
    async fn apply_group_preference_locked(
        &self,
        topic_id: TopicId,
        bootstrap: &[PeerId],
        members: &[PeerId],
    ) {
        if !self.group_topic_by_id.read().await.contains_key(&topic_id) {
            return;
        }
        let cap = self.group_preferred_eager_cap();
        let connected = self.transport.connected_peer_ids().await;
        let roster = self.ranked_roster_peers(topic_id, &connected).await;
        let candidates: Vec<PeerId> = bootstrap
            .iter()
            .copied()
            .filter(|peer| connected.contains(peer))
            .collect();
        let preference = |bootstrap: Option<PeerId>, rejected: &[PeerId]| {
            let mut preferred = Vec::with_capacity(cap);
            for peer in bootstrap.into_iter().chain(
                roster
                    .iter()
                    .copied()
                    .filter(|peer| !rejected.contains(peer)),
            ) {
                if preferred.len() >= cap {
                    break;
                }
                if !preferred.contains(&peer) {
                    preferred.push(peer);
                }
            }
            preferred
        };
        let primary = preference(candidates.first().copied(), &[]);
        self.plumtree
            .set_topic_preferred_eager_set(topic_id, &primary)
            .await;
        if cap == 0 || candidates.len() < 2 {
            return;
        }
        for (index, candidate) in candidates.iter().copied().enumerate() {
            let preferred = preference(Some(candidate), &candidates[..index]);
            if index > 0 {
                self.plumtree
                    .set_topic_preferred_eager_set(topic_id, &preferred)
                    .await;
            }
            // Only the singular call reports whether a peer is eager, and it
            // overwrites the preferred set. Candidate and roster are seated
            // first so that it causes no churn; the full set is then put back.
            let is_eager = self
                .plumtree
                .set_topic_peers_with_preferred_eager(topic_id, members.to_vec(), Some(candidate))
                .await;
            if is_eager {
                self.plumtree
                    .set_topic_preferred_eager_set(topic_id, &preferred)
                    .await;
                if index > 0 {
                    tracing::debug!(
                        topic = ?topic_id,
                        primary = ?(*candidates[0].as_bytes()),
                        fallback = ?(*candidate.as_bytes()),
                        "group topic primary Full/bootstrap peer stays lazy (cooling/eligibility); promoted fallback"
                    );
                }
                return;
            }
        }
        self.plumtree
            .set_topic_preferred_eager_set(topic_id, &primary)
            .await;
    }
}

#[derive(Clone)]
struct TopicMembership {
    full: Vec<PeerId>,
    preferred_candidates: Vec<PeerId>,
}

#[derive(Default)]
struct DmInboxOwnerRegistry {
    owners: HashMap<TopicId, PeerId>,
    order: VecDeque<TopicId>,
}

impl DmInboxOwnerRegistry {
    const CAP: usize = 512;

    fn note(&mut self, topic: TopicId, owner: PeerId) {
        if !self.owners.contains_key(&topic) {
            if self.order.len() >= Self::CAP {
                if let Some(evicted) = self.order.pop_front() {
                    self.owners.remove(&evicted);
                }
            }
            self.order.push_back(topic);
        }
        self.owners.insert(topic, owner);
    }

    fn get(&self, topic: &TopicId) -> Option<PeerId> {
        self.owners.get(topic).copied()
    }
}

impl TopicMembership {
    fn into_pre_807_order(self) -> Vec<PeerId> {
        let mut peers = self.full;
        if let Some(preferred) = self.preferred_candidates.first().copied() {
            peers.retain(|peer| *peer != preferred);
            peers.insert(0, preferred);
        }
        peers
    }
}

async fn refresh_ordered_peers<T, F, Fut>(
    connected_peers: &[PeerId],
    ordered_peers: &mut Option<T>,
    order: F,
) -> T
where
    T: Clone,
    F: FnOnce(Vec<PeerId>) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    match ordered_peers {
        Some(peers) => peers.clone(),
        None => {
            let peers = order(connected_peers.to_vec()).await;
            *ordered_peers = Some(peers.clone());
            peers
        }
    }
}

const MAX_PREFERRED_EAGER_CANDIDATES: usize = 8;

pub(crate) fn select_full_bootstrap_eager_candidates(
    plane: &[[u8; 32]],
    coordinators: &[[u8; 32]],
    relays: &[[u8; 32]],
    pinned: &std::collections::HashSet<[u8; 32]>,
) -> Vec<[u8; 32]> {
    let connected: std::collections::HashSet<[u8; 32]> = plane.iter().copied().collect();
    let mut selected = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let mut push_sorted = |mut ids: Vec<[u8; 32]>| {
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            if selected.len() >= MAX_PREFERRED_EAGER_CANDIDATES {
                break;
            }
            if connected.contains(&id) && seen.insert(id) {
                selected.push(id);
            }
        }
    };

    push_sorted(coordinators.to_vec());
    push_sorted(relays.to_vec());
    push_sorted(
        plane
            .iter()
            .copied()
            .filter(|id| pinned.contains(id))
            .collect(),
    );
    selected
}

#[cfg(test)]
pub(crate) fn select_one_full_bootstrap_eager_peer(
    plane: &[[u8; 32]],
    coordinators: &[[u8; 32]],
    relays: &[[u8; 32]],
    pinned: &std::collections::HashSet<[u8; 32]>,
) -> Option<[u8; 32]> {
    select_full_bootstrap_eager_candidates(plane, coordinators, relays, pinned)
        .into_iter()
        .next()
}

/// Why a payload did not become a subscriber message.
enum DeliveryVerdict {
    Delivered(PubSubMessage),
    /// Malformed, unsigned, or unverified. Counted as `incoming_decode_failed`.
    Rejected,
    /// Revoked or Blocked. Counted as `incoming_sender_refused`.
    Refused(AgentId),
    /// Valid frame dropped during revocation resync (#1116).
    /// Not queued. Counted as `incoming_withheld`.
    Withheld,
}

impl DeliveryVerdict {
    #[cfg(test)]
    fn into_message(self) -> Option<PubSubMessage> {
        match self {
            Self::Delivered(message) => Some(message),
            Self::Rejected | Self::Refused(_) | Self::Withheld => None,
        }
    }
}

/// One log line per 30s per counter for revoked/Blocked sender drops and
/// full-channel slow-subscriber warnings. A per-frame line looks like a decode
/// storm and hides a real corrupt payload.
fn sender_refusal_log_due(last_ms: &AtomicU64) -> bool {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let prev = last_ms.load(Ordering::Relaxed);
    if now_ms.saturating_sub(prev) < SENDER_REFUSAL_LOG_WINDOW_MS {
        return false;
    }
    last_ms
        .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

const SENDER_REFUSAL_LOG_WINDOW_MS: u64 = 30_000;

/// Decode and filter a delivered payload before exposing it to x0x subscribers.
///
/// Only a payload from an identified sender whose inner ML-DSA-65 signature
/// verified is delivered (charter I3, #1114). Unsigned V1 payloads decode with
/// `sender = None` and are dropped here: every identity check below keys off
/// the sender, so delivering them skipped the revocation and Blocked checks.
///
/// Revocation is checked against the authoritative gossiped `RevocationSet`
/// (issue #191) before the operator-local `ContactStore`, so a gossiped
/// issuer/agent revocation closes delivery even before the eviction loop sets
/// `trust = Blocked`.
async fn decode_for_delivery(
    encoded_payload: Bytes,
    contacts: Option<&Arc<RwLock<ContactStore>>>,
    revocation_set: Option<&Arc<RwLock<crate::revocation::RevocationSet>>>,
) -> DeliveryVerdict {
    let mut message = match decode_auto(encoded_payload) {
        Ok(msg) => msg,
        Err(e) => {
            tracing::warn!("Failed to decode x0x payload from PlumTree message: {}", e);
            return DeliveryVerdict::Rejected;
        }
    };

    // Charter I3 (#1114): nothing unsigned or unverified reaches a subscriber.
    let sender = match message.sender {
        Some(sender) if message.verified => sender,
        Some(sender) => {
            tracing::warn!(
                "Dropping pubsub payload with invalid signature from sender {:?}",
                sender
            );
            return DeliveryVerdict::Rejected;
        }
        None => {
            tracing::debug!("Dropping unsigned (V1) pubsub payload: no verified sender");
            return DeliveryVerdict::Rejected;
        }
    };
    // Authoritative gossiped revocation set (issue #191). Checked before the
    // ContactStore below, which is operator-local only — without this a
    // gossiped revocation reaches delivery only once the eviction loop has
    // set trust = Blocked (a race reopens it).
    if let Some(rev_set) = revocation_set {
        let set = rev_set.read().await;
        if set.is_agent_revoked(&sender) {
            return DeliveryVerdict::Refused(sender);
        }
        // #1116: while a revocation carrier is unverified, withhold ordinary
        // topics. Revocation carriers and certificate announcements still
        // flow. This is not a stored revocation and is not a decode failure.
        if set.revocation_resync_required()
            && !crate::revocation::is_revocation_recovery_topic(&message.topic)
        {
            tracing::debug!(
                "Withholding payload from {} until revocation resync ({})",
                sender,
                message.topic
            );
            return DeliveryVerdict::Withheld;
        }
    }

    if let Some(store) = contacts {
        let guard = store.read().await;
        // Check revocation first — revoked keys are permanently rejected.
        if guard.is_revoked(&sender) {
            return DeliveryVerdict::Refused(sender);
        }
        let trust = guard.trust_level(&sender);
        drop(guard);
        if trust == TrustLevel::Blocked {
            return DeliveryVerdict::Refused(sender);
        }
        message.trust_level = Some(trust);
    }

    DeliveryVerdict::Delivered(message)
}

// ---------------------------------------------------------------------------
// X0X-0074 — topic priority classification
// ---------------------------------------------------------------------------

/// Topic-name fragments that classify production x0x topics into admission
/// priority bands. Topics not matching any prefix here default to
/// `TopicPriority::Normal` via the registry.
///
/// Matching is `starts_with` against the topic name string (the value
/// applications pass to `PubSubManager::publish` / `subscribe`, before
/// `TopicId::from_entity` hashes it). x0x's production topic set mixes
/// two naming conventions:
///   - **Slash-separated** (path style): `x0x/dm/v1/inbox/<hash>`,
///     `x0x/release`, `x0x/caps/v1`. Used for DM inboxes, release
///     manifests, capability adverts.
///   - **Dot-separated**: `x0x.identity.shard.v2.<u16>`, `x0x.discovery.groups`,
///     etc. Used for identity/machine/user anti-entropy + discovery
///     shards.
///
/// Both shapes are listed below so the classifier matches what x0x
/// actually publishes. A previous version of this classifier had only
/// the dot-style prefixes, which caused DM inboxes and release manifests to
/// silently fall through to Normal in production (reviewer P1.2,
/// 2026-05-12).
const CRITICAL_TOPIC_PREFIXES: &[&str] = &[
    // Only the per-recipient inbox. The legacy bus `x0x/dm/v1/bus` is a
    // whole-mesh broadcast and stays Normal, so it can be shed (#2487).
    "x0x/dm/v1/inbox/",
    "x0x.dm.",                  // Reserved for any future dot-style DM topics
    "x0x.identity.announce.v2", // Identity announce — control-plane
    "x0x.test.discover.v1",     // Test orchestrator discover (X0X-0076 harness)
    "x0x.test.control.v1",      // Test orchestrator control commands
    // ADR 0030 strict-send capability refresh. These share the `x0x/caps/v1`
    // prefix with the Bulk steady advert topic, so they rely on Critical being
    // matched first: a strict send has a three-second convergence window and
    // cannot wait behind Bulk cooling.
    "x0x/caps/v1/request/targeted-v2",
    "x0x/caps/v1/response/targeted-v2",
];

/// Revocation carriers are exact topic names (#1111).
///
/// They must not live in [`CRITICAL_TOPIC_PREFIXES`]. That list matches with
/// `starts_with`, so `x0x.revocation.v1` would also classify
/// `x0x.revocation.v10`, `x0x.revocation.v1.extra`, and a name with trailing
/// junk as Critical. A neighbouring name stays Normal.
const CRITICAL_EXACT_TOPICS: &[&str] = &[
    crate::REVOCATION_TOPIC,
    crate::REVOCATION_V2_TOPIC,
    crate::REVOCATION_V3_TOPIC,
    crate::REVOCATION_V4_TOPIC,
];

const BULK_TOPIC_PREFIXES: &[&str] = &[
    "x0x.identity.shard.v2.",  // Identity anti-entropy shards
    "x0x.machine.shard.v2.",   // Machine anti-entropy shards
    "x0x.user.shard.v2.",      // User anti-entropy shards
    "x0x.machine.announce.v2", // Machine announce — bulk
    "x0x.machine.announce.v3", // Machine announce v3 (600 s ~18.5 KiB heartbeat) — bulk
    "x0x.user.announce.v2",    // User announce — bulk
    "x0x.discovery.groups",    // Global group discovery anti-entropy
    "x0x.directory.",          // Group directory tag/name/id shards (src/groups/discovery.rs)
    "x0x.rendezvous.shard",    // Rendezvous shard discovery
    "x0x/release",             // Release manifests (slash style — x0x/release)
    "x0x.release.",            // Reserved for any future dot-style release topics
    "x0x/caps/v1",             // Mesh-wide DM capability advert (5-min republish)
    "x0x/caps/v2/digest",      // #448 digest extension — same advert cadence, Bulk (r2)
    "x0x.group.cards",         // Group card anti-entropy
    "x0x.group.share.v2",      // Group share anti-entropy
];

/// Returns the X0X-0074 admission priority for an x0x topic name.
///
/// The four revocation carriers match by exact name. Every other Critical
/// or Bulk name matches a prefix. Critical prefixes are checked before Bulk
/// so e.g. `x0x.test.discover.v1` lands on Critical even though `x0x.test.`
/// is a substring of other bulk topics. Anything unmatched (presence,
/// named-group fanout, public messages, custom app topics) falls through to
/// `TopicPriority::Normal`.
#[must_use]
pub fn classify_x0x_topic(topic_name: &str) -> TopicPriority {
    if CRITICAL_EXACT_TOPICS.contains(&topic_name) {
        return TopicPriority::Critical;
    }
    if CRITICAL_TOPIC_PREFIXES
        .iter()
        .any(|prefix| topic_name.starts_with(prefix))
    {
        return TopicPriority::Critical;
    }
    if BULK_TOPIC_PREFIXES
        .iter()
        .any(|prefix| topic_name.starts_with(prefix))
    {
        return TopicPriority::Bulk;
    }
    TopicPriority::Normal
}

/// Seed the topic-priority registry with x0x's production topic set.
///
/// Called once during `PubSubManager::new` so the admission gate has
/// correct priorities before any traffic flows. Application-side topics
/// (custom user topics, named-group fanout) are not pre-registered and
/// default to Normal admission — which is the safe default for traffic
/// the substrate doesn't have context on.
fn register_x0x_topic_priorities(
    registry: &saorsa_gossip_pubsub::admission::TopicPriorityRegistry,
) {
    use saorsa_gossip_types::TopicId;

    // Critical — control plane + test orchestrator
    registry.register(
        TopicId::from_entity("x0x.identity.announce.v2".as_bytes()),
        TopicPriority::Critical,
    );
    registry.register(
        TopicId::from_entity("x0x.test.discover.v1".as_bytes()),
        TopicPriority::Critical,
    );
    registry.register(
        TopicId::from_entity("x0x.test.control.v1".as_bytes()),
        TopicPriority::Critical,
    );
    registry.register(
        TopicId::from_entity("x0x/caps/v1/request/targeted-v2".as_bytes()),
        TopicPriority::Critical,
    );
    registry.register(
        TopicId::from_entity("x0x/caps/v1/response/targeted-v2".as_bytes()),
        TopicPriority::Critical,
    );
    // #1111: seed the revocation carriers so the receive-pump resolver
    // (which reads this registry, not the classifier) exempts them before
    // the first local subscribe.
    for topic in [
        crate::REVOCATION_TOPIC,
        crate::REVOCATION_V2_TOPIC,
        crate::REVOCATION_V3_TOPIC,
        crate::REVOCATION_V4_TOPIC,
    ] {
        registry.register(
            TopicId::from_entity(topic.as_bytes()),
            TopicPriority::Critical,
        );
    }
    // Per-recipient DM inbox topics (`x0x/dm/v1/inbox/<hash>`) are
    // dynamic — they're registered through `register_dynamic_topic_priority`
    // when the runtime subscribes to its own inbox. The prefix
    // `x0x/dm/v1/inbox/` in CRITICAL_TOPIC_PREFIXES catches them.

    // Bulk — fleet-wide anti-entropy + manifests + capability adverts
    registry.register(
        TopicId::from_entity("x0x.machine.announce.v2".as_bytes()),
        TopicPriority::Bulk,
    );
    registry.register(
        TopicId::from_entity("x0x.machine.announce.v3".as_bytes()),
        TopicPriority::Bulk,
    );
    registry.register(
        TopicId::from_entity("x0x.user.announce.v2".as_bytes()),
        TopicPriority::Bulk,
    );
    registry.register(
        TopicId::from_entity("x0x.discovery.groups".as_bytes()),
        TopicPriority::Bulk,
    );
    registry.register(
        TopicId::from_entity("x0x/release".as_bytes()),
        TopicPriority::Bulk,
    );
    registry.register(
        TopicId::from_entity("x0x/caps/v1".as_bytes()),
        TopicPriority::Bulk,
    );
    // Identity/Machine/User shards (`x0x.identity.shard.v2.<u16>`,
    // `x0x.machine.shard.v2.<u16>`, `x0x.user.shard.v2.<u16>`) + rendezvous
    // shards are dynamic per-shard topic names — they fall through
    // `register_dynamic_topic_priority` on first publish/subscribe.
    // Normal is the default for anything unregistered.
}

// ---------------------------------------------------------------------------
// Wire format: V1 (legacy, unsigned)
// ---------------------------------------------------------------------------

/// Encode a v1 (unsigned) pub/sub message.
///
/// Format: `[topic_len: u16_be | topic_bytes | payload]`
#[cfg(test)]
fn encode_v1(topic: &str, payload: &Bytes) -> NetworkResult<Bytes> {
    let topic_bytes = topic.as_bytes();
    let topic_len = u16::try_from(topic_bytes.len())
        .map_err(|_| NetworkError::SerializationError("Topic too long".to_string()))?;

    if topic_len.to_be_bytes()[0] >= VERSION_V2 {
        return Err(NetworkError::SerializationError(
            "Unsigned topic length uses a reserved signed version byte".to_string(),
        ));
    }
    let mut buf = Vec::with_capacity(2 + topic_bytes.len() + payload.len());
    buf.extend_from_slice(&topic_len.to_be_bytes());
    buf.extend_from_slice(topic_bytes);
    buf.extend_from_slice(payload);

    Ok(Bytes::from(buf))
}

/// Decode a v1 (unsigned) pub/sub message.
fn decode_v1(data: &[u8]) -> NetworkResult<PubSubMessage> {
    if data.len() < 2 {
        return Err(NetworkError::SerializationError(
            "Message too short".to_string(),
        ));
    }

    let topic_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() < 2 + topic_len {
        return Err(NetworkError::SerializationError(
            "Invalid topic length".to_string(),
        ));
    }

    let topic = String::from_utf8(data[2..2 + topic_len].to_vec())
        .map_err(|e| NetworkError::SerializationError(format!("Invalid UTF-8: {}", e)))?;

    let payload = Bytes::copy_from_slice(&data[2 + topic_len..]);

    Ok(PubSubMessage {
        topic,
        payload,
        sender: None,
        sender_public_key: None,
        verified: false,
        trust_level: None,
        raw_envelope: None,
    })
}

// ---------------------------------------------------------------------------
// Wire formats: V2 and V3 (signed)
// ---------------------------------------------------------------------------

/// Encode a signed pub/sub message with an explicit version.
///
/// Format:
/// ```text
/// [version: 0x02 (V2) or 0x03 (V3)]
/// [sender_agent_id: 32 bytes]
/// [pubkey_len: u16_be] [sender_public_key: pubkey_len bytes]
/// [sig_len: u16_be]    [signature: sig_len bytes]
/// [topic_len: u16_be]  [topic_bytes: topic_len bytes]
/// [payload: remaining bytes]
/// ```
fn encode_signed(
    version: SignedVersion,
    agent_id: &AgentId,
    public_key: &[u8],
    signature: &[u8],
    topic: &str,
    payload: &Bytes,
) -> NetworkResult<Bytes> {
    let topic_bytes = topic.as_bytes();
    let topic_len = u16::try_from(topic_bytes.len())
        .map_err(|_| NetworkError::SerializationError("Topic too long".to_string()))?;
    let pk_len = u16::try_from(public_key.len())
        .map_err(|_| NetworkError::SerializationError("Public key too long".to_string()))?;
    let sig_len = u16::try_from(signature.len())
        .map_err(|_| NetworkError::SerializationError("Signature too long".to_string()))?;

    let total =
        1 + 32 + 2 + public_key.len() + 2 + signature.len() + 2 + topic_bytes.len() + payload.len();
    if version == SignedVersion::V3 {
        validate_v3_bounds(total, public_key.len(), signature.len())?;
    }
    let mut buf = Vec::with_capacity(total);

    buf.push(version.byte());
    buf.extend_from_slice(agent_id.as_bytes());
    buf.extend_from_slice(&pk_len.to_be_bytes());
    buf.extend_from_slice(public_key);
    buf.extend_from_slice(&sig_len.to_be_bytes());
    buf.extend_from_slice(signature);
    buf.extend_from_slice(&topic_len.to_be_bytes());
    buf.extend_from_slice(topic_bytes);
    buf.extend_from_slice(payload);

    Ok(Bytes::from(buf))
}

/// Read a `u16_be` length-prefixed field at `*pos`, advancing the cursor past
/// both the prefix and the field.
///
/// Returns a borrowed slice of the field bytes. `what` names the field so the
/// per-field error diagnostics (`"Truncated <what> length"` / `"Truncated
/// <what>"`) match the original hand-written checks. Performs the two bounds
/// checks the v2 decoder relies on: that the length prefix is present, and
/// that the buffer holds the full claimed field.
fn take_lp<'a>(data: &'a [u8], pos: &mut usize, what: &str) -> NetworkResult<&'a [u8]> {
    if data.len() < *pos + 2 {
        return Err(NetworkError::SerializationError(format!(
            "Truncated {what} length"
        )));
    }
    let len = u16::from_be_bytes([data[*pos], data[*pos + 1]]) as usize;
    *pos += 2;
    if data.len() < *pos + len {
        return Err(NetworkError::SerializationError(format!(
            "Truncated {what}"
        )));
    }
    let field = &data[*pos..*pos + len];
    *pos += len;
    Ok(field)
}

/// Decode a v2 (signed) message, verifying the ML-DSA-65 signature.
pub(crate) fn decode_v2(data: &[u8]) -> NetworkResult<PubSubMessage> {
    decode_signed(data, SignedVersion::V2, &INNER_VERIFY_STATS)
}

/// Decode and cryptographically verify an origin-signed V2 (`0x02`) or V3
/// (`0x03`) inner gossip envelope.
///
/// Rejects unsigned V1, unsupported versions, missing senders, and invalid
/// ML-DSA-65 signatures.
pub fn decode_verified_signed_envelope(data: &[u8]) -> NetworkResult<PubSubMessage> {
    let msg = match data.first().copied() {
        Some(VERSION_V2) => decode_v2(data)?,
        Some(VERSION_V3) => decode_signed_kv_v3(data)?,
        Some(other) => {
            return Err(NetworkError::SerializationError(format!(
                "unsupported inner envelope version 0x{other:02x} (expected signed V2 or V3)"
            )));
        }
        None => {
            return Err(NetworkError::SerializationError(
                "empty inner envelope".to_string(),
            ));
        }
    };
    if !msg.verified || msg.sender.is_none() {
        return Err(NetworkError::SerializationError(
            "inner envelope signature verification failed".to_string(),
        ));
    }
    Ok(msg)
}

/// Decode and authenticate the V3 inner envelope required by Signed KV compatibility.
///
/// Rejects V2, unsupported versions, and invalid signatures. Successful signature
/// verification is not store authorization: callers still enforce the concrete
/// topic, author roster, Signed ownership and state-request rules (ADR-0063).
pub fn decode_signed_kv_v3(data: &[u8]) -> NetworkResult<PubSubMessage> {
    if data.len() > MAX_V3_ENVELOPE_BYTES {
        return Err(NetworkError::SerializationError(
            "V3 envelope exceeds 1 MiB".to_string(),
        ));
    }
    let message = decode_signed(data, SignedVersion::V3, &INNER_VERIFY_STATS)?;
    if !message.verified {
        return Err(NetworkError::SerializationError(
            "Invalid V3 signature".to_string(),
        ));
    }
    Ok(message)
}

fn validate_v3_bounds(total: usize, key_len: usize, sig_len: usize) -> NetworkResult<()> {
    if total > MAX_V3_ENVELOPE_BYTES {
        return Err(NetworkError::SerializationError(
            "V3 envelope exceeds 1 MiB".to_string(),
        ));
    }
    if key_len != ML_DSA_65_PUBKEY_LEN || sig_len != ML_DSA_65_SIG_LEN {
        return Err(NetworkError::SerializationError(
            "Invalid V3 ML-DSA-65 key or signature length".to_string(),
        ));
    }
    Ok(())
}

fn decode_signed(
    data: &[u8],
    version: SignedVersion,
    verify_stats: &InnerVerifyStats,
) -> NetworkResult<PubSubMessage> {
    if data.first() != Some(&version.byte()) {
        return Err(NetworkError::SerializationError(
            "Unexpected signed message version".to_string(),
        ));
    }
    // Minimum: 1 (version) + 32 (agent_id) + 2 (pk_len) + 2 (sig_len) + 2 (topic_len)
    if data.len() < 39 {
        return Err(NetworkError::SerializationError(
            "Signed message too short".to_string(),
        ));
    }

    let mut pos = 1; // skip version byte

    // Agent ID (32 bytes)
    let mut agent_id_bytes = [0u8; 32];
    agent_id_bytes.copy_from_slice(&data[pos..pos + 32]);
    let agent_id = AgentId(agent_id_bytes);
    pos += 32;

    let public_key_bytes = take_lp(data, &mut pos, "public key").map_err(|e| match e {
        NetworkError::SerializationError(msg) if msg == "Truncated public key length" => {
            NetworkError::SerializationError("Truncated pubkey length".to_string())
        }
        other => other,
    })?;
    let public_key_bytes = public_key_bytes.to_vec();

    let signature_bytes = take_lp(data, &mut pos, "signature")?;
    if version == SignedVersion::V3 {
        validate_v3_bounds(data.len(), public_key_bytes.len(), signature_bytes.len())?;
    }

    let topic_bytes = take_lp(data, &mut pos, "topic")?;
    let topic = String::from_utf8(topic_bytes.to_vec())
        .map_err(|e| NetworkError::SerializationError(format!("Invalid UTF-8: {}", e)))?;

    // Payload (remaining bytes)
    let payload = Bytes::copy_from_slice(&data[pos..]);

    // Verify: reconstruct the public key and check the signature
    let verified = verify_signature(
        version,
        &public_key_bytes,
        &agent_id_bytes,
        topic.as_bytes(),
        &payload,
        signature_bytes,
        verify_stats,
    );

    if !verified {
        tracing::warn!(
            "ML-DSA-65 signature verification failed for sender {}",
            agent_id
        );
    }

    Ok(PubSubMessage {
        topic,
        payload,
        sender: Some(agent_id),
        sender_public_key: Some(public_key_bytes),
        verified,
        trust_level: None,
        raw_envelope: Some(Bytes::copy_from_slice(data)),
    })
}

/// Auto-detect and decode a pub/sub message (v1, v2 or v3).
///
/// The first byte distinguishes the format:
/// - `0x02` → v2 (signed)
/// - `0x03` → v3 (topic-bound signed; never retried as V2 or V1)
/// - `0x00` or `0x01` → v1 (unsigned, where byte is high byte of topic_len)
/// - Higher bytes → unsupported version error
///
/// V1 has no version byte. Its encoder limits topics to 511 UTF-8 bytes;
/// Signed KV compatibility callers must use [`decode_signed_kv_v3`] directly.
pub fn decode_auto(data: Bytes) -> NetworkResult<PubSubMessage> {
    if data.is_empty() {
        return Err(NetworkError::SerializationError(
            "Empty message".to_string(),
        ));
    }

    match data[0] {
        VERSION_V2 => decode_v2(&data),
        VERSION_V3 => decode_signed_kv_v3(&data),
        0 | 1 => decode_v1(&data),
        version => Err(NetworkError::SerializationError(format!(
            "Unsupported x0x envelope version 0x{version:02x}"
        ))),
    }
}

/// Build the signing payload with domain separation.
///
/// `b"x0x-msg-v2" || sender_agent_id(32) || topic_bytes || payload`
fn build_signing_payload(agent_id: &[u8; 32], topic: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(MSG_V2_PREFIX.len() + 32 + topic.len() + payload.len());
    buf.extend_from_slice(MSG_V2_PREFIX);
    buf.extend_from_slice(agent_id);
    buf.extend_from_slice(topic);
    buf.extend_from_slice(payload);
    buf
}

/// Verify an ML-DSA-65 signature against the reconstructed signing payload.
fn verify_signature(
    version: SignedVersion,
    public_key_bytes: &[u8],
    agent_id: &[u8; 32],
    topic: &[u8],
    payload: &[u8],
    signature_bytes: &[u8],
    verify_stats: &InnerVerifyStats,
) -> bool {
    let public_key = match ant_quic::MlDsaPublicKey::from_bytes(public_key_bytes) {
        Ok(pk) => pk,
        Err(_) => return false,
    };

    // Verify that the agent_id matches the public key
    let derived_id = crate::identity::AgentId::from_public_key(&public_key);
    if derived_id.0 != *agent_id {
        tracing::warn!("Agent ID mismatch: embedded ID does not match public key");
        return false;
    }

    let signature =
        match ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(signature_bytes) {
            Ok(sig) => sig,
            Err(_) => return false,
        };

    let Ok(signing_payload) = version.signing_payload(agent_id, topic, payload) else {
        return false;
    };

    let started = Instant::now();
    let verified = ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(
        &public_key,
        &signing_payload,
        &signature,
    )
    .is_ok();
    verify_stats.record(started.elapsed(), verified);
    if verified {
        // #1094 P1: a verified sender proves its agent key; KV writer marks
        // carry only the agent id and are checked against these keys.
        crate::kv::provenance::note_agent_key(&public_key);
    }
    verified
}

/// Sign, encode, decode and verify one V2 envelope entirely on this node —
/// the inner-envelope half of a network publish (signing payload, ML-DSA-65
/// signature with the given signer, envelope encode, decode with signature
/// verify), without PlumTree admission and without a frame ever reaching a
/// peer. The outer PlumTree frame is signed by the machine-bound transport
/// key (`NetworkNode::pubsub_signing_key`), which this function does not
/// touch; callers that need that coverage exercise the signer separately
/// (the health probe does).
///
/// Verify time is recorded into the caller's `verify_stats`, not the
/// process-wide [`INNER_VERIFY_STATS`]: a local probe must not add counts
/// to the wire diagnostics behind [`inner_verify_stats`].
///
/// The RC5 local-only health probe (#1380) uses this to keep the
/// sign/verify/decode half of its delivery coverage after leaving the
/// shared network topic: a `local:` publish takes the
/// [`Self::publish_local`] bypass and signs nothing, so the probe checks
/// that half here instead.
pub(crate) fn sign_decode_verify_local(
    signing: &SigningContext,
    topic: &str,
    payload: &Bytes,
    verify_stats: &InnerVerifyStats,
) -> NetworkResult<PubSubMessage> {
    let version = SignedVersion::V2;
    let signing_payload =
        version.signing_payload(signing.agent_id.as_bytes(), topic.as_bytes(), payload)?;
    let signature = signing.sign(&signing_payload)?;
    let envelope = encode_signed(
        version,
        &signing.agent_id,
        &signing.public_key_bytes,
        &signature,
        topic,
        payload,
    )?;
    let message = decode_signed(&envelope, version, verify_stats)?;
    if !message.verified {
        return Err(NetworkError::SerializationError(
            "locally signed envelope did not verify".to_string(),
        ));
    }
    Ok(message)
}

/// Wire fixtures for crate tests outside this module (#1114 SSE/WS proofs).
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A fresh author identity for a manager that does not need a fixed signer.
    pub(crate) fn signing_context() -> Arc<SigningContext> {
        Arc::new(SigningContext::from_keypair(
            &crate::identity::AgentKeypair::generate().expect("pubsub signer"),
        ))
    }

    /// An unsigned inner V1 payload — the #1114 attack shape.
    pub(crate) fn unsigned_inner_v1(topic: &str, payload: &Bytes) -> Bytes {
        encode_v1(topic, payload).expect("encode inner v1")
    }

    /// A verified inner V2 payload signed by `ctx`, as production emits.
    pub(crate) fn signed_inner_v2(ctx: &SigningContext, topic: &str, payload: &Bytes) -> Bytes {
        let signing_payload =
            build_signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), payload);
        let signature = ctx.sign(&signing_payload).expect("sign inner v2");
        encode_signed(
            SignedVersion::V2,
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            payload,
        )
        .expect("encode inner v2")
    }

    /// A valid outer PlumTree V2 EAGER frame (payload hash sealed, header
    /// signed by a fresh ML-DSA key) carrying `inner`. sg's RejectV1 policy
    /// accepts it, so `inner` reaches the inner-envelope policy gates.
    pub(crate) fn outer_v2_frame(topic: TopicId, inner: Bytes, msg_id: [u8; 32]) -> Bytes {
        let signing_key = saorsa_gossip_identity::MlDsaKeyPair::generate().expect("ml-dsa key");
        let mut header = MessageHeader {
            version: 1,
            payload_hash: None,
            topic,
            msg_id,
            kind: MessageKind::Eager,
            hop: 0,
            ttl: 10,
            created_at_secs: None,
        };
        header.seal_payload_hash(Some(inner.as_ref()));
        let header_bytes = postcard::to_stdvec(&header).expect("header serialize");
        let signature = signing_key.sign(&header_bytes).expect("sign header");
        let frame = saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(inner),
            signature,
            public_key: signing_key.public_key().to_vec(),
        };
        postcard::to_stdvec(&frame)
            .expect("gossip frame serialize")
            .into()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::signed_inner_v2;
    use super::*;
    use crate::identity::AgentKeypair;
    use crate::network::NetworkConfig;
    use saorsa_gossip_types::MessageKind;

    /// A fresh signing context. Production managers always sign, and since
    /// #1114 nothing unsigned is delivered, so a fixture whose test relies on
    /// delivery (or on its absence) must sign.
    fn test_signing() -> Arc<SigningContext> {
        test_support::signing_context()
    }

    /// A signed inner payload from a fresh remote author (#1114 fixtures).
    fn remote_signed_inner(topic: &str, payload: Bytes) -> Bytes {
        let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
        signed_inner_v2(&author, topic, &payload)
    }

    fn encode_v2(
        agent_id: &AgentId,
        public_key: &[u8],
        signature: &[u8],
        topic: &str,
        payload: &Bytes,
    ) -> NetworkResult<Bytes> {
        encode_signed(
            SignedVersion::V2,
            agent_id,
            public_key,
            signature,
            topic,
            payload,
        )
    }

    /// WHY (issue #600 / H3): `decode_to_delivery_drops` is the single signal
    /// an operator reads as "messages were decoded and then lost". Counting a
    /// subscription *ending* as a drop made it go negative — the mainnet node
    /// reported `-18`, which reads as nonsense and hid whatever real drop
    /// count was underneath it. A subscription ending is a lifecycle event
    /// with no message attached; it must never enter the message ledger.
    #[test]
    fn ended_subscriptions_cannot_drive_the_drop_metric_negative() {
        let stats = PubSubStats::default();
        // 18 subscribers walked away; nothing was ever decoded.
        for _ in 0..18 {
            stats.subscriber_task_ended.fetch_add(1, Ordering::Relaxed);
        }
        let snapshot = stats.snapshot();
        assert_eq!(
            snapshot.decode_to_delivery_drops, 0,
            "ending subscriptions is not message loss"
        );
        assert_eq!(snapshot.subscriber_task_ended, 18);
        assert_eq!(
            snapshot.subscriber_channel_closed, 0,
            "the lifecycle path must not touch the per-message counter"
        );
    }

    /// The other half of the invariant: a message that WAS decoded and then
    /// failed to reach its subscriber must still count as a drop. Fixing the
    /// negative reading by muting the counter would be the wrong fix.
    #[test]
    fn decoded_but_undelivered_messages_still_count_as_drops() {
        let stats = PubSubStats::default();
        stats.incoming_decoded.fetch_add(10, Ordering::Relaxed);
        stats
            .delivered_to_subscriber
            .fetch_add(7, Ordering::Relaxed);
        stats
            .subscriber_channel_closed
            .fetch_add(2, Ordering::Relaxed);
        assert_eq!(stats.snapshot().decode_to_delivery_drops, 1);
    }

    #[test]
    fn classify_x0x_topic_routes_legacy_dm_bus_to_normal() {
        // #2487: the legacy bus is a whole-mesh broadcast that carried
        // leaf-filter push floods. Normal lets admission and ShedNormal
        // shed it; the per-recipient inbox carries the DM.
        assert_eq!(
            classify_x0x_topic(crate::dm_inbox::DM_BUS_TOPIC),
            TopicPriority::Normal
        );
        assert_eq!(classify_x0x_topic("x0x/dm/v1/other"), TopicPriority::Normal);
    }

    #[test]
    fn register_x0x_topic_priorities_does_not_seed_the_legacy_dm_bus_critical() {
        let registry = saorsa_gossip_pubsub::admission::TopicPriorityRegistry::default();
        register_x0x_topic_priorities(&registry);
        assert_eq!(
            registry.priority_for(&TopicId::from_entity(
                crate::dm_inbox::DM_BUS_TOPIC.as_bytes()
            )),
            TopicPriority::Normal
        );
        assert_eq!(
            registry.priority_for(&TopicId::from_entity(b"x0x.identity.announce.v2")),
            TopicPriority::Critical
        );
    }

    #[test]
    fn classify_x0x_topic_routes_dm_inbox_hash_to_critical() {
        assert_eq!(
            classify_x0x_topic("x0x/dm/v1/inbox/abc123"),
            TopicPriority::Critical
        );
    }

    #[test]
    fn classify_x0x_topic_routes_identity_announce_to_critical() {
        assert_eq!(
            classify_x0x_topic("x0x.identity.announce.v2"),
            TopicPriority::Critical
        );
    }

    /// #1964 / PR #2103 (B5): only the 600 s machine announce v3 heartbeat
    /// moves to Bulk. Move-activation bundles carry tombstones (A06 gives
    /// revocation-class traffic protected capacity) and the announce blob
    /// topic is a 5 s targeted certificate fetch, so both stay Normal. The
    /// seeded registry must agree with the dynamic classifier.
    #[test]
    fn machine_announce_v3_is_bulk_but_move_activation_and_blob_stay_normal_1964() {
        let registry = saorsa_gossip_pubsub::admission::TopicPriorityRegistry::default();
        register_x0x_topic_priorities(&registry);
        for (topic, expected) in [
            (crate::MACHINE_ANNOUNCE_V3_TOPIC, TopicPriority::Bulk),
            (crate::MOVE_ACTIVATION_TOPIC, TopicPriority::Normal),
            (
                crate::announce_blob::ANNOUNCE_BLOB_TOPIC,
                TopicPriority::Normal,
            ),
        ] {
            assert_eq!(classify_x0x_topic(topic), expected, "classifier: {topic}");
            assert_eq!(
                registry.priority_for(&TopicId::from_entity(topic.as_bytes())),
                expected,
                "seeded registry: {topic}"
            );
        }
    }

    #[test]
    fn classify_x0x_topic_routes_test_orchestrator_to_critical() {
        // Why: split-soak (X0X-0076) needs reliable test-orchestrator
        // control delivery even under PubSub-pressure variant B.
        assert_eq!(
            classify_x0x_topic("x0x.test.discover.v1"),
            TopicPriority::Critical
        );
        assert_eq!(
            classify_x0x_topic("x0x.test.control.v1"),
            TopicPriority::Critical
        );
    }

    #[test]
    fn classify_x0x_topic_routes_directory_shards_to_bulk() {
        // Why: group directory shard topics (tag/name/id) are
        // anti-entropy discovery traffic published from x0xd. They use
        // `x0x.directory.{kind}.{shard}` naming (see
        // src/groups/discovery.rs `DIRECTORY_TOPIC_PREFIX`). A previous
        // classifier omitted them so they defaulted to Normal admission
        // (reviewer P2.1, 2026-05-13).
        assert_eq!(
            classify_x0x_topic("x0x.directory.tag.42"),
            TopicPriority::Bulk
        );
        assert_eq!(
            classify_x0x_topic("x0x.directory.name.0"),
            TopicPriority::Bulk
        );
        assert_eq!(
            classify_x0x_topic("x0x.directory.id.65535"),
            TopicPriority::Bulk
        );
    }

    #[test]
    fn classify_x0x_topic_routes_anti_entropy_to_bulk() {
        // Why: identity / machine / user shards + discovery anti-entropy
        // + release manifests + capability adverts + group cards are the
        // pressure-generating topics the Hunt 12f forecast identified.
        // Production uses both dot- and slash-separated topic names —
        // both must classify correctly.
        assert_eq!(
            classify_x0x_topic("x0x.identity.shard.v2.0042"),
            TopicPriority::Bulk
        );
        assert_eq!(
            classify_x0x_topic("x0x.machine.shard.v2.0123"),
            TopicPriority::Bulk
        );
        assert_eq!(
            classify_x0x_topic("x0x.user.shard.v2.0099"),
            TopicPriority::Bulk
        );
        assert_eq!(
            classify_x0x_topic("x0x.discovery.groups"),
            TopicPriority::Bulk
        );
        // Production RELEASE_TOPIC from src/upgrade/manifest.rs is
        // `x0x/release` (slash-style). A previous classifier with only
        // the dot-style `x0x.release.` prefix silently routed release
        // manifests to Normal (reviewer P1.2, 2026-05-12).
        assert_eq!(
            classify_x0x_topic("x0x/release"),
            TopicPriority::Bulk,
            "RELEASE_TOPIC string from src/upgrade/manifest.rs must classify as Bulk"
        );
        // DM capability advert — mesh-wide republish every 5 min.
        // Production constant `DM_CAPABILITY_TOPIC = x0x/caps/v1`
        // (src/dm_capability.rs).
        assert_eq!(
            classify_x0x_topic("x0x/caps/v1"),
            TopicPriority::Bulk,
            "DM_CAPABILITY_TOPIC string from src/dm_capability.rs must classify as Bulk"
        );
        // #448 r2: the signed digest extension is published on the same
        // fleet-wide cadence as the advert. Production constant
        // `DM_CAPABILITY_DIGEST_TOPIC = x0x/caps/v2/digest`
        // (src/dm_capability.rs); it must not default to Normal admission.
        assert_eq!(
            classify_x0x_topic("x0x/caps/v2/digest"),
            TopicPriority::Bulk,
            "DM_CAPABILITY_DIGEST_TOPIC string from src/dm_capability.rs must classify as Bulk"
        );
        assert_eq!(
            classify_x0x_topic("x0x.group.cards.v1"),
            TopicPriority::Bulk
        );
    }

    /// ADR 0030: the targeted refresh topics share the `x0x/caps/v1` prefix
    /// with the Bulk steady advert topic, so they only land on Critical
    /// because Critical is matched first. A reordering of the two prefix lists
    /// would silently cool a strict send's three-second convergence window
    /// behind Bulk admission — this pins the ordering.
    #[test]
    fn targeted_capability_refresh_topics_outrank_the_bulk_advert_topic() {
        assert_eq!(
            classify_x0x_topic(crate::dm_capability::DM_CAPABILITY_TARGETED_REQUEST_TOPIC),
            TopicPriority::Critical
        );
        assert_eq!(
            classify_x0x_topic(crate::dm_capability::DM_CAPABILITY_TARGETED_RESPONSE_TOPIC),
            TopicPriority::Critical
        );
        assert_eq!(
            classify_x0x_topic(crate::dm_capability::DM_CAPABILITY_TOPIC),
            TopicPriority::Bulk,
            "the steady advert topic must stay Bulk"
        );

        // The seeded registry must agree with the dynamic classifier, or the
        // priority depends on whether the topic was pre-registered.
        let registry = saorsa_gossip_pubsub::admission::TopicPriorityRegistry::default();
        register_x0x_topic_priorities(&registry);
        assert_eq!(
            registry.priority_for(&TopicId::from_entity(
                crate::dm_capability::DM_CAPABILITY_TARGETED_REQUEST_TOPIC.as_bytes()
            )),
            TopicPriority::Critical
        );
        assert_eq!(
            registry.priority_for(&TopicId::from_entity(
                crate::dm_capability::DM_CAPABILITY_TARGETED_RESPONSE_TOPIC.as_bytes()
            )),
            TopicPriority::Critical
        );
    }

    #[test]
    fn classify_x0x_topic_defaults_unknown_topics_to_normal() {
        // Why: presence, named-group fanout, public messages, and any
        // custom application topic land here. Normal admission only
        // drops Dead peers — safe default.
        assert_eq!(
            classify_x0x_topic("x0x.presence.global"),
            TopicPriority::Normal
        );
        assert_eq!(
            classify_x0x_topic("x0x.groups.public.v1"),
            TopicPriority::Normal
        );
        assert_eq!(
            classify_x0x_topic("my.custom.app.topic"),
            TopicPriority::Normal
        );
    }

    /// D23 / #1111: the four carriers are Critical by exact name. A suffix
    /// or a version neighbour stays Normal. Prefix matching would promote
    /// those neighbours (`v1` also matches `v10` and `v1.extra`).
    #[test]
    fn classify_x0x_topic_routes_revocation_carriers_to_critical() {
        for topic in [
            crate::REVOCATION_TOPIC,
            crate::REVOCATION_V2_TOPIC,
            crate::REVOCATION_V3_TOPIC,
            crate::REVOCATION_V4_TOPIC,
        ] {
            assert_eq!(
                classify_x0x_topic(topic),
                TopicPriority::Critical,
                "{topic} must be Critical"
            );
            for neighbour in [
                format!("{topic}.extra"),
                format!("{topic}0"),
                format!("{topic}/attacker"),
                format!("{topic}\0junk"),
            ] {
                assert_eq!(
                    classify_x0x_topic(&neighbour),
                    TopicPriority::Normal,
                    "{neighbour:?} is not a revocation carrier"
                );
            }
        }
        assert_eq!(
            classify_x0x_topic("x0x.revocation.other"),
            TopicPriority::Normal,
            "only the three revocation carriers move to Critical"
        );
        assert_eq!(
            classify_x0x_topic("x0x.revocation.v10"),
            TopicPriority::Normal
        );
        assert_eq!(
            classify_x0x_topic("x0x.revocation.v1.extra"),
            TopicPriority::Normal
        );
        assert_eq!(
            classify_x0x_topic("x0x.revocation.v2/attacker"),
            TopicPriority::Normal
        );
        assert_eq!(
            classify_x0x_topic("x0x.revocation.v3\0junk"),
            TopicPriority::Normal
        );
    }

    /// #1111: the receive pump reads this registry, not the classifier.
    /// The carriers have to already be Critical, or the first frames stay
    /// sheddable until something subscribes and re-registers them.
    #[test]
    fn revocation_carriers_are_seeded_critical_for_shed_normal() {
        let registry = saorsa_gossip_pubsub::admission::TopicPriorityRegistry::default();
        register_x0x_topic_priorities(&registry);
        for topic in [
            crate::REVOCATION_TOPIC,
            crate::REVOCATION_V2_TOPIC,
            crate::REVOCATION_V3_TOPIC,
            crate::REVOCATION_V4_TOPIC,
        ] {
            assert_eq!(
                registry.priority_for(&TopicId::from_entity(topic.as_bytes())),
                TopicPriority::Critical,
                "{topic} must be seeded Critical so shed_normal cannot drop it"
            );
        }
    }

    /// #1111: a `shed_normal` Leaf that has already spent its burst must
    /// still forward the three revocation carriers. The same budget sheds a
    /// forwarded Normal frame. A later local publish of that Normal topic
    /// still leaves: local-origin sends are exempt, so only a forwarded
    /// frame proves the carrier class.
    #[tokio::test]
    async fn shed_normal_leaf_forwards_revocation_carriers_under_byte_pressure() {
        assert_shed_normal_forwards_revocation_carriers(false).await;
    }

    #[tokio::test]
    async fn auto_promoted_relay_sheds_normal_but_forwards_revocation_carriers() {
        assert_shed_normal_forwards_revocation_carriers(true).await;
    }

    async fn assert_shed_normal_forwards_revocation_carriers(auto_promoted: bool) {
        let mut manager = PubSubManager::new(test_node().await, test_signing()).expect("manager");
        manager
            .configure_egress(&GossipConfig {
                byte_policy: LeafBytePolicy::ShedNormal,
                leaf_egress_soft_bytes_per_sec: 0,
                leaf_egress_hard_bytes_per_sec: 1,
                leaf_max_eager_degree: 2,
                ..GossipConfig::default()
            })
            .await
            .expect("opted-in Leaf sheds forwarded Normal");
        if auto_promoted {
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await;
            assert!(manager.participation_snapshot().auto_promoted);
        }
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);

        let forward_to = PeerId::new([0x22; 32]);
        let inbound_from = PeerId::new([0x11; 32]);
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![forward_to, inbound_from],
            sends: Vec::new(),
        });

        let normal = "x0x.pressure.normal.v1";
        let carriers = [
            crate::REVOCATION_TOPIC,
            crate::REVOCATION_V2_TOPIC,
            crate::REVOCATION_V3_TOPIC,
        ];
        let mesh = vec![forward_to, inbound_from];
        // Spend the burst before subscribing. A subscriber opened now would
        // queue every drain payload, and the later `recv` would not be the
        // forwarded control.
        manager
            .set_topic_peers_for_test(TopicId::from_entity(normal.as_bytes()), mesh.clone())
            .await;

        let mut exhausted = false;
        for n in 0..32 {
            let (_fanout, observed) = manager
                .publish_with_observed_fanout(
                    normal.to_string(),
                    Bytes::from(vec![0x5a; 256 * 1024]),
                )
                .await
                .expect("local drain publish");
            let observed = observed.expect("local publish reports fan-out");
            assert_eq!(
                observed.byte_rejected, 0,
                "draining the burst uses local-origin publishes, which shed_normal must not drop"
            );
            if n == 0 {
                assert!(
                    observed.attempted >= 1,
                    "the drain needs a live eager peer; an empty mesh cannot exhaust the burst"
                );
            }
            if manager.plumtree.leaf_egress_snapshot().shed_suppressed >= 1 {
                exhausted = true;
                break;
            }
        }
        assert!(
            exhausted,
            "the Leaf burst must be spent before the forward checks"
        );

        let mut normal_sub = manager.subscribe(normal.to_string()).await;
        let mut carrier_subs = Vec::new();
        for topic in carriers {
            carrier_subs.push(manager.subscribe(topic.to_string()).await);
            manager
                .set_topic_peers_for_test(TopicId::from_entity(topic.as_bytes()), mesh.clone())
                .await;
        }
        manager
            .set_topic_peers_for_test(TopicId::from_entity(normal.as_bytes()), mesh)
            .await;
        manager
            .transport
            .recorder
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .sends
            .clear();

        let normal_id = [0x41; 32];
        let deferred_before = manager.plumtree.leaf_egress_snapshot().data_deferred;
        let eager_before = eager_outbound_attempt_msgs(&manager);
        let normal_payload = Bytes::from("forwarded-normal");
        manager
            .handle_incoming(
                inbound_from,
                None,
                slice1_signed_frame(
                    MessageKind::Eager,
                    TopicId::from_entity(normal.as_bytes()),
                    remote_signed_inner(normal, normal_payload.clone()),
                    normal_id,
                ),
            )
            .await;
        assert_eq!(
            eager_outbound_attempt_msgs(&manager),
            eager_before,
            "a forwarded Normal frame must be shed once the Leaf burst is spent"
        );
        assert!(
            manager.plumtree.leaf_egress_snapshot().data_deferred > deferred_before,
            "the Normal miss must be a byte-budget shed, not an empty forward set"
        );
        assert_eq!(count_eager_for_msg(&manager, normal_id), 0);
        let delivered_normal = tokio::time::timeout(Duration::from_secs(2), normal_sub.recv())
            .await
            .expect("the shed frame is still delivered locally")
            .expect("subscription open");
        assert_eq!(delivered_normal.payload, normal_payload);

        for (index, topic) in carriers.into_iter().enumerate() {
            let msg_id = [0x51 + index as u8; 32];
            let payload = Bytes::from(format!("revocation-{index}"));
            let eager_before = eager_outbound_attempt_msgs(&manager);
            manager
                .handle_incoming(
                    inbound_from,
                    None,
                    slice1_signed_frame(
                        MessageKind::Eager,
                        TopicId::from_entity(topic.as_bytes()),
                        remote_signed_inner(topic, payload.clone()),
                        msg_id,
                    ),
                )
                .await;
            let attempted = (eager_outbound_attempt_msgs(&manager) - eager_before) as usize;
            assert!(
                attempted >= 1,
                "{topic} must still be forwarded under an exhausted shed_normal budget"
            );
            let sends = await_eager_settled_for_msg(&manager, msg_id, attempted).await;
            assert!(
                sends.iter().any(|(peer, _)| *peer == forward_to),
                "{topic} must reach the eager peer"
            );
            let delivered =
                tokio::time::timeout(Duration::from_secs(2), carrier_subs[index].recv())
                    .await
                    .expect("revocation carrier delivered locally")
                    .expect("subscription open");
            assert_eq!(delivered.payload, payload, "{topic}");
        }

        manager
            .transport
            .recorder
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .sends
            .clear();
        let (_fanout, observed) = manager
            .publish_with_observed_fanout(normal.to_string(), Bytes::from("local-origin-normal"))
            .await
            .expect("local-origin publish");
        let observed = observed.expect("local publish reports fan-out");
        assert_eq!(
            observed.byte_rejected, 0,
            "a local-origin Normal publish stays exempt after the burst is spent"
        );
        assert!(
            observed.attempted >= 1,
            "the exempt local publish must still be handed to the transport"
        );
    }

    /// Helper to create a test network node.
    async fn test_node() -> Arc<NetworkNode> {
        Arc::new(
            NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .expect("Failed to create test node"),
        )
    }

    struct TestGroupIdentity {
        bindings: crate::dm_inbox::AuthenticatedMachineBindings,
        revoked: Arc<RwLock<crate::revocation::RevocationSet>>,
    }

    fn group_identity_for_test(manager: &PubSubManager) -> TestGroupIdentity {
        let bindings = Arc::new(RwLock::new(
            crate::dm_inbox::AuthenticatedMachineBindingCache::default(),
        ));
        let revoked = Arc::new(RwLock::new(crate::revocation::RevocationSet::new()));
        let moves = Arc::new(RwLock::new(crate::key_move::MoveState::default()));
        manager.set_group_identity_context(Arc::clone(&bindings), Arc::clone(&revoked), moves);
        TestGroupIdentity { bindings, revoked }
    }

    async fn authorize_group_peer_for_test(
        bindings: &crate::dm_inbox::AuthenticatedMachineBindings,
        agent: AgentId,
        machine: MachineId,
    ) {
        crate::dm_inbox::record_authenticated_machine_binding(bindings, agent, machine, 1).await;
    }

    async fn slice1_manager(degree: usize, full: bool) -> PubSubManager {
        let mut network_config = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: vec![],
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..Default::default()
        };
        network_config.pinned_bootstrap_peers.insert([8; 32]);
        let node = Arc::new(NetworkNode::new(network_config, None, None).await.unwrap());
        let mut manager = PubSubManager::new_with_participation(
            node,
            test_signing(),
            None,
            if full {
                ParticipationMode::Full
            } else {
                ParticipationMode::Leaf
            },
            "slice1_test",
        )
        .unwrap();
        manager
            .configure_egress(&GossipConfig {
                leaf_max_eager_degree: degree,
                leaf_egress_soft_bytes_per_sec: 1,
                leaf_egress_hard_bytes_per_sec: 2,
                ..Default::default()
            })
            .await
            .expect("sg accepts the slice-1 budget");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: (1..=8).rev().map(|id| PeerId::new([id; 32])).collect(),
            sends: Vec::new(),
        });
        manager
    }

    /// WHY: a mixed fleet keeps working only while the default publishes v2
    /// headers; a wrong arm would leak v3 headers before the fleet flip.
    #[test]
    fn content_bound_msg_id_policy_maps_one_to_one_onto_sg() {
        assert_eq!(
            sg_content_bound_msg_id_policy(GossipConfig::default().content_bound_msg_id_policy),
            SgContentBoundMsgIdPolicy::AcceptOnly
        );
        for (ours, theirs) in [
            (
                ContentBoundMsgIdPolicy::AcceptOnly,
                SgContentBoundMsgIdPolicy::AcceptOnly,
            ),
            (
                ContentBoundMsgIdPolicy::PublishV3,
                SgContentBoundMsgIdPolicy::PublishV3,
            ),
            (
                ContentBoundMsgIdPolicy::RequireV3,
                SgContentBoundMsgIdPolicy::RequireV3,
            ),
        ] {
            assert_eq!(sg_content_bound_msg_id_policy(ours), theirs);
        }
    }

    /// WHY: the default `[gossip]` section is what every deployed daemon
    /// runs. It must reach saorsa-gossip as an accounting-only budget, so the
    /// upgrade buys measurement and changes not one send decision. A regression
    /// here silently turns metering into shedding fleet-wide.
    #[test]
    fn default_config_reaches_sg_as_observe_only() {
        let config = GossipConfig::default();
        let accepted = leaf_egress_config(&config).expect("default Leaf budget is metered");
        assert_eq!(accepted.policy, BytePolicy::ObserveOnly);
        assert_eq!(
            accepted.hard_bytes_per_second,
            config.leaf_egress_hard_bytes_per_sec
        );
        assert_eq!(
            accepted.soft_bytes_per_second,
            config.leaf_egress_soft_bytes_per_sec
        );
        assert_eq!(accepted.burst_bytes, config.leaf_egress_burst_bytes);
        assert_eq!(
            accepted.max_serialized_frame_bytes,
            MAX_LEAF_GOSSIP_FRAME_BYTES
        );
        assert_eq!(
            effective_byte_policy(Some(accepted)),
            LeafBytePolicy::ObserveOnly
        );
    }

    /// WHY: a Full/relay node exists to forward other people's traffic. If a
    /// byte budget could shed there, one operator's copied config would make a
    /// bootstrap node quietly black-hole the plane it is supposed to serve.
    /// Participation is resolved at runtime, so this is ignored (sg is handed
    /// no budget at all) rather than fatal — a node that becomes Full on its
    /// own must keep starting.
    #[test]
    fn shed_normal_is_refused_on_a_relay_and_without_a_budget() {
        let relay = GossipConfig {
            relay: true,
            byte_policy: LeafBytePolicy::ShedNormal,
            ..Default::default()
        };
        assert!(leaf_egress_config(&relay).is_none());
        assert_eq!(effective_byte_policy(None), LeafBytePolicy::ObserveOnly);

        let resolved_full = GossipConfig {
            participation: ParticipationMode::Full,
            byte_policy: LeafBytePolicy::ShedNormal,
            ..Default::default()
        };
        assert!(leaf_egress_config(&resolved_full).is_none());

        // No hard rate means no accounting, so there is nothing to shed from.
        let unmetered = GossipConfig {
            leaf_egress_hard_bytes_per_sec: 0,
            byte_policy: LeafBytePolicy::ShedNormal,
            ..Default::default()
        };
        assert!(leaf_egress_config(&unmetered).is_none());

        // The one combination that does shed: an opted-in Leaf with a budget.
        let leaf = GossipConfig {
            byte_policy: LeafBytePolicy::ShedNormal,
            ..Default::default()
        };
        let accepted = leaf_egress_config(&leaf).expect("opted-in Leaf sheds");
        assert_eq!(accepted.policy, BytePolicy::ShedNormal);
        assert_eq!(
            effective_byte_policy(Some(accepted)),
            LeafBytePolicy::ShedNormal
        );
    }

    /// WHY: an operator reads `byte_policy` to answer "is this node dropping
    /// gossip?". Echoing what was *requested* would answer that question
    /// wrongly on exactly the nodes where the request was ignored, which are
    /// the nodes someone is debugging. The requested value stays visible
    /// beside it so the ignore is diagnosable.
    #[tokio::test]
    async fn diagnostics_report_the_effective_policy_not_the_requested_one() {
        let mut manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "byte_policy_test",
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                relay: true,
                byte_policy: LeafBytePolicy::ShedNormal,
                ..Default::default()
            })
            .await
            .expect("an ignored policy is not a startup failure");
        let budget = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(budget["byte_policy"], "observe_only");
        assert_eq!(budget["byte_policy_requested"], "shed_normal");
        assert!(budget["leaf_egress"].is_object(), "sg snapshot is reported");

        let mut leaf = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        leaf.configure_egress(&GossipConfig::default())
            .await
            .expect("default budget");
        assert_eq!(
            leaf.egress_diagnostics()["egress_budget"]["byte_policy"],
            "observe_only",
            "a default Leaf meters without shedding"
        );
    }

    fn recorded_eager(
        manager: &PubSubManager,
    ) -> Vec<(PeerId, saorsa_gossip_pubsub::GossipMessage)> {
        let sends = std::mem::take(
            &mut manager
                .transport
                .recorder
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .sends,
        );
        sends
            .into_iter()
            .filter_map(|(peer, bytes)| {
                let message: saorsa_gossip_pubsub::GossipMessage =
                    postcard::from_bytes(&bytes).unwrap();
                (message.header.kind == MessageKind::Eager).then_some((peer, message))
            })
            .collect()
    }

    /// Cumulative EAGER send attempts claimed by sg (stage_stats). Claims are
    /// recorded synchronously before detached forward tasks are spawned, so a
    /// delta taken after `handle_incoming` / publish returns is the settle
    /// target for the test recorder — not a guessed minimum.
    pub(super) fn eager_outbound_attempt_msgs(manager: &PubSubManager) -> u64 {
        manager
            .stage_stats()
            .outbound_by_kind
            .get("eager")
            .map(|meter| meter.msgs)
            .unwrap_or(0)
    }

    /// Count Eager frames for `msg_id` in the recorder without draining.
    fn count_eager_for_msg(manager: &PubSubManager, msg_id: [u8; 32]) -> usize {
        manager
            .transport
            .recorder
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .sends
            .iter()
            .filter(|(_, bytes)| {
                peek_pubsub_header(bytes)
                    .is_some_and(|h| h.kind == MessageKind::Eager && h.msg_id == msg_id)
            })
            .count()
    }

    /// Peek Eager (peer, message) pairs for `msg_id` without draining.
    fn peek_eager_for_msg(
        manager: &PubSubManager,
        msg_id: [u8; 32],
    ) -> Vec<(PeerId, saorsa_gossip_pubsub::GossipMessage)> {
        manager
            .transport
            .recorder
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .sends
            .iter()
            .filter_map(|(peer, bytes)| {
                let message: saorsa_gossip_pubsub::GossipMessage =
                    postcard::from_bytes(bytes).ok()?;
                (message.header.kind == MessageKind::Eager && message.header.msg_id == msg_id)
                    .then_some((*peer, message))
            })
            .collect()
    }

    /// Wait with a declared deadline until every metered EAGER attempt for
    /// `msg_id` has hit the test recorder (complete per-message recipient set).
    /// `attempted == 0` settles immediately as the legitimate empty forward set
    /// (e.g. D=1 inbound from the sole selected peer).
    pub(super) async fn await_eager_settled_for_msg(
        manager: &PubSubManager,
        msg_id: [u8; 32],
        attempted: usize,
    ) -> Vec<(PeerId, saorsa_gossip_pubsub::GossipMessage)> {
        if attempted == 0 {
            return peek_eager_for_msg(manager, msg_id);
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if count_eager_for_msg(manager, msg_id) >= attempted {
                    return peek_eager_for_msg(manager, msg_id);
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "eager fanout for msg did not settle before deadline (wanted {attempted} recorded sends)"
            )
        })
    }

    /// Like [`await_eager_settled_for_msg`], but discovers the sole new msg_id
    /// after a drained recorder (local publish path).
    async fn await_eager_settled_attempts(
        manager: &PubSubManager,
        attempted: usize,
    ) -> Vec<(PeerId, saorsa_gossip_pubsub::GossipMessage)> {
        if attempted == 0 {
            return Vec::new();
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let msg_id = manager
                    .transport
                    .recorder
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .sends
                    .iter()
                    .find_map(|(_, bytes)| {
                        peek_pubsub_header(bytes).and_then(|h| {
                            (h.kind == MessageKind::Eager).then_some(h.msg_id)
                        })
                    });
                if let Some(msg_id) = msg_id {
                    if count_eager_for_msg(manager, msg_id) >= attempted {
                        return peek_eager_for_msg(manager, msg_id);
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "eager publish fanout did not settle before deadline (wanted {attempted} recorded sends)"
            )
        })
    }

    fn slice1_signed_frame(
        kind: MessageKind,
        topic: TopicId,
        payload: Bytes,
        id: [u8; 32],
    ) -> Bytes {
        let key = saorsa_gossip_identity::MlDsaKeyPair::generate().unwrap();
        let mut header = MessageHeader::new(topic, kind, 10);
        header.msg_id = id;
        header.seal_payload_hash(Some(&payload));
        let signature = key.sign(&postcard::to_stdvec(&header).unwrap()).unwrap();
        postcard::to_stdvec(&saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(payload),
            signature,
            public_key: key.public_key().to_vec(),
        })
        .unwrap()
        .into()
    }

    #[tokio::test]
    async fn slice1_four_writers_record_actual_eager_recipients_and_delivery() {
        for (degree, full) in [(1, false), (2, false), (12, false), (0, false), (2, true)] {
            let manager = slice1_manager(degree, full).await;
            let name = "x0x/dm/v1/inbox/slice1";
            let topic = TopicId::new([42; 32]);
            let mut sub = manager.subscribe_topic_id(name.into(), topic).await;
            // Full: the #2187 ceiling of 3 is below sg's floor of 6. Leaf
            // degree 0 (sg's stock 12) and 12 promote to sg's floor of 6.
            let expected = if full {
                3
            } else if degree == 0 || degree == 12 {
                6
            } else {
                degree
            };
            for writer in 0..4 {
                // Permute HashMap-like plane ordering before each actual writer.
                manager
                    .transport
                    .recorder
                    .lock()
                    .unwrap()
                    .as_mut()
                    .unwrap()
                    .peers
                    .rotate_left(1);
                match writer {
                    0 => manager.initialize_topic_peers(topic).await,
                    1 => {
                        manager.refresh_topic_peers().await;
                        manager.refresh_topic_peers().await;
                    }
                    2 => manager.refresh_subscribed_topic_id(name, topic).await,
                    _ => manager.prefer_one_full_bootstrap_eager(&[topic]).await,
                }
                recorded_eager(&manager);
                let publish_before = eager_outbound_attempt_msgs(&manager);
                manager
                    .publish_topic_id(name.into(), topic, Bytes::from(format!("local-{writer}")))
                    .await
                    .unwrap();
                let publish_attempted =
                    (eager_outbound_attempt_msgs(&manager) - publish_before) as usize;
                let sends = await_eager_settled_attempts(&manager, publish_attempted).await;
                assert_eq!(
                    sends.len(),
                    expected,
                    "writer {writer}, D={degree}, full={full}"
                );
                assert_eq!(
                    publish_attempted, expected,
                    "metered publish attempts must match the selected ceiling"
                );
                if expected <= 2 {
                    // #774: only the preferred Full/bootstrap pick is
                    // deterministic. The remaining eager slots are
                    // saorsa-gossip's score-based choice (equal scores are
                    // not tie-broken), so assert the preferred peer plus
                    // the configured count rather than exact identities.
                    let actual = sends
                        .iter()
                        .map(|(peer, _)| *peer.as_bytes())
                        .collect::<HashSet<_>>();
                    assert_eq!(
                        actual.len(),
                        expected,
                        "writer {writer}, D={degree}, full={full}"
                    );
                    assert!(
                        actual.contains(&[8; 32]),
                        "all writers keep the pinned preferred peer eager"
                    );
                }
                recorded_eager(&manager);
                let local = tokio::time::timeout(Duration::from_secs(2), sub.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(local.payload, Bytes::from(format!("local-{writer}")));
                // A selected inbound sender cannot expand stock sg; unlisted
                // inbound expansion is the separate, explicitly held sg gate.
                let inbound_from = PeerId::new([8; 32]);
                let inbound_msg_id = [50 + writer; 32];
                let payload = remote_signed_inner(name, Bytes::from(format!("remote-{writer}")));
                let frame = slice1_signed_frame(MessageKind::Eager, topic, payload, inbound_msg_id);
                let inbound_before = eager_outbound_attempt_msgs(&manager);
                manager.handle_incoming(inbound_from, None, frame).await;
                let inbound_attempted =
                    (eager_outbound_attempt_msgs(&manager) - inbound_before) as usize;
                let sends =
                    await_eager_settled_for_msg(&manager, inbound_msg_id, inbound_attempted).await;
                assert_eq!(
                    sends.len(),
                    inbound_attempted,
                    "settled recipient set must include every metered attempt"
                );
                assert!(
                    sends.iter().all(|(peer, _)| *peer != inbound_from),
                    "forward set must exclude the inbound sender"
                );
                if expected == 1 {
                    // Sole selected peer is the sender: legitimate zero-recipient forward.
                    assert_eq!(
                        inbound_attempted, 0,
                        "D=1 inbound from sole selected peer must claim zero forwards"
                    );
                    assert!(
                        sends.is_empty(),
                        "D=1 inbound from sole selected peer must record zero recipients"
                    );
                } else {
                    assert!(
                        inbound_attempted >= 1,
                        "live eligible recipients must yield positive forward attempts"
                    );
                    assert!(
                        inbound_attempted <= expected,
                        "inbound fanout must obey the selected ceiling"
                    );
                }
                recorded_eager(&manager);
                let received = tokio::time::timeout(Duration::from_secs(2), sub.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(received.payload, Bytes::from(format!("remote-{writer}")));
            }
            assert_eq!(
                manager.egress_diagnostics()["subscribed_topics"][0]["topic_id_hex8"],
                topic.to_string(),
                "named diagnostics must retain the raw DM transport ID"
            );
            let topics = manager.plumtree_topic_ids().await;
            assert!(
                !topics.contains(&TopicId::from_entity(name.as_bytes())),
                "periodic refresh must use the stored raw DM ID"
            );
        }
    }

    #[test]
    fn full_eager_degree_ceiling_is_wave1_value() {
        // Why (#2187 Wave 1): Full nodes run a 3-peer eager tree, below sg's
        // MIN_EAGER_DEGREE (6), to halve relay_forward egress (x0x#2189).
        assert_eq!(FULL_EAGER_DEGREE_CEILING, 3);
    }

    #[tokio::test]
    async fn full_participation_eager_fanout_is_capped_at_ceiling_with_twelve_candidates() {
        // Why (#2187 Wave 1): with 12 candidate peers a Full node must eager-
        // push to exactly FULL_EAGER_DEGREE_CEILING (3) peers per publish,
        // before and after a membership refresh. sg promotes to
        // MIN_EAGER_DEGREE.min(ceiling) = 6.min(3) = 3, so unlike the old
        // ceiling of 6 (#674 design C1) this test DOES discriminate the
        // ceiling: a ceiling of 6 or more would give 6 sends here.
        let manager = slice1_manager(2, true).await;
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: (1..=12).rev().map(|id| PeerId::new([id; 32])).collect(),
            sends: Vec::new(),
        });
        let name = "full-eager-ceiling";
        let mut sub = manager.subscribe(name.into()).await;

        for round in 0..2 {
            if round == 1 {
                manager.refresh_topic_peers().await;
            }
            let before = eager_outbound_attempt_msgs(&manager);
            manager
                .publish(name.into(), Bytes::from(vec![round]))
                .await
                .unwrap();
            let attempted = (eager_outbound_attempt_msgs(&manager) - before) as usize;
            let sends = await_eager_settled_attempts(&manager, attempted).await;
            assert_eq!(
                sends.len(),
                3,
                "Full eager fan-out must equal the 3-peer Full ceiling with 12 candidates"
            );
            recorded_eager(&manager);
            assert!(tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap()
                .is_some());
        }
    }

    #[tokio::test]
    async fn egress_diagnostics_labels_unsubscribed_dm_inbox_via_extra_names() {
        let manager = slice1_manager(2, true).await;
        let agent_id = crate::identity::AgentId([0x42u8; 32]);
        let inbox_topic_id = crate::dm::dm_inbox_topic(&agent_id);
        let mut expected_hasher = blake3::Hasher::new();
        expected_hasher.update(b"x0x/dm/v1/inbox/");
        expected_hasher.update(agent_id.as_bytes());
        let expected_hex8 = hex::encode(&expected_hasher.finalize().as_bytes()[..8]);
        let inbox_hex8 = inbox_topic_id.to_string();
        assert_eq!(inbox_hex8, expected_hex8);
        let inbox_name = crate::dm_inbox::DmInboxService::inbox_topic_name(&agent_id);

        manager
            .publish_topic_id(
                inbox_name.clone(),
                inbox_topic_id,
                Bytes::from_static(b"unsubscribed-dm-inbox-relay"),
            )
            .await
            .unwrap();

        let without_extra = manager.egress_diagnostics();
        let raw_row = without_extra["outbound_by_topic_named"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["topic_id_hex8"] == inbox_hex8)
            .expect("outbound row for unsubscribed DM inbox");
        assert_eq!(raw_row["name"], "unknown-hex");

        let mut extra = HashMap::new();
        extra.insert(inbox_hex8.clone(), inbox_name.clone());
        let with_extra = manager.egress_diagnostics_with_extra_names(&extra);
        let labeled_row = with_extra["outbound_by_topic_named"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["topic_id_hex8"] == inbox_hex8)
            .expect("labeled outbound row for unsubscribed DM inbox");
        assert_eq!(labeled_row["name"], inbox_name);
        assert_eq!(labeled_row["names"], serde_json::json!([inbox_name]));
    }

    #[tokio::test]
    async fn own_publish_on_unsubscribed_topic_is_not_metered_as_relay() {
        let manager = slice1_manager(2, true).await;
        let agent_id = crate::identity::AgentId([0x43u8; 32]);
        let inbox_topic_id = crate::dm::dm_inbox_topic(&agent_id);
        let inbox_name = crate::dm_inbox::DmInboxService::inbox_topic_name(&agent_id);

        manager
            .publish_topic_id(
                inbox_name,
                inbox_topic_id,
                Bytes::from_static(b"own-publish-unsubscribed"),
            )
            .await
            .unwrap();

        let snap = manager.participation_snapshot();
        assert!(
            snap.own_publish_bytes > 0,
            "own publish on an unsubscribed topic must be metered as own_publish"
        );
        assert!(snap.own_publish_msgs > 0);
        assert_eq!(snap.relay_bytes, 0);
        assert_eq!(snap.relay_msgs, 0);
        assert_eq!(snap.epidemic_forward_bytes, 0);
    }

    #[tokio::test]
    async fn own_publish_on_subscribed_topic_is_not_metered_as_epidemic_forward() {
        let manager = slice1_manager(2, false).await;
        let name = "x0x/test/own-publish-subscribed";
        let _sub = manager.subscribe(name.into()).await;
        manager
            .publish(name.into(), Bytes::from_static(b"own-publish-subscribed"))
            .await
            .unwrap();

        let snap = manager.participation_snapshot();
        let eager = manager.stage_stats().outbound_by_kind["eager"].clone();
        assert!(eager.bytes > 0, "the publish must reach the wire meter");
        assert_eq!(snap.own_publish_bytes, eager.bytes);
        assert_eq!(snap.own_publish_msgs, eager.msgs);
        assert_eq!(snap.epidemic_forward_bytes, 0);
        assert_eq!(snap.epidemic_forward_msgs, 0);
        assert_eq!(snap.relay_bytes, 0);
    }

    /// An anti-entropy push is repair, even when the message is this node's
    /// own. saorsa-gossip books its bytes as a local publish, so a node that
    /// has sent no publish and no forward must still agree on both units.
    #[tokio::test]
    async fn anti_entropy_push_of_an_own_message_is_metered_as_repair() {
        #[derive(serde::Serialize)]
        enum AntiEntropyPayload {
            Digest { msg_ids: Vec<[u8; 32]> },
        }

        let manager = slice1_manager(2, false).await;
        manager
            .transport
            .recorder
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .peers
            .clear();
        let name = "x0x/test/anti-entropy-own";
        let _sub = manager.subscribe(name.into()).await;
        manager
            .publish(name.into(), Bytes::from_static(b"nobody-is-connected"))
            .await
            .unwrap();
        assert_eq!(eager_outbound_attempt_msgs(&manager), 0);

        let digest = slice1_signed_frame(
            MessageKind::AntiEntropy,
            TopicId::from_entity(name.as_bytes()),
            postcard::to_stdvec(&AntiEntropyPayload::Digest { msg_ids: vec![] })
                .unwrap()
                .into(),
            [0; 32],
        );
        manager
            .handle_incoming(PeerId::new([7; 32]), None, digest)
            .await;

        let stages = manager.stage_stats();
        assert_eq!(stages.eager_send_causes.anti_entropy_push, 1);
        assert!(stages.outbound_publish_origin.local_bytes > 0);
        let eager = &stages.outbound_by_kind["eager"];
        let snap = manager.participation_snapshot();
        assert_eq!((snap.own_publish_msgs, snap.own_publish_bytes), (0, 0));
        assert_eq!(
            (snap.epidemic_forward_msgs, snap.epidemic_forward_bytes),
            (0, 0)
        );
        assert!(snap.repair_msgs >= eager.msgs);
        assert!(snap.repair_bytes >= eager.bytes);
    }

    #[tokio::test]
    async fn forwards_and_iwant_replies_agree_in_messages_and_bytes() {
        let manager = slice1_manager(2, false).await;
        let name = "x0x/test/forward-and-serve";
        let topic = TopicId::from_entity(name.as_bytes());
        let _sub = manager.subscribe(name.into()).await;
        let id = [0x51; 32];
        manager
            .handle_incoming(
                PeerId::new([8; 32]),
                None,
                slice1_signed_frame(
                    MessageKind::Eager,
                    topic,
                    remote_signed_inner(name, Bytes::from_static(b"remote")),
                    id,
                ),
            )
            .await;
        let forwarded = manager.stage_stats().outbound_by_kind["eager"].clone();
        assert!(forwarded.msgs > 0, "the message must be forwarded");
        await_eager_settled_for_msg(&manager, id, forwarded.msgs as usize).await;
        let snap = manager.participation_snapshot();
        assert_eq!(
            (snap.epidemic_forward_msgs, snap.epidemic_forward_bytes),
            (forwarded.msgs, forwarded.bytes)
        );

        let request = slice1_signed_frame(
            MessageKind::IWant,
            topic,
            postcard::to_stdvec(&vec![id]).unwrap().into(),
            [0; 32],
        );
        manager
            .handle_incoming(PeerId::new([7; 32]), None, request)
            .await;
        let stages = manager.stage_stats();
        assert_eq!(stages.eager_send_causes.iwant_reply, 1);
        let served = stages.outbound_by_kind["eager"].bytes - forwarded.bytes;
        assert!(served > 0);
        let after = manager.participation_snapshot();
        assert_eq!(
            (after.epidemic_forward_msgs, after.epidemic_forward_bytes),
            (forwarded.msgs, forwarded.bytes),
            "a reply to an IWANT is not a forward"
        );
        assert_eq!((after.own_publish_msgs, after.own_publish_bytes), (0, 0));
        assert!(after.repair_msgs > snap.repair_msgs);
        assert!(after.repair_bytes >= snap.repair_bytes + served);
    }

    #[tokio::test]
    async fn slice1_named_meters_repair_and_thresholds_do_not_shed() {
        let manager = slice1_manager(2, false).await;
        let name = "x0x/dm/v1/inbox/slice1-named-meters";
        let topic = TopicId::from_entity(name.as_bytes());
        let mut sub = manager.subscribe(name.into()).await;
        let cached_before = eager_outbound_attempt_msgs(&manager);
        manager
            .publish(name.into(), Bytes::from("cached"))
            .await
            .unwrap();
        let cached_attempted = (eager_outbound_attempt_msgs(&manager) - cached_before) as usize;
        let initial = await_eager_settled_attempts(&manager, cached_attempted).await;
        let id = initial[0].1.header.msg_id;
        recorded_eager(&manager);
        let request = slice1_signed_frame(
            MessageKind::IWant,
            topic,
            postcard::to_stdvec(&vec![id]).unwrap().into(),
            [0; 32],
        );
        // Real cached IWANT handler + spawned send task + outbound recorder.
        let repair_before = eager_outbound_attempt_msgs(&manager);
        manager
            .handle_incoming(PeerId::new([7; 32]), None, request)
            .await;
        let repair_attempted = (eager_outbound_attempt_msgs(&manager) - repair_before) as usize;
        let repaired = await_eager_settled_for_msg(&manager, id, repair_attempted).await;
        assert_eq!(repaired.len(), 1);
        assert_eq!(repaired[0].0, PeerId::new([7; 32]));
        assert_eq!(repaired[0].1.header.msg_id, id);
        recorded_eager(&manager);
        manager.sample_egress();
        let before = manager.egress_diagnostics();
        assert_eq!(before["subscribed_topics"][0]["name"], name);
        assert_eq!(
            before["subscribed_topics"][0]["topic_id_hex8"],
            topic.to_string()
        );
        assert_eq!(before["outbound_by_topic_named"][0]["name"], name);
        assert_eq!(
            before["egress_budget"]["repair"]["iwant_matched_eager_attempt_msgs"],
            1
        );
        assert!(
            before["egress_budget"]["egress_budget_hard_exceeded"]
                .as_u64()
                .unwrap()
                > 0
        );
        let before_refresh_pub = eager_outbound_attempt_msgs(&manager);
        manager
            .publish(name.into(), Bytes::from("after-iwant-before-refresh"))
            .await
            .unwrap();
        let before_refresh_attempted =
            (eager_outbound_attempt_msgs(&manager) - before_refresh_pub) as usize;
        let before_refresh_sends =
            await_eager_settled_attempts(&manager, before_refresh_attempted).await;
        assert!(
            before_refresh_sends.len() <= 2,
            "repair promotion must preserve the ceiling before refresh"
        );
        assert!(
            !before_refresh_sends.is_empty(),
            "publish with live selected peers must record positive eager delivery"
        );
        recorded_eager(&manager);
        manager.refresh_topic_peers().await;
        let after_hard_before = eager_outbound_attempt_msgs(&manager);
        manager
            .publish(name.into(), Bytes::from("after-hard-exceed"))
            .await
            .unwrap();
        let after_hard_attempted =
            (eager_outbound_attempt_msgs(&manager) - after_hard_before) as usize;
        let after_hard_sends = await_eager_settled_attempts(&manager, after_hard_attempted).await;
        assert_eq!(
            after_hard_sends.len(),
            2,
            "byte thresholds never shed sends"
        );
        recorded_eager(&manager);
        let first = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.payload, Bytes::from("cached"));
        assert_eq!(second.payload, Bytes::from("after-iwant-before-refresh"));
        let third = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(third.payload, Bytes::from("after-hard-exceed"));
        assert_eq!(
            manager.egress_diagnostics()["egress_budget"]["egress_budget_hard_exceeded"],
            before["egress_budget"]["egress_budget_hard_exceeded"],
            "HTTP reads must not increment counters"
        );
    }

    #[tokio::test]
    async fn slice1_replacement_after_selected_peer_failure() {
        let manager = slice1_manager(2, false).await;
        let name = "slice1-failover";
        let mut sub = manager.subscribe(name.into()).await;
        // #774: disconnect replacement is no longer lexicographic. The
        // preferred Full/bootstrap pick is deterministic; remaining eager
        // slots refill through saorsa-gossip's score-aware maintenance, so
        // the invariant is the configured eager count plus continued
        // delivery, not exact identities.
        for removed in [vec![8], vec![1, 2]] {
            manager
                .transport
                .recorder
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .peers
                .retain(|peer| !removed.contains(&peer.as_bytes()[0]));
            manager.refresh_topic_peers().await;
            recorded_eager(&manager);
            let payload = Bytes::from(format!("after-removing-{removed:?}"));
            let pub_before = eager_outbound_attempt_msgs(&manager);
            manager.publish(name.into(), payload.clone()).await.unwrap();
            let pub_attempted = (eager_outbound_attempt_msgs(&manager) - pub_before) as usize;
            let sends = await_eager_settled_attempts(&manager, pub_attempted).await;
            assert_eq!(
                sends
                    .iter()
                    .map(|(peer, _)| *peer.as_bytes())
                    .collect::<HashSet<_>>()
                    .len(),
                2,
                "eager degree must be refilled after removing {removed:?}"
            );
            recorded_eager(&manager);
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), sub.recv())
                    .await
                    .unwrap()
                    .unwrap()
                    .payload,
                payload
            );
        }
    }

    #[tokio::test]
    async fn slice1_pinned_sg_caps_unlisted_inbound_and_interleaved_publish() {
        let manager = slice1_manager(2, false).await;
        let name = "slice1-sg-hold";
        let topic = TopicId::from_entity(name.as_bytes());
        let mut sub = manager.subscribe(name.into()).await;
        for peer in [3, 4, 5] {
            let inbound_from = PeerId::new([peer; 32]);
            let inbound_msg_id = [peer; 32];
            let frame = slice1_signed_frame(
                MessageKind::Eager,
                topic,
                remote_signed_inner(name, Bytes::from(vec![peer])),
                inbound_msg_id,
            );
            let inbound_before = eager_outbound_attempt_msgs(&manager);
            manager.handle_incoming(inbound_from, None, frame).await;
            let inbound_attempted =
                (eager_outbound_attempt_msgs(&manager) - inbound_before) as usize;
            let sends =
                await_eager_settled_for_msg(&manager, inbound_msg_id, inbound_attempted).await;
            assert_eq!(sends.len(), inbound_attempted);
            assert!(
                sends.iter().all(|(peer_id, _)| *peer_id != inbound_from),
                "forward set must exclude the unlisted inbound sender"
            );
            assert!(
                inbound_attempted >= 1,
                "unlisted inbound with live selected peers must forward positively"
            );
            assert!(
                inbound_attempted <= 2,
                "inbound handler must cap before forwarding"
            );
            recorded_eager(&manager);
            assert!(tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap()
                .is_some());
            let requester = PeerId::new([peer + 3; 32]);
            let request = slice1_signed_frame(
                MessageKind::IWant,
                topic,
                postcard::to_stdvec(&vec![[peer; 32]]).unwrap().into(),
                [0; 32],
            );
            let repair_before = eager_outbound_attempt_msgs(&manager);
            manager.handle_incoming(requester, None, request).await;
            let repair_attempted = (eager_outbound_attempt_msgs(&manager) - repair_before) as usize;
            let repair =
                await_eager_settled_for_msg(&manager, inbound_msg_id, repair_attempted).await;
            assert_eq!(
                repair.len(),
                1,
                "cached IWANT reply remains available outside selected peers"
            );
            assert_eq!(repair[0].0, requester);
            recorded_eager(&manager);
            let interleave_before = eager_outbound_attempt_msgs(&manager);
            manager
                .publish(name.into(), Bytes::from(vec![peer, 9]))
                .await
                .unwrap();
            let interleave_attempted =
                (eager_outbound_attempt_msgs(&manager) - interleave_before) as usize;
            let interleave = await_eager_settled_attempts(&manager, interleave_attempted).await;
            assert!(
                !interleave.is_empty(),
                "interleaved publish after repair promotion must attempt delivery"
            );
            assert!(
                interleave.len() <= 2,
                "interleaved publish after repair promotion"
            );
            recorded_eager(&manager);
            assert!(tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap()
                .is_some());
        }
        recorded_eager(&manager);
        let final_before = eager_outbound_attempt_msgs(&manager);
        manager
            .publish(name.into(), Bytes::from("between-refreshes"))
            .await
            .unwrap();
        let final_attempted = (eager_outbound_attempt_msgs(&manager) - final_before) as usize;
        let final_sends = await_eager_settled_attempts(&manager, final_attempted).await;
        let actual = final_sends.len();
        assert!(
            !final_sends.is_empty(),
            "between-refreshes publish must attempt positive eager delivery"
        );
        assert!(
            actual <= 2,
            "pinned sg must preserve D between x0x refreshes"
        );
        recorded_eager(&manager);
        eprintln!("Pinned sg #51: D=2, unlisted inbound + interleaved publish, final eager fanout={actual}");
    }

    #[tokio::test]
    async fn slice1_pinned_sg_concurrent_publishers_after_maintenance_timers() {
        let manager = slice1_manager(2, false).await;
        // A DM inbox is Critical and queues concurrent sends. Normal
        // topics intentionally shed when their single sg send slot is occupied.
        let name = "x0x/dm/v1/inbox/slice1-concurrent";
        let topic = TopicId::from_entity(name.as_bytes());
        let mut sub = manager.subscribe(name.into()).await;
        // Exercise two actual maintenance periods (including startup jitter).
        // Keep sg's std::time deadlines and Tokio timers on the same clock.
        for _ in 0..2 {
            tokio::time::sleep(Duration::from_secs(31)).await;
        }
        // #807/#774: the whole connected plane is topic membership and only
        // sg's ceiling caps eager. Which non-preferred peers are eager is
        // sg's score choice (ties are not broken), so the unsolicited
        // senders must be drawn from the LAZY members: sg never forwards an
        // EAGER back to its sender, and a sender that happened to be eager
        // would legitimately reach only one peer.
        let plane: Vec<[u8; 32]> = (1..=8).map(|id| [id; 32]).collect();
        let roles = plane_roles(&manager, topic, &plane);
        assert!(
            roles
                .iter()
                .all(|(_, role)| role == "eager" || role == "lazy"),
            "every connected peer stays eager-or-lazy after maintenance: {roles:?}"
        );
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "eager").count(),
            2,
            "maintenance keeps eager at the Leaf ceiling D=2: {roles:?}"
        );
        assert_eq!(role_for(&manager, topic, [8; 32]), "eager");
        let senders: Vec<u8> = roles
            .iter()
            .filter(|(_, role)| role == "lazy")
            .map(|(peer, _)| peer[0])
            .take(4)
            .collect();
        assert_eq!(senders.len(), 4, "six lazy members exist: {roles:?}");
        let frames = senders
            .into_iter()
            .map(|peer| {
                (
                    PeerId::new([peer; 32]),
                    slice1_signed_frame(
                        MessageKind::Eager,
                        topic,
                        remote_signed_inner(name, Bytes::from(vec![peer])),
                        [peer; 32],
                    ),
                )
            })
            .collect::<Vec<_>>();
        recorded_eager(&manager);
        tokio::join!(
            async {
                for (peer, frame) in frames {
                    manager.handle_incoming(peer, None, frame).await;
                }
            },
            async {
                for id in 10..14 {
                    manager
                        .publish(name.into(), Bytes::from(vec![id]))
                        .await
                        .unwrap();
                }
            }
        );
        // Inbound EAGER fanout uses detached tasks: handler completion alone
        // is not transport evidence. Await all expected recording sends.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let eager_count = manager
                    .transport
                    .recorder
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .sends
                    .iter()
                    .filter(|(_, bytes)| {
                        peek_pubsub_header(bytes).is_some_and(|h| h.kind == MessageKind::Eager)
                    })
                    .count();
                if eager_count >= 16 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("eight messages must reach both selected peers");
        let mut sends_per_message = HashMap::new();
        for (_, message) in recorded_eager(&manager) {
            *sends_per_message.entry(message.header.msg_id).or_insert(0) += 1;
        }
        assert_eq!(sends_per_message.len(), 8);
        assert_eq!(manager.stage_stats().outbound_budget_exhausted, 0);
        assert!(
            sends_per_message.values().all(|count| *count <= 2),
            "each concurrent unsolicited forwarding event obeys D"
        );
        for _ in 0..8 {
            assert!(tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap()
                .is_some());
        }
    }

    #[tokio::test]
    async fn slice1_ihave_iwant_recovers_missed_message_after_selected_failure() {
        let owner = slice1_manager(2, false).await;
        let receiver = slice1_manager(2, false).await;
        let name = "slice1-recovery";
        let topic = TopicId::from_entity(name.as_bytes());
        let _owner_sub = owner.subscribe(name.into()).await;
        let mut receiver_sub = receiver.subscribe(name.into()).await;
        let first_before = eager_outbound_attempt_msgs(&owner);
        owner
            .publish(name.into(), Bytes::from("deliberately-missed"))
            .await
            .unwrap();
        let first_attempted = (eager_outbound_attempt_msgs(&owner) - first_before) as usize;
        let first = await_eager_settled_attempts(&owner, first_attempted).await;
        let id = first[0].1.header.msg_id;
        recorded_eager(&owner);
        // Lose both selected carriers; no initial EAGER reaches the receiver.
        owner
            .transport
            .recorder
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .peers
            .retain(|peer| ![1, 8].contains(&peer.as_bytes()[0]));
        owner.refresh_topic_peers().await;
        let ihave = slice1_signed_frame(
            MessageKind::IHave,
            topic,
            postcard::to_stdvec(&vec![id]).unwrap().into(),
            [0; 32],
        );
        receiver
            .handle_incoming(PeerId::new([3; 32]), None, ihave)
            .await;
        let sends = std::mem::take(
            &mut receiver
                .transport
                .recorder
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .sends,
        );
        let request = sends
            .into_iter()
            .find(|(peer, bytes)| {
                *peer == PeerId::new([3; 32])
                    && peek_pubsub_header(bytes).is_some_and(|h| h.kind == MessageKind::IWant)
            })
            .expect("real IHAVE handler emits IWANT")
            .1;
        let repair_before = eager_outbound_attempt_msgs(&owner);
        owner
            .handle_incoming(PeerId::new([4; 32]), None, request)
            .await;
        let repair_attempted = (eager_outbound_attempt_msgs(&owner) - repair_before) as usize;
        let repair = await_eager_settled_for_msg(&owner, id, repair_attempted).await;
        assert_eq!(repair.len(), 1);
        assert_eq!(repair[0].0, PeerId::new([4; 32]));
        recorded_eager(&owner);
        receiver
            .handle_incoming(
                PeerId::new([3; 32]),
                None,
                postcard::to_stdvec(&repair[0].1).unwrap().into(),
            )
            .await;
        let recovered = tokio::time::timeout(Duration::from_secs(2), receiver_sub.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.payload, Bytes::from("deliberately-missed"));
        let after_before = eager_outbound_attempt_msgs(&owner);
        owner
            .publish(name.into(), Bytes::from("after-recovery"))
            .await
            .unwrap();
        let after_attempted = (eager_outbound_attempt_msgs(&owner) - after_before) as usize;
        let after_sends = await_eager_settled_attempts(&owner, after_attempted).await;
        assert!(after_sends.len() <= 2);
        assert!(!after_sends.is_empty());
    }

    /// #774 harness: a Leaf manager whose connected plane and optional
    /// pinned preferred peer are fully controlled by the test.
    async fn membership_manager(
        degree: usize,
        pinned: Option<[u8; 32]>,
        plane: Vec<PeerId>,
    ) -> PubSubManager {
        let mut network_config = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: vec![],
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..Default::default()
        };
        if let Some(pinned) = pinned {
            network_config.pinned_bootstrap_peers.insert(pinned);
        }
        let node = Arc::new(NetworkNode::new(network_config, None, None).await.unwrap());
        let mut manager = PubSubManager::new_with_participation(
            node,
            test_signing(),
            None,
            ParticipationMode::Leaf,
            "membership_774",
        )
        .unwrap();
        manager
            .configure_egress(&GossipConfig {
                leaf_max_eager_degree: degree,
                ..Default::default()
            })
            .await
            .expect("sg accepts the default observe-only budget");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: plane,
            sends: Vec::new(),
        });
        manager
    }

    /// #774: live sg role for one peer on one topic ("absent" when the peer
    /// is not a topic member at all — the pre-fix failure shape).
    fn role_for(manager: &PubSubManager, topic: TopicId, peer: [u8; 32]) -> String {
        manager
            .stage_stats()
            .peer_scores_by_topic
            .get(&topic.to_string())
            .and_then(|by_peer| by_peer.get(&PeerId::new(peer).to_string()))
            .map_or_else(|| "absent".to_string(), |row| row.role.clone())
    }

    fn score_for(manager: &PubSubManager, topic: TopicId, peer: [u8; 32]) -> f64 {
        manager
            .stage_stats()
            .peer_scores_by_topic
            .get(&topic.to_string())
            .and_then(|by_peer| by_peer.get(&PeerId::new(peer).to_string()))
            .map_or(0.0, |row| row.score)
    }

    fn set_plane(manager: &PubSubManager, plane: Vec<[u8; 32]>) {
        manager
            .transport
            .recorder
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .peers = plane.into_iter().map(PeerId::new).collect();
    }

    /// Poll the recorder until the recorded EAGER fan-out targets equal
    /// `expected` (bounded; publish sends are spawned tasks).
    async fn until_eager_targets(manager: &PubSubManager, expected: &HashSet<[u8; 32]>) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let targets: HashSet<[u8; 32]> = manager
                    .transport
                    .recorder
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .sends
                    .iter()
                    .filter(|(_, bytes)| {
                        peek_pubsub_header(bytes).is_some_and(|h| h.kind == MessageKind::Eager)
                    })
                    .map(|(peer, _)| *peer.as_bytes())
                    .collect();
                if &targets == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("eager fanout did not settle to {expected:?}"));
    }

    /// Poll the recorder for the first frame of `kind` sent to `peer`
    /// (bounded; IHAVE batches ride sg's 100 ms flusher).
    async fn await_frame_to(manager: &PubSubManager, peer: [u8; 32], kind: MessageKind) -> Bytes {
        let peer_id = PeerId::new(peer);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let frame = manager
                    .transport
                    .recorder
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .sends
                    .iter()
                    .find(|(to, bytes)| {
                        *to == peer_id && peek_pubsub_header(bytes).is_some_and(|h| h.kind == kind)
                    })
                    .map(|(_, bytes)| bytes.clone());
                if let Some(frame) = frame {
                    return frame;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {kind:?} frame recorded to {peer:?} within 2s"))
    }

    /// #774: role snapshot for a whole plane, in plane order — compared for
    /// equality across membership passes (steady state must not churn).
    fn plane_roles(
        manager: &PubSubManager,
        topic: TopicId,
        plane: &[[u8; 32]],
    ) -> Vec<([u8; 32], String)> {
        plane
            .iter()
            .map(|peer| (*peer, role_for(manager, topic, *peer)))
            .collect()
    }

    /// WHY (#774): G5→D5 failed because the Leaf eager-degree truncation was
    /// applied to the connected plane BEFORE saorsa-gossip saw it — the
    /// discarded peer was in neither the eager nor the lazy set, so no IHAVE
    /// could ever announce to it and IWANT repair had nothing to repair.
    /// Membership must be the full plane; only the eager degree is capped.
    /// With no preferred peer on the plane, WHICH two of the three
    /// equal-score peers are eager is saorsa-gossip's choice — the pinned
    /// invariant is full membership, exactly two eager, one lazy, and lazy
    /// repair. Fails on the old bytes at the membership assertion (the
    /// beyond-degree peer read "absent").
    #[tokio::test]
    async fn leaf_full_plane_membership_keeps_beyond_degree_peers_lazy_and_repair_eligible() {
        let plane = [[1; 32], [2; 32], [3; 32]];
        let manager =
            membership_manager(2, None, plane.into_iter().map(PeerId::new).collect()).await;
        let name = "x0x/dm/v1/inbox/774-membership";
        let topic = TopicId::new([77; 32]);
        let mut sub = manager.subscribe_topic_id(name.into(), topic).await;

        let roles = plane_roles(&manager, topic, &plane);
        assert!(
            roles.iter().all(|(_, role)| role != "absent"),
            "every connected peer must be a topic member: {roles:?}"
        );
        let eager: HashSet<[u8; 32]> = roles
            .iter()
            .filter(|(_, role)| role == "eager")
            .map(|(peer, _)| *peer)
            .collect();
        let lazy: Vec<[u8; 32]> = roles
            .iter()
            .filter(|(_, role)| role == "lazy")
            .map(|(peer, _)| *peer)
            .collect();
        assert_eq!(
            eager.len(),
            2,
            "Leaf eager degree is capped at two: {roles:?}"
        );
        assert_eq!(
            lazy.len(),
            1,
            "the beyond-degree peer stays lazy: {roles:?}"
        );
        let lazy_peer = lazy[0];

        recorded_eager(&manager);
        manager
            .publish_topic_id(name.into(), topic, Bytes::from("m1"))
            .await
            .unwrap();
        until_eager_targets(&manager, &eager).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            Bytes::from("m1")
        );
        // The eager-degree cap must not strip the lazy repair arm: the 100 ms
        // IHAVE flusher announces the publish to the lazy member.
        await_frame_to(&manager, lazy_peer, MessageKind::IHave).await;

        // Periodic refresh must preserve full membership and the settled
        // roles — never re-truncate, never churn.
        manager.refresh_topic_peers().await;
        manager.refresh_topic_peers().await;
        assert_eq!(
            plane_roles(&manager, topic, &plane),
            roles,
            "steady-state refresh must not change any role"
        );

        recorded_eager(&manager);
        manager
            .publish_topic_id(name.into(), topic, Bytes::from("m2"))
            .await
            .unwrap();
        until_eager_targets(&manager, &eager).await;
        await_frame_to(&manager, lazy_peer, MessageKind::IHave).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            Bytes::from("m2")
        );
    }

    /// WHY (#774 + C5b): the preferred Full/bootstrap pick stays eager, the
    /// per-ACK prefer-one pass must not churn a steady topic, and a
    /// disconnected non-preferred eager peer is replaced (here from the sole
    /// remaining lazy member, so the replacement is exact).
    #[tokio::test]
    async fn leaf_eager_seed_keeps_preferred_bootstrap_and_replaces_disconnected_eager() {
        let plane = [[3; 32], [5; 32], [8; 32]];
        let manager = membership_manager(
            2,
            Some([8; 32]),
            plane.into_iter().map(PeerId::new).collect(),
        )
        .await;
        let name = "x0x/dm/v1/inbox/774-preferred";
        let topic = TopicId::new([78; 32]);
        let mut sub = manager.subscribe_topic_id(name.into(), topic).await;

        let roles = plane_roles(&manager, topic, &plane);
        assert_eq!(role_for(&manager, topic, [8; 32]), "eager");
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "eager").count(),
            2,
            "eager degree is capped at two: {roles:?}"
        );
        let eager: HashSet<[u8; 32]> = roles
            .iter()
            .filter(|(_, role)| role == "eager")
            .map(|(peer, _)| *peer)
            .collect();
        let other_eager = *eager.iter().find(|peer| **peer != [8; 32]).unwrap();

        // Steady-state C5b pass: the atomic reconciliation is idempotent for
        // an already-eager preference — roles must not change at all.
        manager.prefer_one_full_bootstrap_eager(&[topic]).await;
        assert_eq!(
            plane_roles(&manager, topic, &plane),
            roles,
            "repeated preferred call must not churn any role"
        );

        recorded_eager(&manager);
        manager
            .publish_topic_id(name.into(), topic, Bytes::from("ack-path"))
            .await
            .unwrap();
        until_eager_targets(&manager, &eager).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap()
                .unwrap()
                .payload,
            Bytes::from("ack-path")
        );

        // Disconnect the non-preferred eager peer (keep the lazy member):
        // the preferred bootstrap peer is retained and the sole remaining
        // lazy member is promoted to refill the degree.
        let lazy_id = roles
            .iter()
            .find(|(_, role)| role == "lazy")
            .map(|(peer, _)| *peer)
            .unwrap();
        set_plane(&manager, vec![[8; 32], lazy_id]);
        manager.refresh_topic_peers().await;
        assert_eq!(role_for(&manager, topic, [8; 32]), "eager");
        assert_eq!(
            role_for(&manager, topic, lazy_id),
            "eager",
            "the lazy member must be promoted to refill the eager degree"
        );
        assert_eq!(
            role_for(&manager, topic, other_eager),
            "excluded",
            "the disconnected eager peer must leave the topic"
        );
    }

    /// WHY (#1455): with bystander daemons on the plane a Leaf publisher
    /// picks its two EAGER targets with no subscription signal — tied
    /// PeerScores resolve in per-process-randomised hash order, so the
    /// single inbox EAGER frame can land on Leaves that refuse unsubscribed
    /// pass-through and never reach the recipient; the durable send then
    /// pays the legacy bus fallback (#1964: 2 s or more). The send path records the
    /// recipient machine as the inbox owner, and Leaf membership promotes
    /// that owner eager ahead of the C5b Full/bootstrap choice while it
    /// stays connected. With the pin the owner seat is deterministic; the
    /// sweep at the end covers five independent owner draws so a regression
    /// that drops the pin slips through only ~(2/7)^5 of the time.
    #[tokio::test]
    async fn leaf_dm_inbox_owner_is_promoted_eager_over_bystanders() {
        let bystanders = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]];
        let owner = [7; 32];
        let mut plane = bystanders.to_vec();
        plane.push(owner);
        let manager =
            membership_manager(2, None, plane.iter().copied().map(PeerId::new).collect()).await;
        let name = "x0x/dm/v1/inbox/1455-owner-eager";
        let topic = TopicId::new([95; 32]);
        // No subscribe call: the sender is not subscribed to the
        // recipient's inbox (no trusted direct connect), so the publish
        // itself must form the topic membership — the production cold shape.
        manager.note_dm_inbox_owner(topic, MachineId(owner));
        manager
            .publish_topic_id(name.into(), topic, Bytes::from("dm-1455-a"))
            .await
            .unwrap();
        await_frame_to(&manager, owner, MessageKind::Eager).await;
        assert_eq!(role_for(&manager, topic, owner), "eager");
        // The Leaf ceiling still caps EAGER fan-out at two: the owner plus
        // one hash-order bystander; every other bystander stays a lazy
        // member (IHAVE/IWANT-repair-eligible).
        let roles = plane_roles(&manager, topic, &plane);
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "eager").count(),
            2,
            "eager degree stays capped: {roles:?}"
        );
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "lazy").count(),
            bystanders.len() - 1,
            "remaining bystanders stay lazy members: {roles:?}"
        );

        // A later publish re-applies membership idempotently; the owner
        // must stay eager rather than churn.
        manager
            .publish_topic_id(name.into(), topic, Bytes::from("dm-1455-b"))
            .await
            .unwrap();
        assert_eq!(role_for(&manager, topic, owner), "eager");

        // The recipient leaves the plane (moved or offline): the stale
        // owner preference must lapse and the degree refill from the plane
        // instead of holding a disconnected peer eager.
        set_plane(&manager, bystanders.to_vec());
        manager
            .publish_topic_id(name.into(), topic, Bytes::from("dm-1455-c"))
            .await
            .unwrap();
        assert_ne!(
            role_for(&manager, topic, owner),
            "eager",
            "a disconnected owner must not stay eager"
        );
        assert_eq!(
            plane_roles(&manager, topic, &bystanders)
                .iter()
                .filter(|(_, role)| role == "eager")
                .count(),
            2,
            "degree refills from the plane after the owner leaves"
        );

        // Sweep further owners on fresh topics: saorsa-gossip resolves tied
        // scores in per-process-randomised hash order, so ONE owner-topic
        // can miss its owner by luck. Five independent owner draws miss all
        // five seats only ~(2/7)^5 of the time, which is what makes this
        // test a usable pre-fix discriminator.
        for (index, sweep_owner) in [[8; 32], [9; 32], [10; 32], [11; 32]]
            .into_iter()
            .enumerate()
        {
            let sweep_topic = TopicId::new([96 + index as u8; 32]);
            let mut sweep_plane = bystanders.to_vec();
            sweep_plane.push(sweep_owner);
            set_plane(&manager, sweep_plane);
            manager.note_dm_inbox_owner(sweep_topic, MachineId(sweep_owner));
            manager
                .publish_topic_id(
                    format!("x0x/dm/v1/inbox/1455-sweep-{index}"),
                    sweep_topic,
                    Bytes::from(format!("sweep-{index}")),
                )
                .await
                .unwrap();
            assert_eq!(
                role_for(&manager, sweep_topic, sweep_owner),
                "eager",
                "sweep owner {index} must hold an eager seat on its own topic"
            );
        }
    }

    /// #1455: the owner registry is bounded — a daemon that DMs thousands
    /// of agents must not grow it without limit, and eviction is FIFO so a
    /// re-noted topic keeps its place instead of duplicating queue entries.
    #[test]
    fn dm_inbox_owner_registry_is_bounded_fifo() {
        let mut registry = DmInboxOwnerRegistry::default();
        let id_for = |i: u32| {
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&i.to_le_bytes());
            bytes
        };
        for i in 0..u32::try_from(DmInboxOwnerRegistry::CAP).expect("cap fits u32") {
            let bytes = id_for(i);
            registry.note(TopicId::new(bytes), PeerId::new(bytes));
        }
        let oldest = TopicId::new(id_for(0));
        assert!(registry.get(&oldest).is_some());
        // Re-noting a known topic must not grow the FIFO queue past CAP.
        registry.note(oldest, PeerId::new([0xEE; 32]));
        assert!(registry.get(&oldest).is_some(), "re-note keeps the topic");
        registry.note(TopicId::new([0xAA; 32]), PeerId::new([0xAA; 32]));
        assert!(
            registry.get(&oldest).is_none(),
            "the CAP+1-th distinct topic evicts the oldest entry"
        );
        assert_eq!(
            registry.get(&TopicId::new([0xAA; 32])),
            Some(PeerId::new([0xAA; 32])),
            "the newest note survives the eviction"
        );
    }

    /// WHY (#2187): the Full ceiling of 3 is below sg's promotion floor of
    /// 6, which sg upstream does not test. When an eager peer leaves the
    /// connected plane, a membership refresh must promote a lazy peer so the
    /// Full eager set returns to exactly 3; it must not stay at 2 or grow
    /// toward sg's floor.
    #[tokio::test]
    async fn full_eager_set_refills_to_ceiling_three_after_an_eager_peer_leaves() {
        let manager = slice1_manager(2, true).await;
        let plane: Vec<[u8; 32]> = (1..=5).map(|id| [id; 32]).collect();
        set_plane(&manager, plane.clone());
        let name = "x0x/dm/v1/inbox/2187-refill";
        let topic = TopicId::new([87; 32]);
        let _sub = manager.subscribe_topic_id(name.into(), topic).await;
        let eager_of = |peers: &[[u8; 32]]| -> Vec<[u8; 32]> {
            plane_roles(&manager, topic, peers)
                .into_iter()
                .filter(|(_, role)| role == "eager")
                .map(|(peer, _)| peer)
                .collect()
        };
        let before = eager_of(&plane);
        assert_eq!(
            before.len(),
            3,
            "five connected peers fill the Full ceiling of 3"
        );

        let gone = before[0];
        let remaining: Vec<[u8; 32]> = plane.iter().copied().filter(|p| *p != gone).collect();
        set_plane(&manager, remaining.clone());
        manager.refresh_topic_peers().await;

        assert_ne!(
            role_for(&manager, topic, gone),
            "eager",
            "a peer that left the plane is no longer eager"
        );
        let after = eager_of(&remaining);
        assert_eq!(
            after.len(),
            3,
            "the Full eager set returns to the ceiling of 3: {:?}",
            plane_roles(&manager, topic, &remaining)
        );
        assert!(
            after.iter().any(|peer| !before.contains(peer)),
            "a previously lazy peer was promoted to replace the departed one"
        );
        assert!(
            before
                .iter()
                .filter(|peer| **peer != gone)
                .all(|peer| after.contains(peer)),
            "the remaining eager peers are not displaced"
        );
    }

    /// WHY (#807 Full parity): #807 is a Leaf-only defect. The #808 port
    /// made every Full writer, including the per-publish initialize, force
    /// one preferred Full/bootstrap peer eager, displacing a working eager
    /// peer that sg's score had chosen. Pre-#807 Full never forced a
    /// preferred eager peer, and R10 saw Full-node KV delivery slow from
    /// 0.7 s to 110 s. The switch from add-only to replace at publish time
    /// is NOT observable on Full: sg's 1 s connected-peers refresh (sg
    /// 0.5.85 lib.rs:2233-2280) prunes unconnected members on every version,
    /// so this test does not assert add-only. Fails on b2b2a746: the publish
    /// forces the pinned [8] eager over a full eager set.
    #[tokio::test]
    async fn full_publish_initialize_is_add_only_and_never_forces_preferred_eager() {
        // Full, ceiling FULL_EAGER_DEGREE_CEILING (3), pinned bootstrap [8];
        // that many connected peers fill eager.
        let manager = slice1_manager(2, true).await;
        let ceiling = u8::try_from(FULL_EAGER_DEGREE_CEILING).expect("ceiling fits u8");
        let initial: Vec<[u8; 32]> = (1..=ceiling).map(|id| [id; 32]).collect();
        set_plane(&manager, initial.clone());
        let name = "x0x/dm/v1/inbox/807-full-parity";
        let topic = TopicId::new([81; 32]);
        let _sub = manager.subscribe_topic_id(name.into(), topic).await;
        assert!(
            plane_roles(&manager, topic, &initial)
                .iter()
                .all(|(_, role)| role == "eager"),
            "ceiling-many connected peers fill the Full eager ceiling"
        );

        // The pinned Full/bootstrap peer connects; the publish re-seeds.
        let mut grown = initial.clone();
        grown.push([8; 32]);
        set_plane(&manager, grown);
        manager
            .publish_topic_id(name.into(), topic, Bytes::from("full-parity"))
            .await
            .unwrap();

        assert_eq!(
            role_for(&manager, topic, [8; 32]),
            "lazy",
            "Full never forces the preferred peer eager over a full eager set"
        );
        assert!(
            plane_roles(&manager, topic, &initial)
                .iter()
                .all(|(_, role)| role == "eager"),
            "no working eager peer is displaced"
        );
    }

    /// Rule 9: a Full publisher with a saturated non-member mesh must push a
    /// two-member store write to the other member. No IHAVE/IWANT is ferried.
    #[tokio::test]
    async fn full_group_store_write_eager_reaches_roster_member_on_wire() {
        let publisher = PubSubManager::new_with_participation(
            test_node().await,
            test_signing(),
            None,
            ParticipationMode::Full,
            "group_roster_test",
        )
        .expect("publisher");
        *publisher.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let receiver = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("receiver");
        let receiver_peer =
            saorsa_gossip_transport::GossipTransport::local_peer_id(receiver.transport.as_ref());
        let publisher_peer =
            saorsa_gossip_transport::GossipTransport::local_peer_id(publisher.transport.as_ref());
        let topic_name = format!("x0x/group/{}/kv/{}", "ab".repeat(32), "cd".repeat(32));
        let topic = TopicId::from_entity(topic_name.as_bytes());
        let identity = group_identity_for_test(&publisher);
        let member_agent = AgentId([42; 32]);
        authorize_group_peer_for_test(
            &identity.bindings,
            member_agent,
            MachineId(*receiver_peer.as_bytes()),
        )
        .await;
        let mut nonmembers: Vec<[u8; 32]> = (1..=13).map(|n| [n; 32]).collect();
        set_plane(&publisher, nonmembers.clone());
        let _publisher_sub = publisher.subscribe(topic_name.clone()).await;
        let mut receiver_sub = receiver.subscribe(topic_name.clone()).await;
        nonmembers.push(*receiver_peer.as_bytes());
        set_plane(&publisher, nonmembers);
        publisher.refresh_topic_peers().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while role_for(&publisher, topic, *receiver_peer.as_bytes()) == "absent" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("connected member becomes a topic peer");
        let connected = publisher.transport.connected_peer_ids().await;
        assert!(
            publisher
                .preferred_roster_peers(topic, &connected)
                .await
                .is_empty(),
            "a member has no roster preference before the roster is installed"
        );

        publisher
            .replace_group_rosters(vec![("ab".repeat(32), String::new(), vec![member_agent])])
            .await;
        assert_eq!(
            publisher.preferred_roster_peers(topic, &connected).await,
            vec![receiver_peer]
        );
        assert_eq!(
            role_for(&publisher, topic, *receiver_peer.as_bytes()),
            "eager"
        );
        publisher
            .publish(topic_name, Bytes::from_static(b"owner-gss"))
            .await
            .expect("publish store write");
        let frame = await_frame_to(&publisher, *receiver_peer.as_bytes(), MessageKind::Eager).await;
        receiver.handle_incoming(publisher_peer, None, frame).await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), receiver_sub.recv())
            .await
            .expect("wire delivery timeout")
            .expect("subscriber delivery");
        assert_eq!(delivered.payload, Bytes::from_static(b"owner-gss"));
    }

    #[tokio::test]
    async fn anonymous_authenticated_group_member_is_eager_without_discovery_certificate() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "anonymous_group_member",
        )
        .expect("manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let identity = group_identity_for_test(&manager);
        let member = AgentId([40; 32]);
        let group_id = "ab".repeat(32);
        let topic_name = format!("x0x/group/{group_id}/kv/{}", "cd".repeat(32));
        let topic = TopicId::from_entity(topic_name.as_bytes());
        let plane: Vec<[u8; 32]> = (1..=14).map(|n| [n; 32]).collect();
        set_plane(&manager, plane.clone());
        let _sub = manager.subscribe(topic_name).await;
        let machine = MachineId(
            plane
                .into_iter()
                .find(|peer| role_for(&manager, topic, *peer) == "lazy")
                .expect("fourteen peers leave an ordinary lazy peer"),
        );
        authorize_group_peer_for_test(&identity.bindings, member, machine).await;
        assert_eq!(role_for(&manager, topic, machine.0), "lazy");
        manager
            .replace_group_rosters(vec![(group_id, String::new(), vec![member])])
            .await;
        assert_eq!(role_for(&manager, topic, machine.0), "eager");
    }

    #[tokio::test]
    async fn metadata_and_state_sync_subscribed_before_roster_are_reclassified() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "group_topic_mapping_before_roster",
        )
        .expect("manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let group_id = "ab".repeat(32);
        let metadata = format!("x0x/group/{group_id}/metadata");
        let state_sync = format!("x0x/group/{group_id}/kv/{}/state-sync", "cd".repeat(32));
        let identity = group_identity_for_test(&manager);
        let member = AgentId([40; 32]);
        let machine = MachineId([90; 32]);
        authorize_group_peer_for_test(&identity.bindings, member, machine).await;
        let mut plane: Vec<[u8; 32]> = (1..=13).map(|n| [n; 32]).collect();
        plane.push(machine.0);
        set_plane(&manager, plane);

        let _metadata_sub = manager.subscribe(metadata.clone()).await;
        let _state_sync_sub = manager.subscribe(state_sync.clone()).await;
        manager.refresh_topic_peers().await;
        let connected = manager.transport.connected_peer_ids().await;
        for name in [&metadata, &state_sync] {
            let topic = TopicId::from_entity(name.as_bytes());
            assert_ne!(
                role_for(&manager, topic, machine.0),
                "absent",
                "{name} must include the connected member before roster loading"
            );
            assert!(
                manager
                    .preferred_roster_peers(topic, &connected)
                    .await
                    .is_empty(),
                "{name} must have no roster preference before rosters load"
            );
        }

        manager
            .replace_group_rosters(vec![(group_id, metadata.clone(), vec![member])])
            .await;
        for name in [&metadata, &state_sync] {
            let topic = TopicId::from_entity(name.as_bytes());
            assert_eq!(
                manager.preferred_roster_peers(topic, &connected).await,
                vec![PeerId::new(machine.0)],
                "{name} must map to its group's authenticated roster member"
            );
            assert_eq!(
                role_for(&manager, topic, machine.0),
                "eager",
                "{name} must promote the member after roster loading"
            );
        }
    }

    #[tokio::test]
    async fn roster_change_refreshes_only_affected_group_topics() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "scoped_roster_refresh",
        )
        .expect("manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let group_a = "ab".repeat(32);
        let group_b = "cd".repeat(32);
        let topic_a_name = format!("x0x/group/{group_a}/kv/{}", "01".repeat(32));
        let topic_b_name = format!("x0x/group/{group_b}/kv/{}", "02".repeat(32));
        let topic_a = TopicId::from_entity(topic_a_name.as_bytes());
        let topic_b = TopicId::from_entity(topic_b_name.as_bytes());
        let passthrough = TopicId::from_entity(b"unrelated-full-passthrough");
        let identity = group_identity_for_test(&manager);
        for n in [70, 71, 72] {
            authorize_group_peer_for_test(
                &identity.bindings,
                AgentId([n - 30; 32]),
                MachineId([n; 32]),
            )
            .await;
        }
        set_plane(&manager, vec![[70; 32], [71; 32], [72; 32]]);
        let _sub_a = manager.subscribe(topic_a_name).await;
        let _sub_b = manager.subscribe(topic_b_name).await;
        manager.set_known_plumtree_topics_for_test(vec![topic_a, topic_b, passthrough]);
        manager
            .replace_group_rosters(vec![
                (group_a.clone(), String::new(), vec![AgentId([40; 32])]),
                (group_b.clone(), String::new(), vec![AgentId([42; 32])]),
            ])
            .await;
        manager.take_refreshed_topic_ids();

        manager
            .replace_group_rosters(vec![
                (group_a, String::new(), vec![AgentId([41; 32])]),
                (group_b, String::new(), vec![AgentId([42; 32])]),
            ])
            .await;
        let refreshed = manager.take_refreshed_topic_ids();
        assert_eq!(refreshed, vec![topic_a], "only group A changed");
        let connected = manager.transport.connected_peer_ids().await;
        assert_eq!(
            manager.preferred_roster_peers(topic_a, &connected).await,
            vec![PeerId::new([71; 32])]
        );
        assert_eq!(
            manager.preferred_roster_peers(topic_b, &connected).await,
            vec![PeerId::new([72; 32])]
        );
    }

    #[tokio::test]
    async fn group_roster_change_replaces_preference_and_rendezvous_is_stable() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "group_roster_change",
        )
        .expect("manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let group_id = "ef".repeat(32);
        let name = format!("x0x/group/{group_id}/kv/{}", "12".repeat(32));
        let topic = TopicId::from_entity(name.as_bytes());
        let identity = group_identity_for_test(&manager);
        for n in 20..=30 {
            authorize_group_peer_for_test(
                &identity.bindings,
                AgentId([n; 32]),
                MachineId([n + 40; 32]),
            )
            .await;
        }
        let mut plane: Vec<[u8; 32]> = (1..=13).map(|n| [n; 32]).collect();
        plane.extend((20..=30).map(|n| [n + 40; 32]));
        set_plane(&manager, plane);
        let _sub = manager.subscribe(name).await;
        let first: Vec<AgentId> = (20..=29).map(|n| AgentId([n; 32])).collect();
        manager
            .replace_group_rosters(vec![(group_id.clone(), String::new(), first.clone())])
            .await;
        let connected = manager.transport.connected_peer_ids().await;
        let chosen = manager.preferred_roster_peers(topic, &connected).await;
        assert_eq!(chosen.len(), FULL_EAGER_DEGREE_CEILING);
        let eager_count = connected
            .iter()
            .filter(|peer| role_for(&manager, topic, *peer.as_bytes()) == "eager")
            .count();
        assert!(
            eager_count <= FULL_EAGER_DEGREE_CEILING,
            "group KV topic eager count ({eager_count}) must not exceed FULL_EAGER_DEGREE_CEILING"
        );
        let mut reversed = first;
        reversed.reverse();
        manager
            .replace_group_rosters(vec![(group_id.clone(), String::new(), reversed)])
            .await;
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            chosen
        );

        // Remove one selected member and add a connected replacement. A
        // removed member may remain ordinary eager by score, but is no longer
        // protected by the roster preference.
        let removed = AgentId([chosen[0].as_bytes()[0] - 40; 32]);
        let updated: Vec<AgentId> = (20..=30)
            .map(|n| AgentId([n; 32]))
            .filter(|id| *id != removed)
            .collect();
        manager
            .replace_group_rosters(vec![(group_id, String::new(), updated)])
            .await;
        let refreshed = manager.preferred_roster_peers(topic, &connected).await;
        assert_eq!(refreshed.len(), FULL_EAGER_DEGREE_CEILING);
        assert!(!refreshed.contains(&chosen[0]));
        assert!(
            refreshed
                .iter()
                .filter(|peer| !chosen.contains(peer))
                .count()
                <= 1,
            "one roster replacement changes at most one rendezvous winner"
        );
    }

    #[tokio::test]
    async fn group_preference_requires_authenticated_binding_and_current_pairing() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "group_roster_identity",
        )
        .expect("manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let identity = group_identity_for_test(&manager);
        let member = AgentId([40; 32]);
        let legitimate = MachineId([90; 32]);
        let attacker = MachineId([91; 32]);
        let group_id = "ef".repeat(32);
        let topic_name = format!("x0x/group/{group_id}/kv/{}", "12".repeat(32));
        let topic = TopicId::from_entity(topic_name.as_bytes());
        set_plane(&manager, vec![legitimate.0, attacker.0]);
        let _sub = manager.subscribe(topic_name).await;
        manager
            .replace_group_rosters(vec![(group_id, String::new(), vec![member])])
            .await;
        let connected = manager.transport.connected_peer_ids().await;
        assert!(
            manager
                .preferred_roster_peers(topic, &connected)
                .await
                .is_empty(),
            "connected roster claim without authenticated binding is not preferred"
        );
        authorize_group_peer_for_test(&identity.bindings, member, legitimate).await;
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            vec![PeerId::new(legitimate.0)]
        );

        // Both transport peers are connected, but only the legitimate
        // machine has authenticated binding evidence for this roster AgentId.
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            vec![PeerId::new(legitimate.0)]
        );

        // The authenticated cache intentionally survives revocation; a
        // retired pairing must nonetheless lose its roster preference.
        identity.revoked.write().await.union_bundle_retired(&[
            crate::revocation::AgentMachineBinding {
                agent: member,
                machine: legitimate,
                move_epoch: 1,
            },
        ]);
        assert!(manager
            .preferred_roster_peers(topic, &connected)
            .await
            .is_empty());
    }

    #[tokio::test]
    async fn leaf_group_topic_keeps_bootstrap_when_roster_is_empty() {
        let manager = slice1_manager(2, false).await;
        let group_id = "aa".repeat(32);
        let name = format!("x0x/group/{group_id}/kv/{}", "bb".repeat(32));
        let topic = TopicId::from_entity(name.as_bytes());
        set_plane(&manager, vec![[1; 32], [2; 32]]);
        let _sub = manager.subscribe(name).await;
        set_plane(&manager, vec![[1; 32], [2; 32], [8; 32]]);
        manager
            .replace_group_rosters(vec![(group_id, String::new(), Vec::new())])
            .await;
        assert_eq!(
            role_for(&manager, topic, [8; 32]),
            "eager",
            "an empty roster must retain the #774 bootstrap fallback"
        );
    }

    #[tokio::test]
    async fn leaf_group_roster_and_bootstrap_stay_eager_through_refresh_and_publish() {
        let manager = slice1_manager(2, false).await;
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let group_id = "ac".repeat(32);
        let name = format!("x0x/group/{group_id}/kv/{}", "bd".repeat(32));
        let topic = TopicId::from_entity(name.as_bytes());
        let identity = group_identity_for_test(&manager);
        let members: Vec<AgentId> = (9..=11).map(|n| AgentId([n + 38; 32])).collect();
        for (member, machine) in members.iter().zip(9..=11) {
            authorize_group_peer_for_test(&identity.bindings, *member, MachineId([machine; 32]))
                .await;
        }
        set_plane(
            &manager,
            vec![[1; 32], [2; 32], [8; 32], [9; 32], [10; 32], [11; 32]],
        );
        manager
            .replace_group_rosters(vec![(group_id, String::new(), members)])
            .await;
        let _sub = manager.subscribe(name.clone()).await;
        let connected = manager.transport.connected_peer_ids().await;
        let top_roster = manager.preferred_roster_peers(topic, &connected).await;
        assert_eq!(top_roster.len(), 2);
        let kept_roster = *top_roster[0].as_bytes();
        let before = manager.stage_stats().message_kinds;
        for _ in 0..2 {
            manager.refresh_topic_peers().await;
            for id in [[8; 32], kept_roster] {
                assert_eq!(role_for(&manager, topic, id), "eager");
            }
            let eager_count = connected
                .iter()
                .filter(|peer| role_for(&manager, topic, *peer.as_bytes()) == "eager")
                .count();
            assert!(
                eager_count <= 2,
                "leaf group topic eager count ({eager_count}) must not exceed leaf ceiling 2"
            );
            manager
                .publish(name.clone(), Bytes::from_static(b"leaf-group-write"))
                .await
                .expect("group publish");
            for id in [[8; 32], kept_roster] {
                assert_eq!(role_for(&manager, topic, id), "eager");
            }
            let after = manager.stage_stats().message_kinds;
            assert_eq!(
                after.prune, before.prune,
                "refresh/publish pruned eager peers"
            );
            assert_eq!(
                after.graft, before.graft,
                "refresh/publish regrafted eager peers"
            );
        }
        let _frame = await_frame_to(&manager, kept_roster, MessageKind::Eager).await;

        // Negative control: the former singular bootstrap wrapper collapses the
        // preference to one peer and promoting a non-eager peer displaces the
        // roster selection; restoring the capped two-peer set regrafts it.
        let before_old_order = manager.stage_stats().message_kinds;
        manager
            .plumtree
            .set_topic_peers_with_preferred_eager(topic, connected, Some(PeerId::new([1; 32])))
            .await;
        let after_singular = manager.stage_stats().message_kinds;
        assert!(after_singular.prune > before_old_order.prune);
        manager
            .plumtree
            .set_topic_preferred_eager_set(topic, &[PeerId::new([8; 32]), PeerId::new(kept_roster)])
            .await;
        assert!(manager.stage_stats().message_kinds.graft > after_singular.graft);
    }

    #[tokio::test]
    async fn group_kv_topic_preferred_eager_capped_at_full_and_leaf_ceilings() {
        let group_id = "f1".repeat(32);
        let store_hex = "e2".repeat(32);
        let kv_data = format!("x0x/group/{group_id}/kv/{store_hex}");
        let kv_sync = format!("{kv_data}/state-sync");
        let kv_data_id = TopicId::from_entity(kv_data.as_bytes());
        let kv_sync_id = TopicId::from_entity(kv_sync.as_bytes());

        // 1. Full node with 10 authorized connected roster members: capped at FULL_EAGER_DEGREE_CEILING (3).
        let full = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "full_cap_test",
        )
        .expect("full manager");
        *full.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let full_id = group_identity_for_test(&full);
        let members: Vec<AgentId> = (20..30).map(|n| AgentId([n; 32])).collect();
        let mut full_plane: Vec<[u8; 32]> = Vec::with_capacity(10);
        for n in 20..30 {
            authorize_group_peer_for_test(
                &full_id.bindings,
                AgentId([n; 32]),
                MachineId([n + 40; 32]),
            )
            .await;
            full_plane.push([n + 40; 32]);
        }
        set_plane(&full, full_plane.clone());
        let _full_data_sub = full.subscribe(kv_data.clone()).await;
        let _full_sync_sub = full.subscribe(kv_sync.clone()).await;
        full.replace_group_rosters(vec![(group_id.clone(), String::new(), members.clone())])
            .await;
        let connected = full.transport.connected_peer_ids().await;
        for (name, topic) in [(&kv_data, kv_data_id), (&kv_sync, kv_sync_id)] {
            let preferred = full.preferred_roster_peers(topic, &connected).await;
            assert_eq!(
                preferred.len(),
                FULL_EAGER_DEGREE_CEILING,
                "{name} preferred roster peers must be capped at FULL_EAGER_DEGREE_CEILING"
            );
            let eager_count = full_plane
                .iter()
                .filter(|peer| role_for(&full, topic, **peer) == "eager")
                .count();
            assert!(
                eager_count <= FULL_EAGER_DEGREE_CEILING,
                "{name} eager count ({eager_count}) must be <= {FULL_EAGER_DEGREE_CEILING}"
            );
        }

        // 2. Leaf node (leaf_max_eager_degree = 2) with 10 roster members + bootstrap: capped at 2.
        let leaf = slice1_manager(2, false).await;
        let leaf_id = group_identity_for_test(&leaf);
        for n in 20..30 {
            authorize_group_peer_for_test(
                &leaf_id.bindings,
                AgentId([n; 32]),
                MachineId([n + 40; 32]),
            )
            .await;
        }
        let mut leaf_plane = vec![[8; 32]];
        leaf_plane.extend(full_plane);
        set_plane(&leaf, leaf_plane.clone());
        let _leaf_data_sub = leaf.subscribe(kv_data.clone()).await;
        let _leaf_sync_sub = leaf.subscribe(kv_sync.clone()).await;
        leaf.replace_group_rosters(vec![(group_id, String::new(), members)])
            .await;
        let connected = leaf.transport.connected_peer_ids().await;
        for (name, topic) in [(&kv_data, kv_data_id), (&kv_sync, kv_sync_id)] {
            let preferred = leaf.preferred_roster_peers(topic, &connected).await;
            assert_eq!(
                preferred.len(),
                2,
                "{name} preferred roster peers on leaf must be capped at leaf ceiling 2"
            );
            let eager_count = leaf_plane
                .iter()
                .filter(|peer| role_for(&leaf, topic, **peer) == "eager")
                .count();
            assert!(
                eager_count <= 2,
                "{name} eager count on leaf ({eager_count}) must be <= 2"
            );
        }
    }

    #[tokio::test]
    async fn group_topic_classification_clears_on_drop_unsubscribe_and_withdrawal() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let group_id = "ac".repeat(32);
        let name = format!("x0x/group/{group_id}/kv/{}", "bd".repeat(32));
        let topic = TopicId::from_entity(name.as_bytes());
        manager
            .replace_group_rosters(vec![(group_id.clone(), String::new(), Vec::new())])
            .await;
        let sub = manager.subscribe(name.clone()).await;
        assert!(manager.group_topic_by_id.read().await.contains_key(&topic));
        drop(sub);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.group_topic_by_id.read().await.contains_key(&topic) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("last subscriber clears classification");

        let old_sub = manager.subscribe(name.clone()).await;
        assert!(manager.group_topic_by_id.read().await.contains_key(&topic));
        manager.replace_group_rosters(Vec::new()).await;
        assert!(
            !manager.group_topic_by_id.read().await.contains_key(&topic),
            "withdrawn group must lose its topic preference before subscription drops"
        );
        manager
            .replace_group_rosters(vec![(group_id, String::new(), Vec::new())])
            .await;
        assert!(manager.group_topic_by_id.read().await.contains_key(&topic));
        manager.unsubscribe(&name).await;
        assert!(!manager.group_topic_by_id.read().await.contains_key(&topic));
        let new_sub = manager.subscribe(name.clone()).await;
        assert!(manager.group_topic_by_id.read().await.contains_key(&topic));
        let completed_before = manager.drop_completed.load(Ordering::Relaxed);
        drop(old_sub);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.drop_completed.load(Ordering::Relaxed) == completed_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("old generation drop completed");
        assert!(manager.group_topic_by_id.read().await.contains_key(&topic));
        assert_eq!(manager.topic_ref_counts.read().await[&name].count, 1);
        drop(new_sub);
    }

    #[tokio::test]
    async fn group_subscribe_registration_is_serialized_with_unsubscribe() {
        let manager = PubSubManager::new(test_node().await, test_signing()).expect("manager");
        let group_id = "ae".repeat(32);
        let name = format!("x0x/group/{group_id}/kv/{}", "bf".repeat(32));
        let topic = TopicId::from_entity(name.as_bytes());
        manager
            .replace_group_rosters(vec![(group_id, String::new(), Vec::new())])
            .await;
        let guard = manager
            .group_preference_apply_locks
            .name_shard(&name)
            .lock()
            .await;
        let mut pending = Box::pin(manager.subscribe(name.clone()));
        assert!(matches!(
            futures::poll!(pending.as_mut()),
            std::task::Poll::Pending
        ));
        assert!(!manager.topic_ref_counts.read().await.contains_key(&name));
        drop(guard);
        let sub = pending.await;
        assert!(manager.group_topic_by_id.read().await.contains_key(&topic));
        let completed_before = manager.drop_completed.load(Ordering::Relaxed);
        drop(sub);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.drop_completed.load(Ordering::Relaxed) == completed_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first subscription drop completed");

        let manager = Arc::new(manager);
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.subscribe_after_registration_pause.lock().unwrap() =
            Some((entered.clone(), release.clone()));
        let subscribing = {
            let manager = manager.clone();
            let name = name.clone();
            tokio::spawn(async move { manager.subscribe(name).await })
        };
        entered.wait().await;
        manager.unsubscribe(&name).await;
        release.wait().await;
        let stale = subscribing.await.expect("subscribe task");
        assert!(!manager.topic_ref_counts.read().await.contains_key(&name));
        assert!(!manager.group_topic_by_id.read().await.contains_key(&topic));
        assert!(!manager
            .subscribed_topic_ids
            .read()
            .unwrap()
            .contains(&topic));
        let completed_before = manager.drop_completed.load(Ordering::Relaxed);
        drop(stale);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.drop_completed.load(Ordering::Relaxed) == completed_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("canceled generation drop completed");

        // A pauses after registration; unsubscribe removes it, then B
        // re-subscribes before A reaches SG subscribe_ready. A must return
        // a closed handle and cannot consume B's later publication.
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.subscribe_after_registration_pause.lock().unwrap() =
            Some((entered.clone(), release.clone()));
        let stale_task = {
            let manager = manager.clone();
            let name = name.clone();
            tokio::spawn(async move { manager.subscribe(name).await })
        };
        entered.wait().await;
        manager.unsubscribe(&name).await;
        *manager.subscribe_after_registration_pause.lock().unwrap() = None;
        let mut current = manager.subscribe(name.clone()).await;
        release.wait().await;
        let mut stale = stale_task.await.expect("stale subscribe task");
        assert!(stale.recv().await.is_none(), "stale handle must be closed");
        manager
            .publish(name.clone(), Bytes::from_static(b"new-generation"))
            .await
            .expect("publish to current generation");
        let delivered = tokio::time::timeout(Duration::from_secs(2), current.recv())
            .await
            .expect("current receiver timeout")
            .expect("current receiver closed");
        assert_eq!(delivered.payload, Bytes::from_static(b"new-generation"));

        // A has already passed the generation check. Unsubscribe and B
        // finish before A claims. A must not join B's slot.
        drop(current);
        let completed_before = manager.drop_completed.load(Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.drop_completed.load(Ordering::Relaxed) == completed_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("current generation drop completed");
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.subscribe_before_claim_pause.lock().unwrap() =
            Some((entered.clone(), release.clone()));
        let stale_task = {
            let manager = manager.clone();
            let name = name.clone();
            tokio::spawn(async move { manager.subscribe(name).await })
        };
        entered.wait().await;
        manager.unsubscribe(&name).await;
        *manager.subscribe_before_claim_pause.lock().unwrap() = None;
        let mut current = manager.subscribe(name.clone()).await;
        release.wait().await;
        let mut stale = stale_task.await.expect("subscribe paused before the claim");
        let closed = tokio::time::timeout(Duration::from_secs(2), stale.recv()).await;
        assert!(
            matches!(closed, Ok(None)),
            "a subscribe past the generation check must not join the replacement"
        );
        manager
            .publish(name.clone(), Bytes::from_static(b"after-claim-gap"))
            .await
            .expect("publish to the replacement generation");
        let delivered = tokio::time::timeout(Duration::from_secs(2), current.recv())
            .await
            .expect("replacement receiver timeout")
            .expect("replacement receiver closed");
        assert_eq!(delivered.payload, Bytes::from_static(b"after-claim-gap"));

        // Without a replacement, the paused subscribe must not open an SG
        // receiver after unsubscribe removed the membership.
        drop(current);
        let completed_before = manager.drop_completed.load(Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.drop_completed.load(Ordering::Relaxed) == completed_before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("replacement drop completed");
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.subscribe_before_claim_pause.lock().unwrap() =
            Some((entered.clone(), release.clone()));
        let stale_task = {
            let manager = manager.clone();
            let name = name.clone();
            tokio::spawn(async move { manager.subscribe(name).await })
        };
        entered.wait().await;
        manager.unsubscribe(&name).await;
        release.wait().await;
        let mut stale = stale_task.await.expect("subscribe with no replacement");
        let closed = tokio::time::timeout(Duration::from_secs(2), stale.recv()).await;
        assert!(
            matches!(closed, Ok(None)),
            "unsubscribe must win over a subscribe that already passed the check"
        );
        assert!(!manager
            .subscribed_topic_ids
            .read()
            .unwrap()
            .contains(&topic));
        *manager.subscribe_before_claim_pause.lock().unwrap() = None;
        let mut fresh = manager.subscribe(name.clone()).await;
        manager
            .publish(name, Bytes::from_static(b"fresh"))
            .await
            .expect("publish to a fresh subscribe");
        let delivered = tokio::time::timeout(Duration::from_secs(2), fresh.recv())
            .await
            .expect("fresh receiver timeout")
            .expect("fresh receiver closed");
        assert_eq!(delivered.payload, Bytes::from_static(b"fresh"));
    }

    #[tokio::test]
    async fn unrelated_topics_do_not_wait_for_a_busy_preference_shard() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let busy = TopicId::new([1; 32]);
        let other = TopicId::new([2; 32]);
        assert!(!std::ptr::eq(
            manager.group_preference_apply_locks.shard(busy),
            manager.group_preference_apply_locks.shard(other)
        ));
        let busy_guard = manager
            .group_preference_apply_locks
            .shard(busy)
            .lock()
            .await;
        tokio::time::timeout(
            Duration::from_secs(2),
            manager.apply_topic_membership(
                other,
                TopicMembership {
                    full: Vec::new(),
                    preferred_candidates: Vec::new(),
                },
            ),
        )
        .await
        .expect("unrelated topic waited for busy shard");
        let mut same_topic = Box::pin(manager.apply_topic_membership(
            busy,
            TopicMembership {
                full: Vec::new(),
                preferred_candidates: Vec::new(),
            },
        ));
        assert!(matches!(
            futures::poll!(same_topic.as_mut()),
            std::task::Poll::Pending
        ));
        drop(busy_guard);
        same_topic.await;

        let busy_name = "x0x/test/busy-name";
        let other_name = (0..64)
            .map(|n| format!("x0x/test/other-name-{n}"))
            .find(|name| {
                !std::ptr::eq(
                    manager.group_preference_apply_locks.name_shard(busy_name),
                    manager.group_preference_apply_locks.name_shard(name),
                )
            })
            .expect("different name shard");
        let busy_name_guard = manager
            .group_preference_apply_locks
            .name_shard(busy_name)
            .lock()
            .await;
        let unrelated = tokio::time::timeout(Duration::from_secs(2), manager.subscribe(other_name))
            .await
            .expect("unrelated subscribe waited for busy name shard");
        drop(busy_name_guard);
        drop(unrelated);
    }

    #[tokio::test]
    async fn metadata_topic_move_never_mix_old_classification_with_new_roster() {
        let manager = Arc::new(
            PubSubManager::new_with_participation(
                test_node().await,
                test_support::signing_context(),
                None,
                ParticipationMode::Full,
                "metadata_move",
            )
            .expect("manager"),
        );
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let name = "x0x/group/metadata-move".to_string();
        let topic = TopicId::from_entity(name.as_bytes());
        let identity = group_identity_for_test(&manager);
        for n in 90..=92 {
            authorize_group_peer_for_test(
                &identity.bindings,
                AgentId([n - 40; 32]),
                MachineId([n; 32]),
            )
            .await;
        }
        set_plane(&manager, vec![[90; 32], [91; 32], [92; 32]]);
        manager
            .replace_group_rosters(vec![
                ("A".into(), name.clone(), vec![AgentId([50; 32])]),
                ("B".into(), "other".into(), vec![AgentId([52; 32])]),
            ])
            .await;
        let _sub = manager.subscribe(name.clone()).await;
        let connected = manager.transport.connected_peer_ids().await;
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            vec![PeerId::new([90; 32])]
        );

        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.roster_after_swap_pause.lock().unwrap() = Some((entered.clone(), release.clone()));
        let replacing = {
            let manager = manager.clone();
            let name = name.clone();
            tokio::spawn(async move {
                manager
                    .replace_group_rosters(vec![
                        ("A".into(), "other-new".into(), vec![AgentId([51; 32])]),
                        ("B".into(), name, vec![AgentId([52; 32])]),
                    ])
                    .await;
            })
        };
        entered.wait().await;
        manager.refresh_topic_peers().await;
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            vec![PeerId::new([90; 32])],
            "old topic classification must retain its old roster until reconciliation"
        );
        release.wait().await;
        replacing.await.expect("roster replacement");
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            vec![PeerId::new([92; 32])],
            "completed replacement must bind the metadata topic to group B"
        );
    }

    #[tokio::test]
    async fn publish_only_registration_cannot_escape_roster_reconciliation() {
        let manager = Arc::new(
            PubSubManager::new(test_node().await, test_support::signing_context())
                .expect("manager"),
        );
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });
        let name = "x0x/group/publish-only-metadata".to_string();
        let topic = TopicId::from_entity(name.as_bytes());
        let identity = group_identity_for_test(&manager);
        for (agent, machine) in [(50, 90), (52, 92)] {
            authorize_group_peer_for_test(
                &identity.bindings,
                AgentId([agent; 32]),
                MachineId([machine; 32]),
            )
            .await;
        }
        set_plane(&manager, vec![[90; 32], [92; 32]]);
        manager
            .replace_group_rosters(vec![
                ("A".into(), name.clone(), vec![AgentId([50; 32])]),
                ("B".into(), "other".into(), vec![AgentId([52; 32])]),
            ])
            .await;
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.register_after_roster_read_pause.lock().unwrap() =
            Some((entered.clone(), release.clone()));
        let registering = {
            let manager = manager.clone();
            let name = name.clone();
            tokio::spawn(async move { manager.register_group_topic(&name, topic).await })
        };
        entered.wait().await;
        assert!(
            manager.group_rosters.try_write().is_err(),
            "registrar must retain its old roster read guard until binding publication"
        );
        let replacing = {
            let manager = manager.clone();
            let name = name.clone();
            tokio::spawn(async move {
                manager
                    .replace_group_rosters(vec![
                        ("A".into(), "other-new".into(), vec![AgentId([50; 32])]),
                        ("B".into(), name, vec![AgentId([52; 32])]),
                    ])
                    .await;
            })
        };
        *manager.register_after_roster_read_pause.lock().unwrap() = None;
        release.wait().await;
        registering.await.expect("registration");
        replacing.await.expect("roster replacement");
        let connected = manager.transport.connected_peer_ids().await;
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            vec![PeerId::new([92; 32])],
            "writer must reclassify a publish-only binding inserted just before swap"
        );
    }

    /// WHY (#774 + C5b): a preferred Full/bootstrap peer that connects AFTER
    /// the topic exists must still be promoted eager by the C5b pass. The
    /// eager slot it takes comes from demoting the lowest-scoring eager peer
    /// — with equal scores that peer is arbitrary — so the invariant is:
    /// preferred eager, exactly two eager, the displaced peer LAZY (a
    /// member, never dropped).
    #[tokio::test]
    async fn late_connected_preferred_bootstrap_is_forced_eager_others_stay_lazy() {
        let manager = membership_manager(
            2,
            Some([8; 32]),
            vec![[1; 32], [2; 32]]
                .into_iter()
                .map(PeerId::new)
                .collect(),
        )
        .await;
        let name = "x0x/dm/v1/inbox/774-late-preferred";
        let topic = TopicId::new([79; 32]);
        let _sub = manager.subscribe_topic_id(name.into(), topic).await;

        let initial = [[1; 32], [2; 32]];
        let roles = plane_roles(&manager, topic, &initial);
        assert!(
            roles.iter().all(|(_, role)| role == "eager"),
            "two connected peers at degree two are both eager: {roles:?}"
        );

        let grown = [[1; 32], [2; 32], [8; 32]];
        set_plane(&manager, grown.into_iter().collect());
        manager.prefer_one_full_bootstrap_eager(&[topic]).await;
        let roles = plane_roles(&manager, topic, &grown);
        assert_eq!(role_for(&manager, topic, [8; 32]), "eager");
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "eager").count(),
            2,
            "eager degree stays capped: {roles:?}"
        );
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "lazy").count(),
            1,
            "the displaced eager peer must stay a lazy member, not be dropped: {roles:?}"
        );
    }

    /// WHY (#774): end-to-end lazy repair. With degree 2 and three connected
    /// peers, whichever peer ended beyond the eager ceiling must receive the
    /// flusher's IHAVE for a local publish, answer with a real IWANT from a
    /// second manager, and deliver the cached payload — the exact G5→D5
    /// recovery arm that the pre-truncation made impossible. Uses only
    /// inert recorder transports; fails on the old bytes at the IHAVE wait.
    #[tokio::test]
    async fn lazy_peer_beyond_degree_recovers_publish_via_real_ihave_iwant() {
        let plane = [[1; 32], [2; 32], [3; 32]];
        let sender =
            membership_manager(2, None, plane.into_iter().map(PeerId::new).collect()).await;
        let receiver = membership_manager(
            2,
            None,
            vec![[9; 32]].into_iter().map(PeerId::new).collect(),
        )
        .await;
        let name = "x0x/dm/v1/inbox/774-repair";
        let topic = TopicId::new([80; 32]);
        let _sender_sub = sender.subscribe_topic_id(name.into(), topic).await;
        let mut receiver_sub = receiver.subscribe_topic_id(name.into(), topic).await;

        let roles = plane_roles(&sender, topic, &plane);
        let eager: HashSet<[u8; 32]> = roles
            .iter()
            .filter(|(_, role)| role == "eager")
            .map(|(peer, _)| *peer)
            .collect();
        let lazy_peer = *roles
            .iter()
            .find(|(_, role)| role == "lazy")
            .map(|(peer, _)| peer)
            .unwrap();
        assert_eq!(
            eager.len(),
            2,
            "exactly the eager ceiling is eager: {roles:?}"
        );

        recorded_eager(&sender);
        sender
            .publish_topic_id(name.into(), topic, Bytes::from("lazy-repair"))
            .await
            .unwrap();
        until_eager_targets(&sender, &eager).await;

        // Lazy membership arm: the flusher announces to the beyond-degree
        // peer. On the pre-fix bytes this times out — the peer was not a
        // topic member, so no IHAVE target existed.
        let ihave = await_frame_to(&sender, lazy_peer, MessageKind::IHave).await;

        // The lazy peer (a real second manager) answers with a real IWANT.
        receiver
            .handle_incoming(PeerId::new([9; 32]), None, ihave)
            .await;
        let iwant = await_frame_to(&receiver, [9; 32], MessageKind::IWant).await;

        // The publisher serves the cached payload to the lazy requester...
        sender
            .handle_incoming(PeerId::new(lazy_peer), None, iwant)
            .await;
        let reply = await_frame_to(&sender, lazy_peer, MessageKind::Eager).await;

        // ...and the lazy peer delivers it to its subscriber.
        receiver
            .handle_incoming(PeerId::new([9; 32]), None, reply)
            .await;
        let recovered = tokio::time::timeout(Duration::from_secs(2), receiver_sub.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.payload, Bytes::from("lazy-repair"));
    }

    // -----------------------------------------------------------------------
    // V1 wire format tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_v1_encode_decode_roundtrip() {
        let topic = "test-topic";
        let payload = Bytes::from(&b"hello world"[..]);

        let encoded = encode_v1(topic, &payload).expect("Encoding failed");
        let msg = decode_v1(&encoded).expect("Decoding failed");

        assert_eq!(msg.topic, topic);
        assert_eq!(msg.payload, payload);
        assert!(msg.sender.is_none());
        assert!(!msg.verified);
    }

    #[test]
    fn test_v1_empty_topic() {
        let encoded = encode_v1("", &Bytes::from("data")).expect("Encoding failed");
        let msg = decode_v1(&encoded).expect("Decoding failed");
        assert_eq!(msg.topic, "");
        assert_eq!(msg.payload, Bytes::from("data"));
    }

    #[test]
    fn test_v1_empty_payload() {
        let encoded = encode_v1("topic", &Bytes::new()).expect("Encoding failed");
        let msg = decode_v1(&encoded).expect("Decoding failed");
        assert_eq!(msg.topic, "topic");
        assert!(msg.payload.is_empty());
    }

    #[test]
    fn test_v1_unicode_topic() {
        let topic = "тема/главная/система";
        let payload = Bytes::from(&b"data"[..]);
        let encoded = encode_v1(topic, &payload).expect("Encoding failed");
        let msg = decode_v1(&encoded).expect("Decoding failed");
        assert_eq!(msg.topic, topic);
    }

    #[test]
    fn test_v1_too_long_topic() {
        let topic = "a".repeat(70000);
        assert!(encode_v1(&topic, &Bytes::from("data")).is_err());
    }

    #[test]
    fn test_v1_too_short() {
        assert!(decode_v1(&[0x12]).is_err());
    }

    #[test]
    fn test_v1_invalid_utf8() {
        let data = vec![0, 3, 0xFF, 0xFF, 0xFF];
        assert!(decode_v1(&data).is_err());
    }

    // -----------------------------------------------------------------------
    // V2 wire format tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_v2_encode_decode_roundtrip() {
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);

        let topic = "chat";
        let payload = Bytes::from("hello signed world");
        let signing_payload =
            build_signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let signature = ctx.sign(&signing_payload).expect("sign");

        let encoded = encode_v2(
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            &payload,
        )
        .expect("encode");

        let msg = decode_v2(&encoded).expect("decode");
        assert_eq!(msg.topic, topic);
        assert_eq!(msg.payload, payload);
        assert_eq!(msg.sender, Some(ctx.agent_id));
        assert!(msg.verified);
    }

    /// Issue #191 gap 3: pubsub delivery must consult the authoritative
    /// gossiped `RevocationSet`, not just the operator-local ContactStore.
    /// Pre-fix `decode_for_delivery` never checked `RevocationSet`, so a
    /// gossiped revocation reached delivery only once the eviction loop had
    /// set `trust = Blocked` — a race (revocation received, eviction not yet
    /// run) or a later `set_trust` off Blocked reopened delivery from the
    /// revoked sender. Here a verified v2 payload from a RevocationSet-
    /// revoked sender is dropped; a non-revoked sender is delivered.
    #[tokio::test]
    async fn decode_for_delivery_drops_revoked_sender_via_revocation_set() {
        // Build a RevocationSet holding a self-revoked agent (the sender).
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);
        let revoked_agent = ctx.agent_id;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(revoked_agent),
            kp.public_key(),
            kp.secret_key(),
            now,
            None,
        )
        .expect("sign revocation");
        let mut set = crate::revocation::RevocationSet::new();
        set.verify_and_insert(record, None)
            .expect("self-revocation verifies without a cert");
        let rev_set = std::sync::Arc::new(tokio::sync::RwLock::new(set));

        let topic = "chat";
        let payload = Bytes::from("hello");
        // A verified v2 payload signed by the (now-revoked) sender.
        let signing_payload =
            build_signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let signature = ctx.sign(&signing_payload).expect("sign message");
        let encoded = encode_v2(
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            &payload,
        )
        .expect("encode");

        // contacts = None isolates the RevocationSet check. The payload's
        // signature verifies, but the sender is revoked → dropped.
        assert!(
            decode_for_delivery(encoded.clone(), None, Some(&rev_set))
                .await
                .into_message()
                .is_none(),
            "payload from a RevocationSet-revoked sender must be dropped"
        );

        // A non-revoked sender (different agent) is delivered.
        let other = AgentKeypair::generate().expect("keygen2");
        let other_ctx = SigningContext::from_keypair(&other);
        let sp2 = build_signing_payload(other_ctx.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let sig2 = other_ctx.sign(&sp2).expect("sign2");
        let encoded2 = encode_v2(
            &other_ctx.agent_id,
            &other_ctx.public_key_bytes,
            &sig2,
            topic,
            &payload,
        )
        .expect("encode2");
        assert!(
            decode_for_delivery(encoded2, None, Some(&rev_set))
                .await
                .into_message()
                .is_some(),
            "payload from a non-revoked sender must be delivered"
        );
    }

    #[test]
    fn test_v2_tampered_payload_fails_verification() {
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);

        let topic = "chat";
        let payload = Bytes::from("original");
        let signing_payload =
            build_signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let signature = ctx.sign(&signing_payload).expect("sign");

        // Encode with the WRONG payload (tampered)
        let tampered_payload = Bytes::from("TAMPERED");
        let encoded = encode_v2(
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            &tampered_payload,
        )
        .expect("encode");

        let msg = decode_v2(&encoded).expect("decode");
        assert!(!msg.verified); // Signature should NOT verify
    }

    /// WHY (#288 / #656): soak acceptance divides this counter by wall time
    /// to get verifies/s, because host %CPU is invalid on co-tenant hosts.
    /// That only works if every ML-DSA verify is counted exactly once —
    /// including the failed ones a forgery flood would generate — and if
    /// envelopes rejected before any crypto ran are NOT booked as verify work.
    #[test]
    fn inner_verify_stats_count_each_crypto_verify_exactly_once() {
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);
        let topic = "soak";
        let payload = Bytes::from("original");
        let signature = ctx
            .sign(&build_signing_payload(
                ctx.agent_id.as_bytes(),
                topic.as_bytes(),
                &payload,
            ))
            .expect("sign");
        let encode = |agent_id: &AgentId, payload: &Bytes| {
            encode_v2(agent_id, &ctx.public_key_bytes, &signature, topic, payload).expect("encode")
        };
        // A private instance, so parallel tests cannot perturb exact counts.
        let stats = InnerVerifyStats::default();

        let good = decode_signed(&encode(&ctx.agent_id, &payload), SignedVersion::V2, &stats)
            .expect("decode");
        assert!(good.verified);
        let after_good = stats.snapshot();
        assert_eq!((after_good.count, after_good.failed), (1, 0));
        assert!(after_good.total_ns > 0, "an ML-DSA verify takes time");

        let tampered = encode(&ctx.agent_id, &Bytes::from("TAMPERED"));
        let bad = decode_signed(&tampered, SignedVersion::V2, &stats).expect("decode");
        assert!(!bad.verified);
        let after_bad = stats.snapshot();
        assert_eq!((after_bad.count, after_bad.failed), (2, 1));
        assert!(after_bad.total_ns >= after_good.total_ns, "monotonic");

        // Agent-id mismatch is rejected before the ML-DSA call: no crypto
        // cost, so it must not inflate the verify rate.
        let wrong_id = encode(&AgentId([0xAB; 32]), &payload);
        let rejected = decode_signed(&wrong_id, SignedVersion::V2, &stats).expect("decode");
        assert!(!rejected.verified);
        assert_eq!(stats.snapshot(), after_bad);
    }

    /// WHY: the daemon reads the process-wide counters, so every production
    /// decode entry point must feed those and not a throwaway instance. Each
    /// entry point is checked on its own, with one good and one tampered
    /// envelope, so a single mis-wired path cannot hide behind the others.
    ///
    /// Deltas are `>=`, not `==`: the counters are process-wide and other
    /// tests decoding in parallel threads (plain `cargo test`) add to them.
    /// That same traffic could in principle mask a broken path here; the
    /// exact per-verify accounting is pinned by the private-instance test
    /// above, and under nextest (one process per test) these bounds are tight.
    #[test]
    fn production_decode_entry_points_feed_process_wide_verify_stats() {
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);
        let payload = Bytes::from("p");
        let signature = ctx
            .sign(&build_signing_payload(
                ctx.agent_id.as_bytes(),
                b"soak",
                &payload,
            ))
            .expect("sign");
        let v2 = |payload: &Bytes| {
            encode_v2(
                &ctx.agent_id,
                &ctx.public_key_bytes,
                &signature,
                "soak",
                payload,
            )
            .expect("encode")
        };
        let v2_good = v2(&payload);
        let v2_bad = v2(&Bytes::from("TAMPERED"));
        let v3_good = v3_fixture(&ctx, "soak", b"p");
        let mut v3_bad = v3_good.to_vec();
        let last = v3_bad.len() - 1;
        v3_bad[last] ^= 1;
        let v3_bad = Bytes::from(v3_bad);

        type Entry<'a> = (&'a str, &'a dyn Fn(&Bytes) -> bool, &'a Bytes, &'a Bytes);
        let via_v2 = |d: &Bytes| decode_v2(d).is_ok_and(|m| m.verified);
        let via_v3 = |d: &Bytes| decode_signed_kv_v3(d).is_ok_and(|m| m.verified);
        let via_auto = |d: &Bytes| decode_auto(d.clone()).is_ok_and(|m| m.verified);
        let entries: [Entry<'_>; 4] = [
            ("decode_v2", &via_v2, &v2_good, &v2_bad),
            ("decode_signed_kv_v3", &via_v3, &v3_good, &v3_bad),
            ("decode_auto/v2", &via_auto, &v2_good, &v2_bad),
            ("decode_auto/v3", &via_auto, &v3_good, &v3_bad),
        ];
        for (name, decode, good, bad) in entries {
            let before = inner_verify_stats();
            assert!(decode(good), "{name}: good envelope verifies");
            assert!(!decode(bad), "{name}: tampered envelope is rejected");
            let after = inner_verify_stats();
            assert!(after.count >= before.count + 2, "{name}: two verifies");
            assert!(after.failed > before.failed, "{name}: one failure");
            assert!(after.total_ns > before.total_ns, "{name}: time accrued");
        }
    }

    #[test]
    fn test_v2_wrong_sender_fails() {
        let kp1 = AgentKeypair::generate().expect("keygen1");
        let kp2 = AgentKeypair::generate().expect("keygen2");
        let ctx1 = SigningContext::from_keypair(&kp1);

        let topic = "chat";
        let payload = Bytes::from("hello");
        let signing_payload =
            build_signing_payload(ctx1.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let signature = ctx1.sign(&signing_payload).expect("sign");

        // Encode with kp2's identity but kp1's signature
        let ctx2 = SigningContext::from_keypair(&kp2);
        let encoded = encode_v2(
            &ctx2.agent_id,
            &ctx2.public_key_bytes,
            &signature,
            topic,
            &payload,
        )
        .expect("encode");

        let msg = decode_v2(&encoded).expect("decode");
        assert!(!msg.verified); // Wrong key for signature
    }

    #[test]
    fn test_v2_empty_payload() {
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);

        let topic = "ping";
        let payload = Bytes::new();
        let signing_payload =
            build_signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let signature = ctx.sign(&signing_payload).expect("sign");

        let encoded = encode_v2(
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            &payload,
        )
        .expect("encode");

        let msg = decode_v2(&encoded).expect("decode");
        assert!(msg.verified);
        assert!(msg.payload.is_empty());
    }

    #[test]
    fn test_v2_truncated_data() {
        // Just version byte + a few bytes — should fail
        assert!(decode_v2(&[VERSION_V2, 0, 0, 0]).is_err());
    }

    // -----------------------------------------------------------------------
    // V2 decode bounds-check tests (pin the `take_lp` extraction in finding #2)
    // -----------------------------------------------------------------------

    /// Produce a known-good encoded v2 buffer for slicing in the bounds tests.
    fn valid_v2_buffer() -> Bytes {
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);
        let topic = "bounds-check";
        let payload = Bytes::from("payload bytes");
        let signing_payload =
            build_signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let signature = ctx.sign(&signing_payload).expect("sign");
        encode_v2(
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            &payload,
        )
        .expect("encode")
    }

    #[test]
    fn test_v2_full_buffer_decodes_and_verifies() {
        // Baseline: the unmodified buffer round-trips and verifies. This pins
        // the happy path so the bounds tests below isolate truncation.
        let buf = valid_v2_buffer();
        let msg = decode_v2(&buf).expect("decode");
        assert_eq!(msg.topic, "bounds-check");
        assert_eq!(msg.payload, Bytes::from("payload bytes"));
        assert!(msg.verified);
    }

    /// Byte offset where the trailing payload (the "remaining bytes" field)
    /// begins in a v2 buffer. Truncations before this offset hit a length-
    /// prefix bounds check; truncations at/after it just shorten the payload
    /// and remain valid.
    fn v2_payload_start(buf: &[u8]) -> usize {
        let pk_len = u16::from_be_bytes([buf[33], buf[34]]) as usize;
        let sig_len_pos = 35 + pk_len;
        let sig_len = u16::from_be_bytes([buf[sig_len_pos], buf[sig_len_pos + 1]]) as usize;
        let topic_len_pos = sig_len_pos + 2 + sig_len;
        let topic_len = u16::from_be_bytes([buf[topic_len_pos], buf[topic_len_pos + 1]]) as usize;
        topic_len_pos + 2 + topic_len
    }

    #[test]
    fn test_v2_truncated_in_header_region_is_err() {
        // Truncating anywhere inside the framed header (version → end of topic)
        // must be rejected, never panic. This walks every length-prefix bounds
        // check in decode_v2.
        let buf = valid_v2_buffer();
        let payload_start = v2_payload_start(&buf);
        for cut in 1..payload_start {
            assert!(
                decode_v2(&buf[..cut]).is_err(),
                "truncating to {cut} of {} bytes (payload_start={payload_start}) must be an error",
                buf.len()
            );
        }
    }

    #[test]
    fn test_v2_truncation_into_payload_region_still_decodes() {
        // The payload is the trailing "remaining bytes" field with no length
        // prefix, so cutting into it yields a shorter (still valid) payload.
        // This pins the boundary that test_v2_truncated_in_header_region_is_err
        // stops at.
        let buf = valid_v2_buffer();
        let payload_start = v2_payload_start(&buf);
        for cut in payload_start..=buf.len() {
            assert!(
                decode_v2(&buf[..cut]).is_ok(),
                "truncating to {cut} (>= payload_start {payload_start}) must still decode"
            );
        }
    }

    #[test]
    fn test_v2_oversized_pubkey_len_is_err() {
        // Overwrite the pubkey length prefix (bytes 33..35) with 0xFFFF so the
        // claimed field overruns the buffer — must be a clean error.
        let mut buf = valid_v2_buffer().to_vec();
        buf[33] = 0xFF;
        buf[34] = 0xFF;
        assert!(decode_v2(&buf).is_err());
    }

    #[test]
    fn test_v2_oversized_sig_len_is_err() {
        // The signature length prefix sits right after the public key. Decode
        // the real pubkey length to locate it, then poison it.
        let mut buf = valid_v2_buffer().to_vec();
        let pk_len = u16::from_be_bytes([buf[33], buf[34]]) as usize;
        let sig_len_pos = 35 + pk_len;
        buf[sig_len_pos] = 0xFF;
        buf[sig_len_pos + 1] = 0xFF;
        assert!(decode_v2(&buf).is_err());
    }

    #[test]
    fn test_v2_oversized_topic_len_is_err() {
        // The topic length prefix sits after pubkey and signature.
        let mut buf = valid_v2_buffer().to_vec();
        let pk_len = u16::from_be_bytes([buf[33], buf[34]]) as usize;
        let sig_len_pos = 35 + pk_len;
        let sig_len = u16::from_be_bytes([buf[sig_len_pos], buf[sig_len_pos + 1]]) as usize;
        let topic_len_pos = sig_len_pos + 2 + sig_len;
        buf[topic_len_pos] = 0xFF;
        buf[topic_len_pos + 1] = 0xFF;
        assert!(decode_v2(&buf).is_err());
    }

    // -----------------------------------------------------------------------
    // Auto-detection tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_auto_detect_v1() {
        let encoded = encode_v1("topic", &Bytes::from("data")).expect("encode");
        let msg = decode_auto(encoded).expect("decode");
        assert_eq!(msg.topic, "topic");
        assert!(msg.sender.is_none());
        assert!(!msg.verified);
    }

    #[test]
    fn test_auto_detect_v2() {
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = SigningContext::from_keypair(&kp);
        let topic = "test";
        let payload = Bytes::from("signed");
        let signing_payload =
            build_signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload);
        let signature = ctx.sign(&signing_payload).expect("sign");
        let encoded = encode_v2(
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            &payload,
        )
        .expect("encode");

        let msg = decode_auto(encoded).expect("decode");
        assert_eq!(msg.topic, topic);
        assert!(msg.sender.is_some());
        assert!(msg.verified);
    }

    #[test]
    fn test_auto_detect_empty() {
        assert!(decode_auto(Bytes::new()).is_err());
    }

    // ADR-0063: fixtures independently construct the exact gossip #48 preimage.
    fn v3_fixture(ctx: &SigningContext, topic: &str, payload: &[u8]) -> Bytes {
        let mut preimage = b"x0x-msg-v3".to_vec();
        preimage.extend_from_slice(ctx.agent_id.as_bytes());
        preimage.extend_from_slice(
            &u16::try_from(topic.len())
                .expect("topic fits")
                .to_be_bytes(),
        );
        preimage.extend_from_slice(topic.as_bytes());
        preimage.extend_from_slice(payload);
        let signature = ctx.sign(&preimage).expect("fixture sign");
        encode_signed(
            SignedVersion::V3,
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            topic,
            &Bytes::copy_from_slice(payload),
        )
        .expect("fixture encode")
    }

    fn topic_length_offset(envelope: &[u8]) -> usize {
        let mut pos = 33;
        take_lp(envelope, &mut pos, "public key").expect("key");
        take_lp(envelope, &mut pos, "signature").expect("signature");
        pos
    }

    #[tokio::test]
    async fn v3_rejects_topic_boundary_rewrites() {
        let ctx = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
        for (short, suffix) in [("T", "/state-sync"), ("é", "/other")] {
            let long = format!("{short}{suffix}");
            for (topic, payload, rewritten_topic) in [
                (short, format!("{suffix}body"), long.as_str()),
                (long.as_str(), "body".to_string(), short),
            ] {
                let original = v3_fixture(&ctx, topic, payload.as_bytes());
                let valid = decode_signed_kv_v3(&original).expect("honest original");
                assert!(valid.verified);
                assert_eq!(valid.payload.as_ref(), payload.as_bytes());
                let offset = topic_length_offset(&original);
                let mut rewritten = original.to_vec();
                rewritten[offset..offset + 2].copy_from_slice(
                    &u16::try_from(rewritten_topic.len())
                        .expect("length")
                        .to_be_bytes(),
                );
                // Topic+payload concatenation is unchanged: only the boundary moved.
                assert!(decode_signed_kv_v3(&rewritten)
                    .expect_err("rewrite rejected")
                    .to_string()
                    .contains("Invalid V3 signature"));
                assert!(decode_for_delivery(Bytes::from(rewritten), None, None)
                    .await
                    .into_message()
                    .is_none());
            }
        }
    }

    #[test]
    fn v3_strict_version_dispatch_and_relabeling() {
        let ctx = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
        let payload = Bytes::from_static(b"body");
        let signature = ctx
            .sign(&build_signing_payload(
                ctx.agent_id.as_bytes(),
                b"T",
                &payload,
            ))
            .expect("v2 sign");
        let v2 = encode_v2(
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &signature,
            "T",
            &payload,
        )
        .expect("v2 encode");
        assert!(
            decode_auto(v2.clone())
                .expect("stock v2 remains v2")
                .verified
        );
        assert!(decode_signed_kv_v3(&v2).is_err());
        let mut relabeled = v2.to_vec();
        relabeled[0] = VERSION_V3;
        assert!(decode_auto(Bytes::from(relabeled)).is_err());
        let v3 = v3_fixture(&ctx, "T", &payload);
        assert!(decode_auto(v3.clone()).expect("v3 dispatch").verified);
        assert!(decode_v2(&v3).is_err());
        for version in [0, 1, 2, 4, 255] {
            let mut wrong = v3.to_vec();
            wrong[0] = version;
            assert!(decode_signed_kv_v3(&wrong).is_err());
            if version == VERSION_V2 {
                assert!(
                    !decode_auto(Bytes::from(wrong))
                        .expect("v2 dispatch uses v2 domain")
                        .verified
                );
            }
        }
        for end in 0..=topic_length_offset(&v3) + 2 {
            assert!(decode_signed_kv_v3(&v3[..end]).is_err(), "truncation {end}");
        }
        let mut tampered = v3.to_vec();
        tampered[1] ^= 1;
        assert!(decode_signed_kv_v3(&tampered).is_err());
        let mut appended = v3.to_vec();
        appended.push(0);
        assert!(decode_signed_kv_v3(&appended).is_err());
    }

    #[test]
    fn v3_signing_preimage_matches_gossip_contract() {
        let author = [42; 32];
        let signed = SignedVersion::V3
            .signing_payload(&author, "é".as_bytes(), b"/state-sync")
            .expect("signing payload");
        let mut expected = b"x0x-msg-v3".to_vec();
        expected.extend_from_slice(&author);
        expected.extend_from_slice(&[0, 2]); // UTF-8 byte length, not character count
        expected.extend_from_slice("é/state-sync".as_bytes());
        assert_eq!(signed, expected);
        assert!(SignedVersion::V3
            .signing_payload(&author, &vec![b'x'; 65536], b"")
            .is_err());
        for len in [512, 767, 768, 1023, 1024, 65535] {
            assert!(encode_v1(&"x".repeat(len), &Bytes::new()).is_err());
        }
        for len in [0, 255, 256, 511] {
            assert!(decode_auto(
                encode_v1(&"x".repeat(len), &Bytes::new()).expect("unreserved v1 length")
            )
            .is_ok());
        }
        // V2 signs identical concatenations; V3 authenticates the split itself.
        assert_eq!(
            build_signing_payload(&author, b"T", b"/state-syncbody"),
            build_signing_payload(&author, b"T/state-sync", b"body")
        );
        assert_ne!(
            SignedVersion::V3
                .signing_payload(&author, b"T", b"/state-syncbody")
                .unwrap(),
            SignedVersion::V3
                .signing_payload(&author, b"T/state-sync", b"body")
                .unwrap()
        );
    }

    #[test]
    fn signed_and_unknown_versions_never_fall_through_to_unsigned() {
        // Valid UTF-8 deliberately removes the accidental protection of random
        // key bytes failing V1's topic parsing. Stock decode_v1 accepts these.
        for version in VERSION_V2..=u8::MAX {
            let mut bytes = vec![b'x'; 2 + (usize::from(version) << 8)];
            bytes[0] = version;
            bytes[1] = 0;
            assert!(decode_v1(&bytes).is_ok());
            assert!(decode_auto(Bytes::from(bytes)).is_err());
        }
    }

    #[test]
    fn v3_enforces_gossip_shape_and_size_bounds() {
        let ctx = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
        // Construct malformed frames through V2 so V3's encoder cannot mask a
        // missing check in its decoder. No cryptographic verification is needed.
        for (key_len, sig_len) in [(1951, 3309), (1953, 3309), (1952, 3308), (1952, 3310)] {
            let key = vec![0; key_len];
            let signature = vec![0; sig_len];
            assert!(encode_signed(
                SignedVersion::V3,
                &ctx.agent_id,
                &key,
                &signature,
                "T",
                &Bytes::new()
            )
            .is_err());
            let mut malformed = encode_v2(&ctx.agent_id, &key, &signature, "T", &Bytes::new())
                .unwrap()
                .to_vec();
            malformed[0] = VERSION_V3;
            assert!(decode_signed_kv_v3(&malformed)
                .unwrap_err()
                .to_string()
                .contains("length"));
        }
        let header_len = 39 + ctx.public_key_bytes.len() + ML_DSA_65_SIG_LEN + 1;
        let payload = vec![0; MAX_V3_ENVELOPE_BYTES - header_len];
        let at_limit = v3_fixture(&ctx, "T", &payload);
        assert_eq!(at_limit.len(), MAX_V3_ENVELOPE_BYTES);
        assert!(decode_signed_kv_v3(&at_limit).unwrap().verified);
        let mut oversized = at_limit.to_vec();
        oversized.push(0);
        assert!(decode_signed_kv_v3(&oversized)
            .unwrap_err()
            .to_string()
            .contains("exceeds 1 MiB"));
        assert!(encode_signed(
            SignedVersion::V3,
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &vec![0; ML_DSA_65_SIG_LEN],
            "T",
            &Bytes::from(vec![0; payload.len() + 1])
        )
        .is_err());
    }

    #[tokio::test]
    async fn v3_publisher_requires_signing_and_emits_verifiable_envelope() {
        let node = test_node().await;
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = PubSubManager::new(node, Arc::clone(&ctx)).expect("manager");
        // Preparation must not implicitly migrate even a Signed KV topic name.
        for topic in ["ordinary", "T", "T/state-sync"] {
            let envelope = manager
                .publish_and_get_envelope(topic.to_string(), Bytes::from_static(b"body"))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(envelope[0], VERSION_V2);
            assert!(decode_v2(&envelope).unwrap().verified);
        }
        assert!(manager
            .publish_signed_kv_v3("local:T".to_string(), Bytes::new())
            .await
            .is_err());
        for topic in ["T", "T/state-sync"] {
            let envelope = manager
                .publish_signed_kv_v3(topic.to_string(), Bytes::from_static(b"body"))
                .await
                .expect("v3 publish");
            assert_eq!(envelope[0], VERSION_V3);
            let msg = decode_signed_kv_v3(&envelope).expect("paired receiver");
            assert_eq!(msg.topic, topic);
            assert_eq!(msg.sender, Some(ctx.agent_id));
            assert_eq!(msg.raw_envelope, Some(envelope.clone()));
            // Independently verify the production signer with gossip's crypto API.
            let mut pos = 33;
            let key = take_lp(&envelope, &mut pos, "key").expect("key");
            assert_eq!(PeerId::from_pubkey(key).as_bytes(), ctx.agent_id.as_bytes());
            let signature = take_lp(&envelope, &mut pos, "signature").expect("signature");
            let mut expected = b"x0x-msg-v3".to_vec();
            expected.extend_from_slice(ctx.agent_id.as_bytes());
            expected.extend_from_slice(&u16::try_from(topic.len()).expect("length").to_be_bytes());
            expected.extend_from_slice(topic.as_bytes());
            expected.extend_from_slice(b"body");
            assert!(
                saorsa_gossip_identity::MlDsaKeyPair::verify(key, &expected, signature)
                    .expect("gossip verify")
            );
        }
    }

    // -----------------------------------------------------------------------
    // Signing payload tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_signing_payload_deterministic() {
        let agent_id = [42u8; 32];
        let p1 = build_signing_payload(&agent_id, b"topic", b"payload");
        let p2 = build_signing_payload(&agent_id, b"topic", b"payload");
        assert_eq!(p1, p2);

        // Different topic → different payload
        let p3 = build_signing_payload(&agent_id, b"other", b"payload");
        assert_ne!(p1, p3);
    }

    // -----------------------------------------------------------------------
    // PubSubManager tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_pubsub_creation() {
        let node = test_node().await;
        let _manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
    }

    #[tokio::test]
    async fn test_subscribe_to_topic() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        let sub = manager.subscribe("test-topic".to_string()).await;
        assert_eq!(sub.topic(), "test-topic");
    }

    #[tokio::test]
    async fn normal_subscription_is_ready_for_immediate_publish() {
        let manager = PubSubManager::new(test_node().await, test_signing()).expect("manager");
        let topic = "ready-normal-topic";
        let payload = Bytes::from_static(b"first-normal-message");

        let mut sub = manager.subscribe(topic.to_string()).await;
        manager
            .publish(topic.to_string(), payload.clone())
            .await
            .expect("immediate publish");

        let received = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("subscription must be registered when subscribe returns")
            .expect("subscription remains open");
        assert_eq!(received.topic, topic);
        assert_eq!(received.payload, payload);
    }

    #[tokio::test]
    async fn deliver_terminal_local_delivers_verified_without_raw_envelope_and_enforces_revocation()
    {
        let manager = PubSubManager::new(test_node().await, test_signing()).expect("manager");
        let topic = "v4-terminal-local-topic";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = manager.subscribe(topic.to_string()).await;

        let sender_kp = crate::identity::AgentKeypair::generate().expect("sender kp");
        let sender = sender_kp.agent_id();
        let sender_pk = sender_kp.public_key().as_bytes().to_vec();
        let payload = Bytes::from_static(b"terminal-batch-item");
        let msg_id = crate::wire_v4::v4_content_msg_id(topic_id.as_bytes(), &payload);

        let delivered = manager
            .deliver_terminal_local(topic_id, sender, sender_pk.clone(), payload.clone(), msg_id)
            .await;
        assert_eq!(delivered, TerminalLocalDelivery::Delivered(1));

        let received = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("terminal delivery")
            .expect("message");
        assert_eq!(received.topic, topic);
        assert_eq!(received.payload, payload);
        assert_eq!(received.sender, Some(sender));
        assert_eq!(
            received.sender_public_key.as_deref(),
            Some(sender_pk.as_slice())
        );
        assert!(received.verified);
        assert!(received.raw_envelope.is_none());

        let tmp = tempfile::tempdir().expect("tempdir");
        let contacts = Arc::new(RwLock::new(ContactStore::new(
            tmp.path().join("contacts.json"),
        )));
        contacts
            .write()
            .await
            .set_trust(&sender, TrustLevel::Blocked);
        manager.set_contacts(contacts);
        assert!(manager.is_sender_revoked_or_blocked(&sender).await);
        let refused = manager
            .deliver_terminal_local(topic_id, sender, sender_pk.clone(), payload.clone(), msg_id)
            .await;
        assert_eq!(refused, TerminalLocalDelivery::Refused);

        let missing = manager
            .deliver_terminal_local(
                TopicId::from_entity(b"unsubscribed-v4-topic"),
                sender,
                sender_pk,
                payload,
                msg_id,
            )
            .await;
        assert_eq!(missing, TerminalLocalDelivery::NoSubscribers);
    }

    #[tokio::test]
    async fn explicit_dm_topic_subscription_is_ready_for_immediate_publish() {
        let manager = PubSubManager::new(test_node().await, test_signing()).expect("manager");
        let topic = "x0x/dm/v1/inbox/readiness-control";
        let topic_id = TopicId::new([0x61; 32]);
        let payload = Bytes::from_static(b"first-explicit-dm-message");

        let mut sub = manager
            .subscribe_topic_id(topic.to_string(), topic_id)
            .await;
        manager
            .publish_topic_id(topic.to_string(), topic_id, payload.clone())
            .await
            .expect("immediate explicit-topic publish");

        let received = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("explicit subscription must be registered on return")
            .expect("subscription remains open");
        assert_eq!(received.topic, topic);
        assert_eq!(received.payload, payload);
    }

    /// WHY (issue #238 round-5 review): dropping a `Subscription` must end
    /// its forwarding task PROMPTLY — on a forever-QUIET topic, with no
    /// message ever arriving to surface the closed downstream channel.
    /// Before the fix the task parked on `plumtree_rx.recv()` indefinitely,
    /// so every discarded subscription (e.g. a daemon registration
    /// rollback on a unique topic) pinned a ghost task and its PlumTree
    /// registration until process exit. The `subscriber_task_ended` counter
    /// is the task's exit breadcrumb — it must tick WITHOUT any publish.
    ///
    /// ALSO (issue #600 / H3): that breadcrumb must NOT land in the
    /// per-message ledger. It used to bump `subscriber_channel_closed`, which
    /// `decode_to_delivery_drops` subtracts from `incoming_decoded` — so every
    /// discarded subscription drove the one "messages were lost" signal an
    /// operator reads to −1. The mainnet node in #600 reported −18.
    #[tokio::test]
    async fn dropping_subscription_ends_forwarding_task_on_quiet_topic() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        let before = manager.stats().subscriber_task_ended;

        let sub = manager
            .subscribe("quiet-topic-238-teardown".to_string())
            .await;
        drop(sub);

        // No publish ever happens on the topic; the forwarding task must
        // still notice the dropped receiver via tx.closed() and exit.
        let mut ended = false;
        for _ in 0..200 {
            if manager.stats().subscriber_task_ended > before {
                ended = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            ended,
            "forwarding task must exit promptly when its subscriber is \
             dropped on a quiet topic (ghost-task leak)"
        );

        let stats = manager.stats();
        assert_eq!(
            stats.decode_to_delivery_drops, 0,
            "ending a subscription is a lifecycle event, not message loss — it \
             must never drive the drop signal negative (issue #600)"
        );
        assert_eq!(
            stats.subscriber_channel_closed, 0,
            "no message was decoded here, so the per-message counter must not move"
        );
    }

    /// #1114: injected inner V1 is refused by the local delivery path. Public
    /// publishers cannot emit it (#1225). The decode counter proves the payload
    /// reached the guard; `test_publish_local_delivery_signed` is the control.
    #[tokio::test]
    async fn test_injected_local_unsigned_is_not_delivered() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        let mut sub = manager.subscribe("chat".to_string()).await;

        manager
            .publish_plumtree_and_pump(
                TopicId::from_entity(b"chat"),
                encode_v1("chat", &Bytes::from("hello")).expect("unsigned fixture"),
                None,
            )
            .await
            .expect("injected publish");

        tokio::time::timeout(Duration::from_secs(2), async {
            while manager.stats().incoming_decode_failed == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the unsigned publish must reach decode_for_delivery");
        let stats = manager.stats();
        assert_eq!(stats.incoming_decode_failed, 1);
        assert_eq!(stats.incoming_decoded, 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), sub.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "#1114: an unsigned publish must not be delivered"
        );
    }

    #[tokio::test]
    async fn test_publish_local_delivery_signed() {
        let node = test_node().await;
        let kp = AgentKeypair::generate().expect("keygen");
        let ctx = Arc::new(SigningContext::from_keypair(&kp));
        let manager = PubSubManager::new(node, ctx.clone()).expect("manager");

        let mut sub = manager.subscribe("chat".to_string()).await;

        manager
            .publish("chat".to_string(), Bytes::from("signed hello"))
            .await
            .expect("Publish failed");

        let msg = sub.recv().await.expect("Failed to receive");
        assert_eq!(msg.topic, "chat");
        assert_eq!(msg.payload, Bytes::from("signed hello"));
        assert_eq!(msg.sender, Some(kp.agent_id()));
        assert!(msg.verified);
    }

    #[tokio::test]
    async fn test_multiple_subscribers() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_signing()).expect("manager");
        let mut sub1 = manager.subscribe("news".to_string()).await;
        let mut sub2 = manager.subscribe("news".to_string()).await;

        manager
            .publish("news".to_string(), Bytes::from("breaking"))
            .await
            .expect("Publish failed");

        let msg1 = sub1.recv().await.expect("sub1 failed");
        let msg2 = sub2.recv().await.expect("sub2 failed");
        assert_eq!(msg1.payload, Bytes::from("breaking"));
        assert_eq!(msg2.payload, Bytes::from("breaking"));
    }

    #[tokio::test]
    async fn test_publish_no_subscribers() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        assert!(manager
            .publish("empty".to_string(), Bytes::from("nothing"))
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_unsubscribe() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_signing()).expect("manager");
        let mut sub = manager.subscribe("temp".to_string()).await;

        manager
            .publish("temp".to_string(), Bytes::from("msg1"))
            .await
            .expect("Publish");
        assert!(sub.recv().await.is_some());

        manager.unsubscribe("temp").await;
        manager
            .publish("temp".to_string(), Bytes::from("msg2"))
            .await
            .expect("Publish");
        assert!(sub.recv().await.is_none());
    }

    #[tokio::test]
    async fn test_subscription_count() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");

        assert_eq!(manager.subscription_count().await, 0);
        let _sub_t1 = manager.subscribe("t1".to_string()).await;
        assert_eq!(manager.subscription_count().await, 1);
        let _sub_t2 = manager.subscribe("t2".to_string()).await;
        assert_eq!(manager.subscription_count().await, 2);
        let _sub_t1_b = manager.subscribe("t1".to_string()).await; // same topic
        assert_eq!(manager.subscription_count().await, 2);
        manager.unsubscribe("t1").await;
        assert_eq!(manager.subscription_count().await, 1);
    }

    #[tokio::test]
    async fn leaf_refresh_topic_peers_skips_unsubscribed_passthrough_topics() {
        // Why (#380): a desktop Leaf must not call set_topic_peers for
        // topics it does not subscribe to — that is the pass-through loop
        // that saturates residential uplinks.
        let node = test_node().await;
        let manager = PubSubManager::new_with_participation(
            node,
            test_support::signing_context(),
            None,
            ParticipationMode::Leaf,
            "default_leaf",
        )
        .expect("manager");
        let subscribed = "x0x/dm/v1/inbox/self";
        let passthrough = "x0x.groups.public.v1";
        let _sub = manager.subscribe(subscribed.to_string()).await;
        manager.set_known_plumtree_topics_for_test(vec![
            TopicId::from_entity(subscribed.as_bytes()),
            TopicId::from_entity(passthrough.as_bytes()),
        ]);

        manager.refresh_topic_peers().await;

        let refreshed = manager.take_refreshed_topic_ids();
        let passthrough_id = TopicId::from_entity(passthrough.as_bytes());
        assert!(
            !refreshed.contains(&passthrough_id),
            "Leaf must not call set_topic_peers for unsubscribed topic ids"
        );
        assert!(
            refreshed.contains(&TopicId::from_entity(subscribed.as_bytes())),
            "Leaf still refreshes topics it actually subscribes to"
        );
        let snap = manager.participation_snapshot();
        assert_eq!(snap.mode, ParticipationMode::Leaf);
        assert!(!snap.passthrough_refresh_ran);
        assert_eq!(snap.passthrough_refresh_runs, 0);
    }

    #[tokio::test]
    async fn full_refresh_topic_peers_still_feeds_passthrough_topics() {
        // Why (#380): backbone Full keeps today's relay loop so unsubscribed
        // PlumTree topics still get a plane peer list.
        let node = test_node().await;
        let manager = PubSubManager::new_with_participation(
            node,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("manager");
        let subscribed = "x0x/caps/v1";
        let passthrough = "x0x.groups.public.v1";
        let _sub = manager.subscribe(subscribed.to_string()).await;
        manager.set_known_plumtree_topics_for_test(vec![
            TopicId::from_entity(subscribed.as_bytes()),
            TopicId::from_entity(passthrough.as_bytes()),
        ]);

        manager.refresh_topic_peers().await;

        let refreshed = manager.take_refreshed_topic_ids();
        assert!(
            refreshed.contains(&TopicId::from_entity(subscribed.as_bytes())),
            "Full still refreshes subscribed topics"
        );
        assert!(
            refreshed.contains(&TopicId::from_entity(passthrough.as_bytes())),
            "Full must still call set_topic_peers for pass-through topic ids"
        );
        let snap = manager.participation_snapshot();
        assert_eq!(snap.mode, ParticipationMode::Full);
        assert!(snap.passthrough_refresh_ran);
        assert_eq!(snap.passthrough_refresh_runs, 1);
    }

    #[tokio::test]
    async fn refresh_order_snapshot_is_shared_within_pass_and_fresh_next_pass() {
        // Pure peer ordering: no node, daemon, or socket is created.
        // #774 removed the truncating Leaf ordering; any deterministic
        // per-plane ranking exercises the per-pass snapshot.
        fn sorted_plane(mut peers: Vec<PeerId>) -> Vec<PeerId> {
            peers.sort_by_key(|peer| *peer.as_bytes());
            peers
        }
        let calls = std::cell::Cell::new(0);
        let first_plane = vec![PeerId::new([3; 32]), PeerId::new([1; 32])];
        let mut snapshot = None;
        for _topic in 0..3 {
            let ordered = refresh_ordered_peers(&first_plane, &mut snapshot, |peers| {
                calls.set(calls.get() + 1);
                std::future::ready(sorted_plane(peers))
            })
            .await;
            assert_eq!(ordered, vec![PeerId::new([1; 32]), PeerId::new([3; 32])]);
        }
        assert_eq!(calls.get(), 1, "all topics share one ordering pass");

        let second_plane = vec![PeerId::new([4; 32]), PeerId::new([2; 32])];
        let mut next_pass_snapshot = None;
        let ordered = refresh_ordered_peers(&second_plane, &mut next_pass_snapshot, |peers| {
            calls.set(calls.get() + 1);
            std::future::ready(sorted_plane(peers))
        })
        .await;
        assert_eq!(ordered, vec![PeerId::new([2; 32]), PeerId::new([4; 32])]);
        assert_eq!(calls.get(), 2, "next refresh recomputes from its new plane");
    }

    pub(super) fn passthrough_frame(kind: MessageKind, topic: TopicId) -> Bytes {
        // SG's structural `inspect_message_header` enforces exact ML-DSA
        // signature (3309) and public key (1952) sizes before a frame is
        // routable through x0x's topic gates, so the fixture signs with a
        // real key instead of empty vectors.
        let key = saorsa_gossip_identity::MlDsaKeyPair::generate().expect("gate fixture key");
        let header = MessageHeader {
            version: 1,
            topic,
            msg_id: [0u8; 32],
            kind,
            hop: 0,
            ttl: 10,
            payload_hash: None,
            created_at_secs: None,
        };
        let signature = key
            .sign(&postcard::to_stdvec(&header).expect("header serializes"))
            .expect("gate fixture signature");
        let msg = saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: None,
            signature,
            public_key: key.public_key().to_vec(),
        };
        postcard::to_stdvec(&msg)
            .expect("passthrough frame serializes")
            .into()
    }

    #[tokio::test]
    async fn leaf_refuses_graft_and_eager_for_unsubscribed_topic_ids() {
        // Why (#380 C0): inbound EAGER/IHAVE/IWANT create pass-through
        // PlumTree state and local GRAFT even when refresh is skipped.
        let node = test_node().await;
        let manager = PubSubManager::new_with_participation(
            node,
            test_support::signing_context(),
            None,
            ParticipationMode::Leaf,
            "default_leaf",
        )
        .expect("manager");
        let subscribed = "x0x/caps/v1";
        let passthrough = "x0x.groups.public.v1";
        let _sub = manager.subscribe(subscribed.to_string()).await;
        let peer = PeerId::new([7; 32]);
        let passthrough_id = TopicId::from_entity(passthrough.as_bytes());

        for kind in [MessageKind::Eager, MessageKind::IHave, MessageKind::IWant] {
            manager
                .handle_incoming(peer, None, passthrough_frame(kind, passthrough_id))
                .await;
        }

        let snap = manager.participation_snapshot();
        assert_eq!(snap.unsubscribed_refused_frames, 3);
        assert_eq!(snap.unsubscribed_refused_graft_equiv, 3);
        assert!(
            snap.unsubscribed_refused_bytes > 0,
            "refused frames must count inbound bytes"
        );
        let known = manager.plumtree.all_topic_ids().await;
        assert!(
            !known.contains(&passthrough_id),
            "Leaf must not let unsubscribed GRAFT/eager reach PlumTree"
        );
        assert_eq!(
            snap.relay_bytes_semantics, RELAY_BYTES_SEMANTICS,
            "relay_bytes means non-subscribed forward"
        );
    }

    #[test]
    fn refused_topic_covers_skipped_bus_and_leaf_unsubscribed_only() {
        let bus = TopicId::from_entity(crate::dm_inbox::DM_BUS_TOPIC.as_bytes());
        let mine = TopicId::from_entity(b"x0x/caps/v1");
        let other = TopicId::from_entity(b"x0x.groups.public.v1");
        let published = TopicId::from_entity(b"x0x/dm/v1/inbox/peer");
        let subscribed = std::sync::RwLock::new(HashSet::from([mine, bus]));
        let publisher = super::super::participation::PublisherTopics::default();
        publisher.record(published, Instant::now());
        let accepts = |t: &TopicId| leaf_accepts_topic(&subscribed, &publisher, t);
        let leaf: Option<&dyn Fn(&TopicId) -> bool> = Some(&accepts);

        assert!(!refused_topic(&bus, &bus, false, None));
        assert!(!refused_topic(&other, &bus, false, None));
        assert!(refused_topic(&bus, &bus, true, None));
        assert!(!refused_topic(&other, &bus, true, None));

        assert!(!refused_topic(&mine, &bus, true, leaf));
        assert!(!refused_topic(&bus, &bus, false, leaf));
        assert!(refused_topic(&bus, &bus, true, leaf));
        assert!(refused_topic(&other, &bus, false, leaf));
        assert!(!refused_topic(&published, &bus, false, leaf));
    }

    #[tokio::test]
    async fn leaf_still_accepts_subscribed_topic_passthrough_frames() {
        let node = test_node().await;
        let manager = PubSubManager::new_with_participation(
            node,
            test_signing(),
            None,
            ParticipationMode::Leaf,
            "default_leaf",
        )
        .expect("manager");
        let subscribed = "x0x/dm/v1/inbox/self";
        let mut sub = manager.subscribe(subscribed.to_string()).await;
        let peer = PeerId::new([3; 32]);
        let subscribed_id = TopicId::from_entity(subscribed.as_bytes());

        manager
            .handle_incoming(
                peer,
                None,
                passthrough_frame(MessageKind::Eager, subscribed_id),
            )
            .await;

        let snap = manager.participation_snapshot();
        assert_eq!(
            snap.unsubscribed_refused_frames, 0,
            "subscribed topics must still reach PlumTree on Leaf"
        );
        manager
            .publish(subscribed.to_string(), Bytes::from("still-works"))
            .await
            .expect("leaf subscribed publish");
        let msg = sub.recv().await.expect("leaf subscribed delivery");
        assert_eq!(msg.payload, Bytes::from("still-works"));
    }

    #[tokio::test]
    async fn full_still_accepts_unsubscribed_passthrough_frames() {
        let node = test_node().await;
        let manager = PubSubManager::new_with_participation(
            node,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("manager");
        let passthrough = "x0x.groups.public.v1";
        let peer = PeerId::new([9; 32]);
        let passthrough_id = TopicId::from_entity(passthrough.as_bytes());

        manager
            .handle_incoming(
                peer,
                None,
                passthrough_frame(MessageKind::Eager, passthrough_id),
            )
            .await;

        let snap = manager.participation_snapshot();
        assert_eq!(
            snap.unsubscribed_refused_frames, 0,
            "Full must keep today's unsubscribed pass-through"
        );
    }

    #[tokio::test]
    async fn leaf_inbound_topic_filter_skips_unsubscribed_wave2_control_batch_ihave() {
        #[derive(serde::Serialize)]
        enum MirrorHopControlOp {
            IHave {
                topic: TopicId,
                msg_ids: Vec<[u8; 32]>,
            },
        }
        #[derive(serde::Serialize)]
        struct MirrorUnsignedControlBatch {
            ops: Vec<MirrorHopControlOp>,
        }

        async fn run_pair(mode: ParticipationMode) -> (bool, u64) {
            let subscribed_topic = "x0x.wave2.filter.subscribed";
            let unsubscribed_topic = "x0x/dm/v1/bus";
            let unsubscribed_id = TopicId::from_entity(unsubscribed_topic.as_bytes());

            let sender =
                PubSubManager::new(test_node().await, test_signing()).expect("sender manager");
            let receiver = PubSubManager::new_with_participation(
                test_node().await,
                test_support::signing_context(),
                None,
                mode,
                "test",
            )
            .expect("receiver manager");

            let sender_peer =
                saorsa_gossip_transport::GossipTransport::local_peer_id(sender.transport.as_ref());
            let receiver_peer = saorsa_gossip_transport::GossipTransport::local_peer_id(
                receiver.transport.as_ref(),
            );

            *sender.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
                peers: vec![receiver_peer],
                sends: Vec::new(),
            });
            *receiver.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
                peers: vec![sender_peer],
                sends: Vec::new(),
            });

            let s_to_r = saorsa_gossip_transport::AuthenticatedSession {
                peer: receiver_peer,
                generation: 0,
            };
            let r_to_s = saorsa_gossip_transport::AuthenticatedSession {
                peer: sender_peer,
                generation: 0,
            };
            sender.transport.set_session_override(Some(s_to_r));
            receiver.transport.set_session_override(Some(r_to_s));

            let _sub = receiver.subscribe(subscribed_topic.to_string()).await;
            sender
                .publish(
                    subscribed_topic.to_string(),
                    Bytes::from_static(b"cap-sync"),
                )
                .await
                .expect("sender publish");

            for _ in 0..16 {
                for (_, frame) in drain_sends(&sender) {
                    receiver
                        .handle_incoming(sender_peer, Some(r_to_s), frame)
                        .await;
                }
                for (_, frame) in drain_sends(&receiver) {
                    sender
                        .handle_incoming(receiver_peer, Some(s_to_r), frame)
                        .await;
                }
                tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            }

            let mut wire = Vec::from(crate::network::upload_cap::SG_CONTROL_BATCH_MARKER);
            wire.extend_from_slice(
                &postcard::to_stdvec(&MirrorUnsignedControlBatch {
                    ops: vec![MirrorHopControlOp::IHave {
                        topic: unsubscribed_id,
                        msg_ids: vec![[0xAB; 32]],
                    }],
                })
                .expect("batch encodes"),
            );
            let batch_frame = Bytes::from(wire);
            let inspected = saorsa_gossip_pubsub::inspect_message_header(&batch_frame)
                .expect("control batch must be inspectable");
            assert!(inspected.hop_local_control);

            receiver
                .handle_incoming(sender_peer, Some(r_to_s), batch_frame)
                .await;

            let created_unsubscribed = receiver
                .plumtree
                .all_topic_ids()
                .await
                .contains(&unsubscribed_id);
            let relay_bytes = receiver.participation_snapshot().relay_bytes;
            (created_unsubscribed, relay_bytes)
        }

        let (leaf_created, leaf_relay_bytes) = run_pair(ParticipationMode::Leaf).await;
        let (full_created, _) = run_pair(ParticipationMode::Full).await;

        assert!(
            !leaf_created,
            "Leaf must not create topic state from a Wave 2 ControlBatch for an unsubscribed topic"
        );
        assert_eq!(leaf_relay_bytes, 0);
        assert!(
            full_created,
            "Full node must still accept Wave 2 ControlBatch ops for unsubscribed topics"
        );
    }

    /// Wire-kind aggregate from sg stage stats (`outbound_by_kind`).
    fn kind_meter(manager: &PubSubManager, kind: &str) -> (u64, u64) {
        manager
            .stage_stats()
            .outbound_by_kind
            .get(kind)
            .map(|meter| (meter.msgs, meter.bytes))
            .unwrap_or((0, 0))
    }

    /// Drain every recorded send from a manager's test recorder.
    fn drain_sends(manager: &PubSubManager) -> Vec<(PeerId, Bytes)> {
        std::mem::take(
            &mut manager
                .transport
                .recorder
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .sends,
        )
    }

    /// WHY (#674 C2/C3 — the acceptance seam): a Full relay carrying a
    /// topic it has NO local subscriber for must forward lazily — zero
    /// EAGER re-publish, IHAVE announce instead — while the subscriber at
    /// the far end still receives every payload (IHAVE → IWANT → serve).
    /// Both meter assertions fail on main by construction: main
    /// eager-republishes all N (eager delta > 0) and its only topic peer
    /// is eager, so the lazy set is empty and no IHAVE is flushed.
    ///
    /// Line topology publisher → relay → subscriber, hermetic: the wire is
    /// the test recorder, frames are ferried between `handle_incoming`
    /// calls exactly as the transport would deliver them.
    #[tokio::test]
    async fn relay_fanout_wiring_lazy_relay_preserves_delivery() {
        use std::collections::HashSet as StdHashSet;

        const N: u64 = 8;
        const TOPIC: &str = "x0x.relay.fanout.wiring.test";
        let topic_id = TopicId::from_entity(TOPIC.as_bytes());

        let publisher =
            PubSubManager::new(test_node().await, test_signing()).expect("publisher manager");
        let relay = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("relay manager");
        let subscriber = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("subscriber manager");

        let pub_peer =
            saorsa_gossip_transport::GossipTransport::local_peer_id(publisher.transport.as_ref());
        let relay_peer =
            saorsa_gossip_transport::GossipTransport::local_peer_id(relay.transport.as_ref());
        let sub_peer =
            saorsa_gossip_transport::GossipTransport::local_peer_id(subscriber.transport.as_ref());

        *publisher.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![relay_peer],
            sends: Vec::new(),
        });
        *relay.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![sub_peer],
            sends: Vec::new(),
        });
        *subscriber.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: Vec::new(),
            sends: Vec::new(),
        });

        let _pub_sub = publisher.subscribe(TOPIC.to_string()).await;
        let mut sub = subscriber.subscribe(TOPIC.to_string()).await;
        publisher
            .set_topic_peers_for_test(topic_id, vec![relay_peer])
            .await;
        // The relay never subscribes: its only eager member is the
        // subscriber, exactly the peer a lazy verdict must announce to.
        relay
            .set_topic_peers_for_test(topic_id, vec![sub_peer])
            .await;

        let (eager_msgs_0, eager_bytes_0) = kind_meter(&relay, "eager");
        let (ihave_msgs_0, ihave_bytes_0) = kind_meter(&relay, "ihave");
        let stats_0 = relay.stage_stats();
        let lazy_0 = stats_0.validator.lazy_forward;
        let withheld_0 = stats_0.lazy_ihave_withheld_peers;

        // Publish N messages; ferry each recorded EAGER frame to the relay.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut ferried = 0_u64;
        for i in 0..N {
            publisher
                .publish(TOPIC.to_string(), Bytes::from(format!("wiring-{i}")))
                .await
                .expect("wiring publish");
            // Wait for the publish's EAGER to reach the recorder (sg
            // records the claim synchronously, the send task may lag).
            loop {
                let sends = drain_sends(&publisher);
                for (_peer, bytes) in sends {
                    relay.handle_incoming(pub_peer, None, bytes).await;
                    ferried += 1;
                }
                if ferried > i {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "publisher frame {i} never reached the recorder"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        // Let the relay's IHAVE flush (100 ms interval) announce the ids.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let relay_frames = drain_sends(&relay);

        // --- Checkpoint: the C2 mechanism, before any pull happens. ---
        let (eager_msgs_1, eager_bytes_1) = kind_meter(&relay, "eager");
        let (ihave_msgs_1, ihave_bytes_1) = kind_meter(&relay, "ihave");
        assert_eq!(
            (eager_msgs_1 - eager_msgs_0, eager_bytes_1 - eager_bytes_0),
            (0, 0),
            "relay must not eager-re-publish an unconsumed topic (main: N republishes)"
        );
        assert!(
            ihave_msgs_1 > ihave_msgs_0 && ihave_bytes_1 > ihave_bytes_0,
            "relay must announce the withheld ids via IHAVE (main: eager-only, no IHAVE)"
        );
        let stats_1 = relay.stage_stats();
        assert_eq!(stats_1.validator.lazy_forward - lazy_0, N);
        assert_eq!(
            stats_1.lazy_ihave_withheld_peers - withheld_0,
            N,
            "the subscriber peer was withheld once per message"
        );

        // --- The delivery guarantee: IHAVE → IWANT → serve → subscriber. ---
        for (_peer, bytes) in relay_frames {
            subscriber.handle_incoming(relay_peer, None, bytes).await;
        }
        let mut received: StdHashSet<String> = StdHashSet::new();
        let pull_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while received.len() < N as usize && tokio::time::Instant::now() < pull_deadline {
            for (_peer, bytes) in drain_sends(&subscriber) {
                relay.handle_incoming(sub_peer, None, bytes).await;
            }
            for (_peer, bytes) in drain_sends(&relay) {
                subscriber.handle_incoming(relay_peer, None, bytes).await;
            }
            while let Ok(Some(message)) =
                tokio::time::timeout(Duration::from_millis(20), sub.recv()).await
            {
                received.insert(String::from_utf8_lossy(&message.payload).into_owned());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let expected: StdHashSet<String> = (0..N).map(|i| format!("wiring-{i}")).collect();
        assert_eq!(
            received, expected,
            "lazy relay must deliver every payload to the far-end subscriber"
        );

        // Attribution (sg 0.5.79 fact): the IWANT serve path records NO
        // publish origin and lands in `eager` — eager bytes AFTER the pull
        // are serves, not re-publishes. The pre-pull checkpoint above is
        // what proves zero re-publishing; this proves every message was
        // served on demand at least once.
        let (eager_msgs_2, _) = kind_meter(&relay, "eager");
        assert!(
            eager_msgs_2 - eager_msgs_1 >= N,
            "each of the N messages must have been served on IWANT at least once"
        );
    }

    #[tokio::test]
    async fn confirmed_wave2_session_count_is_zero_without_peers() {
        // #2468: a fresh manager has no negotiated Wave 2 sessions, and the
        // accessor mirrors saorsa-gossip's count.
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        assert_eq!(manager.confirmed_wave2_session_count(), 0);
        assert_eq!(
            manager.confirmed_wave2_session_count(),
            manager.plumtree.confirmed_wave2_session_count()
        );
    }

    #[tokio::test]
    async fn hop_local_control_batch_counts_outside_inbound_by_topic() {
        // #2487: Wave 2 unsigned control batches are hop-local, so
        // inbound_by_topic skips them; their own counter must move.
        #[derive(serde::Serialize)]
        enum MirrorHopControlOp {
            IHave {
                topic: TopicId,
                msg_ids: Vec<[u8; 32]>,
            },
        }
        #[derive(serde::Serialize)]
        struct MirrorUnsignedControlBatch {
            ops: Vec<MirrorHopControlOp>,
        }

        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        assert_eq!(
            manager.inbound_hop_local_control_snapshot(),
            HopLocalControlSnapshot::default()
        );

        let mut wire = Vec::from(crate::network::upload_cap::SG_CONTROL_BATCH_MARKER);
        wire.extend_from_slice(
            &postcard::to_stdvec(&MirrorUnsignedControlBatch {
                ops: vec![MirrorHopControlOp::IHave {
                    topic: TopicId::from_entity(b"x0x.wave2.counter"),
                    msg_ids: vec![[0xCD; 32]],
                }],
            })
            .expect("batch encodes"),
        );
        let frame = Bytes::from(wire);
        let frame_len = frame.len() as u64;
        assert!(
            saorsa_gossip_pubsub::inspect_message_header(&frame)
                .expect("control batch must be inspectable")
                .hop_local_control
        );

        manager
            .handle_incoming(PeerId::new([7; 32]), None, frame)
            .await;

        assert_eq!(
            manager.inbound_hop_local_control_snapshot(),
            HopLocalControlSnapshot {
                frames: 1,
                bytes: frame_len,
            }
        );
        let by_topic = serde_json::to_value(manager.inbound_by_topic_snapshot()).unwrap();
        assert_eq!(
            by_topic,
            serde_json::json!({}),
            "inbound_by_topic unchanged"
        );
        let wave2 = serde_json::to_value(manager.wave2_stats()).unwrap();
        for field in [
            "unsigned_control_batches_sent",
            "unsigned_control_batches_received",
            "unsigned_control_bytes_sent",
            "unsigned_control_bytes_received",
            "v3_egress_skipped_legacy",
        ] {
            assert!(wave2[field].is_u64(), "wave2.{field} is u64: {wave2}");
        }
    }

    #[tokio::test]
    async fn inbound_by_topic_counts_only_the_published_classes() {
        // Why (#674): /diagnostics/gossip could not attribute inbound cost
        // to a topic, so verify cost had to be inferred from cache eviction
        // rates. Two hermetic nodes — B publishes on one caps-class topic
        // and the announce blob topic, its recorded EAGER frames are the
        // wire B→A, and A counts them off the decoded header alone. Exactly
        // those two classes may move.
        let node_b = test_node().await;
        let node_a = test_node().await;
        let signing = Arc::new(SigningContext::from_keypair(
            &crate::identity::AgentKeypair::generate().unwrap(),
        ));
        let b = PubSubManager::new(node_b, Arc::clone(&signing)).expect("publisher manager");
        let a = PubSubManager::new_with_participation(
            node_a,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("receiver manager");
        let relay_peer = PeerId::new([9; 32]);
        *b.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![relay_peer],
            sends: Vec::new(),
        });
        let caps = crate::dm_capability::DM_CAPABILITY_TOPIC;
        let blob = crate::announce_blob::ANNOUNCE_BLOB_TOPIC;
        for name in [caps, blob] {
            let _sub = b.subscribe(name.to_string()).await;
            b.set_topic_peers_for_test(TopicId::from_entity(name.as_bytes()), vec![relay_peer])
                .await;
            b.publish(name.to_string(), Bytes::from(format!("wire-{name}")))
                .await
                .expect("class publish");
        }
        let mut caps_bytes = 0_u64;
        let mut blob_bytes = 0_u64;
        for (peer, message) in recorded_eager(&b) {
            let frame = postcard::to_stdvec(&message).unwrap();
            let len = frame.len() as u64;
            let topic = message.header.topic;
            if topic == TopicId::from_entity(caps.as_bytes()) {
                caps_bytes += len;
            } else if topic == TopicId::from_entity(blob.as_bytes()) {
                blob_bytes += len;
            } else {
                continue;
            }
            a.handle_incoming(peer, None, Bytes::from(frame)).await;
        }

        let snapshot = serde_json::to_value(a.inbound_by_topic_snapshot()).unwrap();
        let classes = snapshot.as_object().expect("class map");
        assert_eq!(
            classes.len(),
            2,
            "only the two published classes may appear: {snapshot}"
        );
        assert_eq!(snapshot["caps"]["eager"]["frames"], 1);
        assert_eq!(snapshot["caps"]["eager"]["bytes"], caps_bytes);
        assert_eq!(snapshot["announce_blob"]["eager"]["frames"], 1);
        assert_eq!(snapshot["announce_blob"]["eager"]["bytes"], blob_bytes);
        assert_eq!(
            snapshot["caps"].as_object().unwrap().len(),
            1,
            "only the delivered kind may appear under caps: {snapshot}"
        );
        assert!(
            caps_bytes > 0 && blob_bytes > 0,
            "bytes must be the real wire lengths"
        );
    }

    #[tokio::test]
    async fn test_handle_incoming_invalid() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        let _sub = manager.subscribe("test".to_string()).await;

        let peer = PeerId::new([1; 32]);
        // Should not panic on invalid data
        manager
            .handle_incoming(peer, None, Bytes::from(&[0x12][..]))
            .await;
    }

    // -----------------------------------------------------------------------
    // Replay protection tests (protection is in saorsa-gossip PlumTree layer)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn test_multiple_subscribers_not_starved_by_replay_cache() {
        // Regression test: a shared replay cache at the subscriber level
        // would cause only 1 of N subscribers to receive each message.
        // With replay detection in PlumTree (before fan-out), all
        // subscribers must receive every legitimate message.
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_signing()).expect("manager");
        let mut sub1 = manager.subscribe("multi".to_string()).await;
        let mut sub2 = manager.subscribe("multi".to_string()).await;
        let mut sub3 = manager.subscribe("multi".to_string()).await;

        manager
            .publish("multi".to_string(), Bytes::from("msg-a"))
            .await
            .expect("publish a");

        let m1 = sub1.recv().await.expect("sub1");
        let m2 = sub2.recv().await.expect("sub2");
        let m3 = sub3.recv().await.expect("sub3");
        assert_eq!(m1.payload, Bytes::from("msg-a"));
        assert_eq!(m2.payload, Bytes::from("msg-a"));
        assert_eq!(m3.payload, Bytes::from("msg-a"));
    }

    #[tokio::test]
    async fn test_local_duplicate_publishes_are_delivered() {
        // Local publishes are trusted — the replay cache only gates
        // network-incoming messages (handle_eager). An agent that
        // intentionally publishes the same content twice should see
        // both deliveries locally. Since #1114 the manager signs (unsigned
        // is never delivered), so this covers duplicate app content; the
        // two signed envelopes need not be byte-identical.
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_signing()).expect("manager");
        let mut sub = manager.subscribe("dedup".to_string()).await;

        manager
            .publish("dedup".to_string(), Bytes::from("hello"))
            .await
            .expect("publish 1");
        manager
            .publish("dedup".to_string(), Bytes::from("hello"))
            .await
            .expect("publish 2 (same content, intentional)");

        let msg1 = sub.recv().await.expect("should receive first message");
        assert_eq!(msg1.payload, Bytes::from("hello"));

        let msg2 = sub.recv().await.expect("should receive second message");
        assert_eq!(
            msg2.payload,
            Bytes::from("hello"),
            "Local duplicate publishes should both be delivered"
        );
    }

    /// Control for the test above (#1114 review P3): before #1114 the two
    /// duplicate publishes were byte-identical unsigned V1, so that test also
    /// pinned sg's local path for an IDENTICAL envelope (same msg_id). Signed
    /// publishes now differ, so this hands the SAME signed envelope bytes to
    /// PlumTree twice — exactly what `publish` does after signing — and
    /// asserts both are still delivered locally: replay detection must not
    /// suppress a local duplicate.
    #[tokio::test]
    async fn test_local_identical_signed_envelope_is_delivered_twice() {
        let node = test_node().await;
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = PubSubManager::new(node, Arc::clone(&ctx)).expect("manager");
        let topic = "dedup-identical";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = manager.subscribe(topic.to_string()).await;

        let envelope = signed_inner_v2(&ctx, topic, &Bytes::from("hello"));
        for attempt in ["publish 1", "publish 2 (identical envelope, intentional)"] {
            // The same bytes `publish` hands to PlumTree, including the pump
            // that moves the local delivery onto the fan-out queue.
            manager
                .publish_plumtree_and_pump(topic_id, envelope.clone(), None)
                .await
                .expect(attempt);
        }

        for which in ["first", "second"] {
            let msg = tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .unwrap_or_else(|_| panic!("{which} identical envelope must be delivered"))
                .expect("subscription open");
            assert_eq!(msg.payload, Bytes::from("hello"), "{which}");
            assert_eq!(msg.sender, Some(ctx.agent_id), "{which}");
            assert!(msg.verified, "{which}");
            assert_eq!(
                msg.raw_envelope.as_ref(),
                Some(&envelope),
                "{which}: the delivered envelope is the identical bytes"
            );
        }
    }

    #[tokio::test]
    async fn full_subscriber_channel_drops_message_keeps_subscriber_and_removes_closed() {
        let stats = Arc::new(PubSubStats::default());
        let slot = TopicDelivery::new(Arc::clone(&stats));
        let (lagging_tx, mut lagging_rx) = mpsc::channel(2);
        let (lagging_id, _) = slot.insert(lagging_tx, false);

        let make_notification = |payload: &'static [u8]| {
            PubSubNotification::bare(PubSubMessage {
                topic: "lagging-topic".to_string(),
                payload: Bytes::from_static(payload),
                sender: Some(AgentId([7u8; 32])),
                sender_public_key: None,
                verified: true,
                trust_level: None,
                raw_envelope: None,
            })
        };

        for payload in [&b"m1"[..], &b"m2"[..]] {
            let recipients = established_recipient_ids(&slot);
            let delivered = deliver_copied_notification(
                &slot,
                &stats,
                "lagging-topic",
                &make_notification(payload),
                &recipients,
            );
            assert_eq!(delivered, 1);
        }

        let recipients = established_recipient_ids(&slot);
        let delivered = deliver_copied_notification(
            &slot,
            &stats,
            "lagging-topic",
            &make_notification(b"m3-dropped"),
            &recipients,
        );
        assert_eq!(delivered, 0);
        assert_eq!(established_recipient_ids(&slot), vec![lagging_id]);

        let snap = stats.snapshot();
        assert_eq!(snap.incoming_decoded, 3);
        assert_eq!(snap.delivered_to_subscriber, 2);
        assert_eq!(snap.slow_subscriber_dropped, 1);
        assert_eq!(snap.subscriber_channel_closed, 0);
        assert_eq!(snap.decode_to_delivery_drops, 1);

        assert_eq!(
            lagging_rx.recv().await.expect("m1").message.payload,
            Bytes::from_static(b"m1")
        );
        assert_eq!(
            lagging_rx.recv().await.expect("m2").message.payload,
            Bytes::from_static(b"m2")
        );
        assert!(matches!(
            lagging_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let recipients = established_recipient_ids(&slot);
        let delivered = deliver_copied_notification(
            &slot,
            &stats,
            "lagging-topic",
            &make_notification(b"m4-after-drain"),
            &recipients,
        );
        assert_eq!(delivered, 1);
        assert_eq!(
            lagging_rx.recv().await.expect("m4").message.payload,
            Bytes::from_static(b"m4-after-drain")
        );

        for payload in [&b"m5-fill-1"[..], &b"m6-fill-2"[..]] {
            let recipients = established_recipient_ids(&slot);
            let delivered = deliver_copied_notification(
                &slot,
                &stats,
                "lagging-topic",
                &make_notification(payload),
                &recipients,
            );
            assert_eq!(delivered, 1);
        }

        let (closed_tx, closed_rx) = mpsc::channel(2);
        let (closed_id, _) = slot.insert(closed_tx, false);
        drop(closed_rx);
        let (healthy_tx, mut healthy_rx) = mpsc::channel(2);
        let (healthy_id, _) = slot.insert(healthy_tx, false);
        assert_eq!(
            established_recipient_ids(&slot),
            vec![lagging_id, closed_id, healthy_id]
        );

        let recipients = established_recipient_ids(&slot);
        let delivered = deliver_copied_notification(
            &slot,
            &stats,
            "lagging-topic",
            &make_notification(b"m7-mixed"),
            &recipients,
        );
        assert_eq!(delivered, 1);
        assert_eq!(
            established_recipient_ids(&slot),
            vec![lagging_id, healthy_id]
        );
        assert_eq!(
            healthy_rx.recv().await.expect("m7").message.payload,
            Bytes::from_static(b"m7-mixed")
        );
        assert_eq!(
            lagging_rx.recv().await.expect("m5").message.payload,
            Bytes::from_static(b"m5-fill-1")
        );
        assert_eq!(
            lagging_rx.recv().await.expect("m6").message.payload,
            Bytes::from_static(b"m6-fill-2")
        );
        assert!(matches!(
            lagging_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let snap = stats.snapshot();
        assert_eq!(snap.incoming_decoded, 9);
        assert_eq!(snap.delivered_to_subscriber, 6);
        assert_eq!(snap.slow_subscriber_dropped, 2);
        assert_eq!(snap.subscriber_channel_closed, 1);
        assert_eq!(snap.decode_to_delivery_drops, 2);
    }

    #[tokio::test]
    #[ignore = "stress: publishes 100k messages to prove slow-subscriber isolation"]
    async fn test_slow_subscriber_isolated_at_100k_messages() {
        use tokio::time::{timeout, Duration};

        const MESSAGES: usize = 100_000;
        let node = test_node().await;
        let manager = Arc::new(PubSubManager::new(node, test_signing()).expect("manager"));
        let _slow = manager.subscribe("slow-consumer".to_string()).await;
        let mut fast = manager.subscribe("slow-consumer".to_string()).await;

        let fast_task = tokio::spawn(async move {
            let mut received = 0usize;
            while received < MESSAGES {
                let Some(_msg) = fast.recv().await else {
                    break;
                };
                received += 1;
            }
            received
        });

        for i in 0..MESSAGES {
            manager
                .publish("slow-consumer".to_string(), Bytes::from(format!("msg-{i}")))
                .await
                .expect("publish");
            if i % 256 == 0 {
                tokio::task::yield_now().await;
            }
        }

        let fast_received = timeout(Duration::from_secs(30), fast_task)
            .await
            .expect("fast subscriber timed out")
            .expect("fast task join failed");
        let stats = manager.stats();

        if let Ok(path) = std::env::var("X0X_SLOW_CONSUMER_PROOF") {
            let body = serde_json::json!({
                "messages": MESSAGES,
                "publish_total": stats.publish_total,
                "delivered_to_subscriber": stats.delivered_to_subscriber,
                "slow_subscriber_dropped": stats.slow_subscriber_dropped,
                "subscriber_channel_closed": stats.subscriber_channel_closed,
                "decode_to_delivery_drops": stats.decode_to_delivery_drops,
                "fast_received": fast_received,
            });
            std::fs::write(path, serde_json::to_vec_pretty(&body).expect("proof json"))
                .expect("write proof json");
        }

        assert_eq!(
            stats.publish_total, MESSAGES as u64,
            "publisher must reach full publish_total without stalling"
        );
        assert!(
            stats.slow_subscriber_dropped >= 1,
            "messages for slow subscriber should be dropped once its 10k buffer fills"
        );
        assert_eq!(
            stats.subscriber_channel_closed, 0,
            "slow subscriber must not be closed or removed when its buffer fills"
        );
        assert_eq!(
            stats.decode_to_delivery_drops, stats.slow_subscriber_dropped as i64,
            "full-channel message drops must surface in decode_to_delivery_drops"
        );
        assert_eq!(
            fast_received, MESSAGES,
            "fast subscriber must still receive all {} messages",
            MESSAGES
        );
    }

    // ── PubSubStats ────────────────────────────────────────────────────

    #[test]
    fn pubsub_stats_default_is_zero() {
        let stats = PubSubStats::default();
        let snap = stats.snapshot();
        assert_eq!(snap.publish_total, 0);
        assert_eq!(snap.publish_failed, 0);
        assert_eq!(snap.incoming_total, 0);
        assert_eq!(snap.incoming_decoded, 0);
        assert_eq!(snap.incoming_decode_failed, 0);
        assert_eq!(snap.incoming_sender_refused, 0);
        assert_eq!(snap.delivered_to_subscriber, 0);
        assert_eq!(snap.slow_subscriber_dropped, 0);
        assert_eq!(snap.subscriber_channel_closed, 0);
        assert_eq!(snap.publish_zero_fanout, 0);
    }

    /// Why (#296): `fan_out == 0` with no connected peers is the solo /
    /// first-node case — count it, but do not warn.
    #[test]
    fn zero_fanout_solo_increments_counter_without_warn() {
        let stats = PubSubStats::default();
        let mut last = HashMap::new();
        let now = Instant::now();
        let warn = observe_zero_fanout_publish(
            &stats,
            &mut last,
            "group-a",
            0,
            0,
            now,
            ZERO_FANOUT_WARN_WINDOW,
        );
        assert!(!warn, "peer_count == 0 must skip the warn");
        assert_eq!(stats.snapshot().publish_zero_fanout, 1);
    }

    /// Why (#296): peers exist but eager fan-out is empty (all cooled) —
    /// that is the black-hole. Count + warn once per group/window.
    #[test]
    fn zero_fanout_with_peers_warns_once_per_window() {
        let stats = PubSubStats::default();
        let mut last = HashMap::new();
        let now = Instant::now();
        let first = observe_zero_fanout_publish(
            &stats,
            &mut last,
            "group-a",
            0,
            1,
            now,
            ZERO_FANOUT_WARN_WINDOW,
        );
        let second = observe_zero_fanout_publish(
            &stats,
            &mut last,
            "group-a",
            0,
            1,
            now + Duration::from_secs(1),
            ZERO_FANOUT_WARN_WINDOW,
        );
        let other = observe_zero_fanout_publish(
            &stats,
            &mut last,
            "group-b",
            0,
            2,
            now,
            ZERO_FANOUT_WARN_WINDOW,
        );
        assert!(first, "first zero-fanout with peers must warn");
        assert!(!second, "same group inside the window must not warn again");
        assert!(other, "a different group has its own warn window");
        assert_eq!(stats.snapshot().publish_zero_fanout, 3);
    }

    /// Why (#296): healthy fan-out must not increment the black-hole counter.
    #[test]
    fn healthy_fanout_leaves_zero_fanout_counter_unchanged() {
        let stats = PubSubStats::default();
        let mut last = HashMap::new();
        let warn = observe_zero_fanout_publish(
            &stats,
            &mut last,
            "group-a",
            1,
            1,
            Instant::now(),
            ZERO_FANOUT_WARN_WINDOW,
        );
        assert!(!warn);
        assert_eq!(stats.snapshot().publish_zero_fanout, 0);
    }

    #[tokio::test]
    async fn publish_with_fanout_is_zero_when_eager_set_is_empty() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        let fan_out = manager
            .publish_with_fanout("empty-eager".to_string(), Bytes::from("nobody"))
            .await
            .expect("publish");
        assert_eq!(fan_out, 0, "solo node has no eager peers");
    }

    #[test]
    fn pubsub_stats_tracks_publish_via_fetch_add() {
        let stats = PubSubStats::default();
        stats
            .publish_total
            .fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        stats
            .publish_failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let snap = stats.snapshot();
        assert_eq!(snap.publish_total, 2);
        assert_eq!(snap.publish_failed, 1);
    }

    #[test]
    fn pubsub_stats_tracks_incoming_via_fetch_add() {
        let stats = PubSubStats::default();
        stats
            .incoming_total
            .fetch_add(5, std::sync::atomic::Ordering::Relaxed);
        stats
            .incoming_decoded
            .fetch_add(4, std::sync::atomic::Ordering::Relaxed);
        stats
            .incoming_decode_failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let snap = stats.snapshot();
        assert_eq!(snap.incoming_total, 5);
        assert_eq!(snap.incoming_decoded, 4);
        assert_eq!(snap.incoming_decode_failed, 1);
    }

    #[test]
    fn pubsub_stats_tracks_delivery_via_fetch_add() {
        let stats = PubSubStats::default();
        stats
            .delivered_to_subscriber
            .fetch_add(10, std::sync::atomic::Ordering::Relaxed);
        stats
            .slow_subscriber_dropped
            .fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        stats
            .subscriber_channel_closed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let snap = stats.snapshot();
        assert_eq!(snap.delivered_to_subscriber, 10);
        assert_eq!(snap.slow_subscriber_dropped, 2);
        assert_eq!(snap.subscriber_channel_closed, 1);
    }

    #[test]
    fn pubsub_stats_computes_in_flight_decode() {
        let stats = PubSubStats::default();
        stats
            .incoming_total
            .fetch_add(10, std::sync::atomic::Ordering::Relaxed);
        stats
            .incoming_decoded
            .fetch_add(7, std::sync::atomic::Ordering::Relaxed);
        stats
            .incoming_decode_failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let snap = stats.snapshot();
        assert_eq!(snap.in_flight_decode, 2);
    }

    #[test]
    fn pubsub_stats_computes_decode_to_delivery_drops() {
        let stats = PubSubStats::default();
        stats
            .incoming_decoded
            .fetch_add(10, std::sync::atomic::Ordering::Relaxed);
        stats
            .delivered_to_subscriber
            .fetch_add(6, std::sync::atomic::Ordering::Relaxed);
        stats
            .subscriber_channel_closed
            .fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        let snap = stats.snapshot();
        assert_eq!(snap.decode_to_delivery_drops, 2);
    }

    #[test]
    fn c5b_prefers_one_connected_coordinator_over_relays() {
        let plane = [[1; 32], [2; 32], [3; 32]];
        let coordinators = [[9; 32], [2; 32]];
        let relays = [[1; 32]];
        let pinned = std::collections::HashSet::new();
        assert_eq!(
            select_one_full_bootstrap_eager_peer(&plane, &coordinators, &relays, &pinned),
            Some([2; 32]),
            "C5b must prefer one Full/bootstrap coordinator already on the plane"
        );
    }

    #[test]
    fn c5b_skips_eager_prefer_when_no_full_bootstrap_is_connected() {
        let plane = [[1; 32], [2; 32]];
        let coordinators = [[9; 32]];
        let relays = [[8; 32]];
        let pinned = std::collections::HashSet::new();
        assert_eq!(
            select_one_full_bootstrap_eager_peer(&plane, &coordinators, &relays, &pinned),
            None,
            "no Full/bootstrap on the plane must leave topic membership unchanged"
        );
    }

    #[test]
    fn issue2456_select_full_bootstrap_eager_candidates_ranks_dedupes_and_bounds() {
        let plane: Vec<[u8; 32]> = (1..=12).map(|id| [id; 32]).collect();
        let coordinators = [[99; 32], [5; 32], [2; 32], [5; 32]];
        let relays = [[4; 32], [2; 32], [88; 32], [1; 32]];
        let pinned: std::collections::HashSet<[u8; 32]> =
            [1, 3, 6, 7, 8, 9, 10, 11, 12, 77].map(|id| [id; 32]).into();

        let ranked =
            select_full_bootstrap_eager_candidates(&plane, &coordinators, &relays, &pinned);
        assert_eq!(
            ranked,
            vec![
                [2; 32], [5; 32], // connected coordinators ascending
                [1; 32], [4; 32], // connected relays ascending, deduped
                [3; 32], [6; 32], [7; 32], [8; 32], // connected pinned, capped at 8
            ]
        );
    }

    #[derive(Default)]
    struct TestHealthOracle {
        dead: std::sync::Mutex<HashSet<PeerId>>,
    }

    #[async_trait::async_trait]
    impl PeerHealthOracle for TestHealthOracle {
        async fn health_of(&self, peer: &PeerId) -> Option<saorsa_gossip_types::PeerHealth> {
            self.dead
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(peer)
                .then_some(saorsa_gossip_types::PeerHealth::Dead)
        }

        async fn request_indirect_probe(&self, _target: PeerId) {}
    }

    async fn membership_manager_with_pinned(
        degree: usize,
        pinned: &[[u8; 32]],
        plane: Vec<PeerId>,
        oracle: Arc<TestHealthOracle>,
    ) -> PubSubManager {
        let mut network_config = NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            bootstrap_nodes: vec![],
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..Default::default()
        };
        for peer in pinned {
            network_config.pinned_bootstrap_peers.insert(*peer);
        }
        let node = Arc::new(NetworkNode::new(network_config, None, None).await.unwrap());
        let mut manager = PubSubManager::new_with_participation(
            node,
            test_signing(),
            Some(oracle),
            ParticipationMode::Leaf,
            "membership_2456",
        )
        .unwrap();
        manager
            .configure_egress(&GossipConfig {
                leaf_max_eager_degree: degree,
                ..Default::default()
            })
            .await
            .expect("sg accepts the default observe-only budget");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: plane,
            sends: Vec::new(),
        });
        manager
    }

    async fn cool_peer_via_publish_timeouts(
        manager: &PubSubManager,
        oracle: &TestHealthOracle,
        topic_name: &str,
        topic: TopicId,
        peer: [u8; 32],
    ) {
        let peer_id = PeerId::new(peer);
        oracle.dead.lock().unwrap().insert(peer_id);
        manager
            .transport
            .stalled_peers
            .lock()
            .unwrap()
            .insert(peer_id);
        // Advance virtual time past PEER_HEALTH_REFRESH_INTERVAL (1 s) so the
        // background health snapshot observes Dead before the timed-out send.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        for idx in 0..10 {
            if role_for(manager, topic, peer) == "cooled" {
                break;
            }
            manager
                .publish_topic_id(
                    topic_name.to_string(),
                    topic,
                    Bytes::from(format!("cool-trigger-{idx}")),
                )
                .await
                .expect("publish during cooling trigger");
        }
        manager
            .transport
            .stalled_peers
            .lock()
            .unwrap()
            .remove(&peer_id);
        oracle.dead.lock().unwrap().remove(&peer_id);
        assert_eq!(
            role_for(manager, topic, peer),
            "cooled",
            "peer must enter real saorsa-gossip cooling after repeated send timeouts"
        );
    }

    #[tokio::test]
    async fn issue2456_cooling_primary_bootstrap_falls_back_to_next_healthy_relay() {
        let bystanders = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]];
        let primary = [7; 32];
        let fallback = [8; 32];
        let mut initial_plane = bystanders.to_vec();
        initial_plane.push(primary);
        let oracle = Arc::new(TestHealthOracle::default());

        let manager = membership_manager_with_pinned(
            2,
            &[primary, fallback],
            initial_plane.iter().copied().map(PeerId::new).collect(),
            Arc::clone(&oracle),
        )
        .await;
        tokio::time::pause();

        let topic_name = "x0x/dm/v1/inbox/2456-cooling-fallback";
        let topic = TopicId::new([0x56; 32]);
        let _sub = manager.subscribe_topic_id(topic_name.into(), topic).await;
        assert_eq!(role_for(&manager, topic, primary), "eager");

        cool_peer_via_publish_timeouts(&manager, &oracle, topic_name, topic, primary).await;
        // Refill both eager slots with bystanders before connecting the fallback
        // relay, so `fallback` can reach eager only via preferred fallback.
        manager.refresh_topic_peers().await;

        let mut full_plane = initial_plane;
        full_plane.push(fallback);
        set_plane(&manager, full_plane.clone());
        // Advance virtual time past CONNECTED_PEERS_REFRESH_INTERVAL (1 s) so
        // sg's send-admission snapshot includes the newly connected relay.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;

        manager.prefer_one_full_bootstrap_eager(&[topic]).await;
        assert_eq!(
            role_for(&manager, topic, primary),
            "cooled",
            "cooling state on the primary relay must stay intact"
        );
        assert_eq!(
            role_for(&manager, topic, fallback),
            "eager",
            "when the primary Full/bootstrap relay is cooled, the next healthy relay must take the preferred eager slot"
        );
        let roles = plane_roles(&manager, topic, &full_plane);
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "eager").count(),
            2,
            "Leaf eager degree stays capped at 2: {roles:?}"
        );

        let before = manager.stage_stats().message_kinds;
        manager.refresh_topic_peers().await;
        manager.refresh_topic_peers().await;
        let after = manager.stage_stats().message_kinds;
        assert_eq!(
            role_for(&manager, topic, fallback),
            "eager",
            "fallback relay must stay eager across steady refreshes while primary remains cooled"
        );
        assert_eq!(
            after.prune, before.prune,
            "steady refresh while primary stays cooled must not churn prunes"
        );
        assert_eq!(
            after.graft, before.graft,
            "steady refresh while primary stays cooled must not churn grafts"
        );

        recorded_eager(&manager);
        manager
            .publish_topic_id(topic_name.into(), topic, Bytes::from("dm-after-cool"))
            .await
            .expect("publish");
        let sent: Vec<[u8; 32]> = recorded_eager(&manager)
            .into_iter()
            .map(|(peer, _)| *peer.as_bytes())
            .collect();
        assert!(
            sent.contains(&fallback),
            "DM publish must reach the fallback relay via EAGER: sent={sent:?}"
        );

        // If every preferred relay cools, neither is forced back eager and both
        // retain their cooling state while healthy peers hold the eager degree.
        cool_peer_via_publish_timeouts(&manager, &oracle, topic_name, topic, fallback).await;
        manager.prefer_one_full_bootstrap_eager(&[topic]).await;
        assert_eq!(role_for(&manager, topic, primary), "cooled");
        assert_eq!(role_for(&manager, topic, fallback), "cooled");
        let roles = plane_roles(&manager, topic, &full_plane);
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "eager").count(),
            2,
            "eager degree must remain filled by healthy peers when all relays are cooled: {roles:?}"
        );
    }

    #[tokio::test]
    async fn issue2456_group_topic_cooling_primary_falls_back_and_keeps_roster() {
        let bystanders = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]];
        let primary = [7; 32];
        let fallback = [8; 32];
        let roster = [9; 32];
        let mut initial_plane = bystanders.to_vec();
        initial_plane.extend([primary, roster]);
        let oracle = Arc::new(TestHealthOracle::default());
        let manager = membership_manager_with_pinned(
            2,
            &[primary, fallback],
            initial_plane.iter().copied().map(PeerId::new).collect(),
            Arc::clone(&oracle),
        )
        .await;
        let identity = group_identity_for_test(&manager);
        let member = AgentId([0x39; 32]);
        authorize_group_peer_for_test(&identity.bindings, member, MachineId(roster)).await;
        let group_id = "ac".repeat(32);
        let name = format!("x0x/group/{group_id}/kv/{}", "bd".repeat(32));
        let topic = TopicId::from_entity(name.as_bytes());
        manager
            .replace_group_rosters(vec![(group_id, String::new(), vec![member])])
            .await;
        tokio::time::pause();
        let _sub = manager.subscribe(name.clone()).await;
        manager.refresh_topic_peers().await;
        assert_eq!(role_for(&manager, topic, primary), "eager");
        assert_eq!(role_for(&manager, topic, roster), "eager");

        cool_peer_via_publish_timeouts(&manager, &oracle, &name, topic, primary).await;
        manager.refresh_topic_peers().await;

        let mut full_plane = initial_plane;
        full_plane.push(fallback);
        set_plane(&manager, full_plane.clone());
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        manager.refresh_topic_peers().await;

        let assert_fallback_seated = |stage: &str| {
            let roles = plane_roles(&manager, topic, &full_plane);
            assert_eq!(role_for(&manager, topic, primary), "cooled", "{stage}");
            let eager: HashSet<[u8; 32]> = roles
                .iter()
                .filter(|(_, role)| role == "eager")
                .map(|(peer, _)| *peer)
                .collect();
            assert_eq!(
                eager,
                HashSet::from([fallback, roster]),
                "{stage}: {roles:?}"
            );
        };
        assert_fallback_seated("after the primary cooled");

        let before = manager.stage_stats().message_kinds;
        manager.refresh_topic_peers().await;
        manager.refresh_topic_peers().await;
        assert_fallback_seated("after steady refreshes");
        let after = manager.stage_stats().message_kinds;
        assert_eq!(after.prune, before.prune, "steady refresh must not prune");
        assert_eq!(after.graft, before.graft, "steady refresh must not graft");

        recorded_eager(&manager);
        manager
            .publish(name.clone(), Bytes::from_static(b"group-after-cool"))
            .await
            .expect("group publish");
        let sent: HashSet<[u8; 32]> = recorded_eager(&manager)
            .into_iter()
            .map(|(peer, _)| *peer.as_bytes())
            .collect();
        assert_eq!(sent, HashSet::from([fallback, roster]));

        // A ceiling of 1 keeps two seats only while two preferences remain
        // stored (catching a singular overwrite); bouncing each peer through
        // `set_topic_peers` leaves the stored set untouched and proves both
        // identities are in it.
        manager.plumtree.set_eager_degree_ceiling(1).await;
        assert_fallback_seated("with a configured ceiling of 1");
        manager.plumtree.set_eager_degree_ceiling(2).await;
        let full_ids: Vec<PeerId> = full_plane.iter().copied().map(PeerId::new).collect();
        for peer in [fallback, roster] {
            let without: Vec<PeerId> = full_plane
                .iter()
                .copied()
                .filter(|candidate| *candidate != peer)
                .map(PeerId::new)
                .collect();
            manager.plumtree.set_topic_peers(topic, without).await;
            manager
                .plumtree
                .set_topic_peers(topic, full_ids.clone())
                .await;
            assert_fallback_seated("after reconnecting a stored preferred peer");
        }

        cool_peer_via_publish_timeouts(&manager, &oracle, &name, topic, fallback).await;
        manager.refresh_topic_peers().await;
        assert_eq!(role_for(&manager, topic, primary), "cooled");
        assert_eq!(role_for(&manager, topic, fallback), "cooled");
        assert_eq!(role_for(&manager, topic, roster), "eager");
        let roles = plane_roles(&manager, topic, &full_plane);
        assert_eq!(
            roles.iter().filter(|(_, role)| role == "eager").count(),
            2,
            "healthy peers fill the eager degree when every relay is cooled: {roles:?}"
        );
    }

    #[tokio::test]
    async fn issue2456_group_topic_cooling_roster_primary_keeps_healthy_roster_peer() {
        let bystander = [1; 32];
        let bystanders = [bystander, [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]];
        let primary = [7; 32];
        let fallback = [8; 32];
        let healthy_roster = [9; 32];
        let mut initial_plane = bystanders.to_vec();
        initial_plane.extend([primary, healthy_roster]);
        let oracle = Arc::new(TestHealthOracle::default());
        let manager = membership_manager_with_pinned(
            2,
            &[primary, fallback],
            initial_plane.iter().copied().map(PeerId::new).collect(),
            Arc::clone(&oracle),
        )
        .await;
        let identity = group_identity_for_test(&manager);
        let primary_member = AgentId([0x37; 32]);
        let healthy_member = AgentId([0x39; 32]);
        authorize_group_peer_for_test(&identity.bindings, primary_member, MachineId(primary)).await;
        authorize_group_peer_for_test(
            &identity.bindings,
            healthy_member,
            MachineId(healthy_roster),
        )
        .await;

        let local = manager.transport.local_peer_id();
        let group_id = "ad".repeat(32);
        let (name, topic) = (0u32..1024)
            .find_map(|suffix| {
                let name = format!("x0x/group/{group_id}/kv/{suffix:064x}");
                let topic = TopicId::from_entity(name.as_bytes());
                let rank = |peer: [u8; 32]| {
                    let mut hasher = blake3::Hasher::new();
                    hasher.update(topic.as_bytes());
                    hasher.update(local.as_bytes());
                    hasher.update(&peer);
                    *hasher.finalize().as_bytes()
                };
                (rank(primary) < rank(healthy_roster)).then_some((name, topic))
            })
            .expect("topic where primary ranks ahead of healthy_roster");
        manager
            .replace_group_rosters(vec![(
                group_id,
                String::new(),
                vec![primary_member, healthy_member],
            )])
            .await;

        tokio::time::pause();
        let _sub = manager.subscribe(name.clone()).await;
        manager.refresh_topic_peers().await;
        let connected = manager.transport.connected_peer_ids().await;
        assert_eq!(
            manager.preferred_roster_peers(topic, &connected).await,
            vec![PeerId::new(primary), PeerId::new(healthy_roster)],
            "primary must rank ahead of healthy_roster in the group roster"
        );
        assert_eq!(role_for(&manager, topic, primary), "eager");
        assert_eq!(role_for(&manager, topic, healthy_roster), "eager");

        cool_peer_via_publish_timeouts(&manager, &oracle, &name, topic, primary).await;
        let delivery = slice1_signed_frame(
            MessageKind::Eager,
            topic,
            remote_signed_inner(&name, Bytes::from_static(b"bystander-delivery")),
            [0xab; 32],
        );
        manager
            .handle_incoming(PeerId::new(bystander), None, delivery)
            .await;
        manager.refresh_topic_peers().await;
        assert_eq!(role_for(&manager, topic, healthy_roster), "eager");
        assert_eq!(role_for(&manager, topic, bystander), "eager");

        let mut full_plane = initial_plane;
        full_plane.push(fallback);
        set_plane(&manager, full_plane.clone());
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        manager.refresh_topic_peers().await;

        let bystander_score = score_for(&manager, topic, bystander);
        let roster_score = score_for(&manager, topic, healthy_roster);
        let fallback_score = score_for(&manager, topic, fallback);
        assert!(
            bystander_score > roster_score && bystander_score > fallback_score,
            "bystander must hold the highest score: bystander={bystander_score} roster={roster_score} fallback={fallback_score}"
        );

        let assert_seated = |stage: &str| {
            let roles = plane_roles(&manager, topic, &full_plane);
            assert_eq!(role_for(&manager, topic, primary), "cooled", "{stage}");
            let eager: HashSet<[u8; 32]> = roles
                .iter()
                .filter(|(_, role)| role == "eager")
                .map(|(peer, _)| *peer)
                .collect();
            assert_eq!(
                eager,
                HashSet::from([fallback, healthy_roster]),
                "{stage}: {roles:?}"
            );
        };
        assert_seated("after fallback with primary ranked first in the roster");

        let before = manager.stage_stats().message_kinds;
        manager.refresh_topic_peers().await;
        manager.refresh_topic_peers().await;
        assert_seated("after repeated refreshes");
        let after = manager.stage_stats().message_kinds;
        assert_eq!(after.prune, before.prune, "repeated refresh must not prune");
        assert_eq!(after.graft, before.graft, "repeated refresh must not graft");
    }

    #[tokio::test]
    async fn issue2456_cooling_dm_inbox_owner_falls_back_to_healthy_relay() {
        let bystanders = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32], [6; 32]];
        let owner = [0x10; 32];
        let relay = [0x11; 32];
        let mut initial_plane = bystanders.to_vec();
        initial_plane.push(owner);
        let oracle = Arc::new(TestHealthOracle::default());

        let manager = membership_manager_with_pinned(
            2,
            &[relay],
            initial_plane.iter().copied().map(PeerId::new).collect(),
            Arc::clone(&oracle),
        )
        .await;
        tokio::time::pause();

        let topic_name = "x0x/dm/v1/inbox/2456-owner-cooling-fallback";
        let topic = TopicId::new([0x57; 32]);
        manager.note_dm_inbox_owner(topic, MachineId(owner));
        manager
            .publish_topic_id(topic_name.into(), topic, Bytes::from("initial-direct"))
            .await
            .expect("initial publish");
        assert_eq!(role_for(&manager, topic, owner), "eager");

        cool_peer_via_publish_timeouts(&manager, &oracle, topic_name, topic, owner).await;
        manager
            .publish_topic_id(topic_name.into(), topic, Bytes::from("fill-bystanders"))
            .await
            .expect("refill bystanders");

        let mut full_plane = initial_plane;
        full_plane.push(relay);
        set_plane(&manager, full_plane);
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;

        recorded_eager(&manager);
        manager
            .publish_topic_id(topic_name.into(), topic, Bytes::from("after-owner-cooled"))
            .await
            .expect("publish after owner cooled");
        assert_eq!(
            role_for(&manager, topic, owner),
            "cooled",
            "cooling state on the inbox owner must stay intact"
        );
        assert_eq!(
            role_for(&manager, topic, relay),
            "eager",
            "when a connected DM inbox owner cools, a healthy Full/bootstrap relay must take the preferred eager slot"
        );
        let sent: Vec<[u8; 32]> = recorded_eager(&manager)
            .into_iter()
            .map(|(peer, _)| *peer.as_bytes())
            .collect();
        assert!(
            sent.contains(&relay),
            "DM publish must reach the relay via EAGER when the owner is cooled: sent={sent:?}"
        );
    }

    // -----------------------------------------------------------------------
    // ADR-014 RejectV1 modern-only outer signature policy
    // -----------------------------------------------------------------------

    fn outer_signing_key() -> saorsa_gossip_identity::MlDsaKeyPair {
        saorsa_gossip_identity::MlDsaKeyPair::generate().expect("ml-dsa key")
    }

    fn signed_outer_frame(
        signing_key: &saorsa_gossip_identity::MlDsaKeyPair,
        topic: TopicId,
        payload: Bytes,
        version_v2: bool,
    ) -> Bytes {
        signed_outer_frame_with_id(signing_key, topic, payload, version_v2, [7u8; 32])
    }

    fn signed_outer_frame_with_id(
        signing_key: &saorsa_gossip_identity::MlDsaKeyPair,
        topic: TopicId,
        payload: Bytes,
        version_v2: bool,
        msg_id: [u8; 32],
    ) -> Bytes {
        let mut header = MessageHeader {
            version: 1,
            payload_hash: None,
            topic,
            msg_id,
            kind: MessageKind::Eager,
            hop: 0,
            ttl: 10,
            created_at_secs: None,
        };
        if version_v2 {
            header.seal_payload_hash(Some(payload.as_ref()));
        }
        let header_bytes = postcard::to_stdvec(&header).expect("header serialize");
        let signature = signing_key.sign(&header_bytes).expect("sign header");
        let msg = saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(payload),
            signature,
            public_key: signing_key.public_key().to_vec(),
        };
        postcard::to_stdvec(&msg)
            .expect("gossip frame serialize")
            .into()
    }

    #[tokio::test]
    async fn adr014_constructors_install_reject_v1() {
        let node = test_node().await;
        let plain =
            PubSubManager::new(Arc::clone(&node), test_support::signing_context()).expect("new");
        assert_eq!(plain.outer_signature_policy(), "reject_v1");
        assert_eq!(plain.outer_v1_receipts(), 0);

        let with_oracle = PubSubManager::new_with_oracle(
            Arc::clone(&node),
            test_support::signing_context(),
            None,
        )
        .expect("new_with_oracle");
        assert_eq!(with_oracle.outer_signature_policy(), "reject_v1");

        let leaf = PubSubManager::new_with_participation(
            Arc::clone(&node),
            test_support::signing_context(),
            None,
            ParticipationMode::Leaf,
            "default_leaf",
        )
        .expect("leaf");
        assert_eq!(leaf.outer_signature_policy(), "reject_v1");

        let full = PubSubManager::new_with_participation(
            node,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("full");
        assert_eq!(full.outer_signature_policy(), "reject_v1");
    }

    #[tokio::test]
    async fn adr014_valid_outer_v1_eager_is_rejected_and_receipted() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        let topic = "adr014-v1-reject";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = manager.subscribe(topic.to_string()).await;
        // #1114: a signed inner payload, so only the outer RejectV1 policy can
        // be what refuses this frame.
        let inner = remote_signed_inner(topic, Bytes::from("v1-era-payload"));
        let frame = signed_outer_frame(&outer_signing_key(), topic_id, inner, false);
        assert_eq!(manager.outer_v1_receipts(), 0);

        manager
            .handle_incoming(PeerId::new([9; 32]), None, frame)
            .await;

        assert_eq!(
            manager.outer_v1_receipts(),
            1,
            "valid outer V1 must increment the sunset receipt counter"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(150), sub.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "RejectV1 must not deliver a valid outer V1 frame to subscribers"
        );

        // Positive control: the same shape in an outer V2 frame is delivered.
        let control = signed_outer_frame_with_id(
            &outer_signing_key(),
            topic_id,
            remote_signed_inner(topic, Bytes::from("v2-era-payload")),
            true,
            [0x31; 32],
        );
        manager
            .handle_incoming(PeerId::new([0x19; 32]), None, control)
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("outer V2 control must be delivered")
            .expect("subscription open");
        assert_eq!(delivered.payload, Bytes::from("v2-era-payload"));
    }

    #[tokio::test]
    async fn adr014_outer_v2_positive_and_tampered_negative() {
        let node = test_node().await;
        let manager = PubSubManager::new(node, test_support::signing_context()).expect("manager");
        let topic = "adr014-v2-ok";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = manager.subscribe(topic.to_string()).await;
        let signing_key = outer_signing_key();
        let inner = remote_signed_inner(topic, Bytes::from("v2-payload"));
        let good = signed_outer_frame(&signing_key, topic_id, inner.clone(), true);

        manager
            .handle_incoming(PeerId::new([3; 32]), None, good)
            .await;

        let delivered = tokio::time::timeout(std::time::Duration::from_millis(500), sub.recv())
            .await
            .expect("timeout waiting for V2 delivery")
            .expect("subscriber closed");
        assert_eq!(delivered.payload, Bytes::from("v2-payload"));
        assert_eq!(
            manager.outer_v1_receipts(),
            0,
            "outer V2 must not count as a v1 receipt"
        );

        // Tamper: second valid signed inner envelope (#1114: unsigned would be
        // dropped by the inner guard anyway); sealed hash still over original
        // inner so mismatch is specifically outer hash check.
        let inner_alt = remote_signed_inner(topic, Bytes::from("v2-payload-alt"));
        let mut bad_header = MessageHeader {
            version: 1,
            payload_hash: None,
            topic: topic_id,
            msg_id: [8u8; 32],
            kind: MessageKind::Eager,
            hop: 0,
            ttl: 10,
            created_at_secs: None,
        };
        bad_header.seal_payload_hash(Some(inner.as_ref()));
        let header_bytes = postcard::to_stdvec(&bad_header).expect("header");
        let signature = signing_key.sign(&header_bytes).expect("sign");
        let tampered = saorsa_gossip_pubsub::GossipMessage {
            header: bad_header,
            payload: Some(inner_alt),
            signature,
            public_key: signing_key.public_key().to_vec(),
        };
        let tampered_bytes: Bytes = postcard::to_stdvec(&tampered)
            .expect("serialize tampered")
            .into();
        manager
            .handle_incoming(PeerId::new([4; 32]), None, tampered_bytes)
            .await;
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(150), sub.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "payload-hash mismatch must not deliver"
        );
    }

    #[tokio::test]
    async fn signed_publish_emits_verified_inner_v2_and_outer_v2() {
        let node = test_node().await;
        let kp = AgentKeypair::generate().expect("agent key");
        let ctx = Arc::new(SigningContext::from_keypair(&kp));
        let manager = PubSubManager::new(Arc::clone(&node), ctx).expect("manager");
        // #774: every publish re-applies the connected plane as topic
        // membership, so the eager peer must be on the (recorded) plane —
        // a seeded but unconnected peer is correctly removed.
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![PeerId::new([42; 32])],
            sends: Vec::new(),
        });
        let topic = "adr014-publish-v2";
        let _sub = manager.subscribe(topic.to_string()).await;

        manager
            .publish_with_fanout(topic.to_string(), Bytes::from("signed-modern"))
            .await
            .expect("publish");

        let msg = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some((_, msg)) = recorded_eager(&manager).into_iter().next() {
                    return msg;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("publish must hand at least one EAGER frame to the recording transport");
        assert_eq!(msg.header.version, 2, "modern publish must seal outer V2");
        let payload = msg.payload.as_ref().expect("eager payload");
        let expected = blake3::hash(payload.as_ref());
        let sealed = msg.header.payload_hash.expect("V2 payload_hash");
        assert_eq!(&sealed[..], expected.as_bytes());
        assert_eq!(
            payload[0], VERSION_V2,
            "#1225: network publishes never emit inner V1"
        );
        let decoded = decode_v2(payload).expect("signed inner V2");
        assert!(decoded.verified);
        assert_eq!(decoded.sender, Some(kp.agent_id()));
        assert_eq!(decoded.topic, topic);
        assert_eq!(decoded.payload, Bytes::from("signed-modern"));
    }

    /// #1170: `handle_incoming` counts bus dispatch from the header it already
    /// inspects. It does not sample `stage_stats` for verify time.
    #[tokio::test]
    async fn issue1170_handle_incoming_counts_inspected_kind_as_dispatched() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic = "issue1170-verify-wire";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let _sub = manager.subscribe(topic.to_string()).await;
        // Lifetime totals ignore a rolling-window rotation between the two
        // reads. A window snapshot can reset under plain `cargo test`.
        let counters = crate::gossip::per_kind::per_kind_counters();
        let before = counters.lifetime_bus_dispatched(MessageKind::Eager);

        let inner = remote_signed_inner(topic, Bytes::from("verify-wire"));
        let frame = signed_outer_frame(&outer_signing_key(), topic_id, inner, true);
        manager
            .handle_incoming(PeerId::new([0x17; 32]), None, frame)
            .await;

        let after = counters.lifetime_bus_dispatched(MessageKind::Eager);
        assert!(
            after > before,
            "inspected Eager frame must count as bus_dispatched: before={before} after={after}"
        );
    }

    /// #1170: local publish/deliver paths record Eager-only published/delivered.
    #[tokio::test]
    async fn issue1170_publish_and_forward_wire_eager_delivered_published() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic = "issue1170-forward-wire".to_string();
        let mut sub = manager.subscribe(topic.clone()).await;
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![PeerId::new([0x42; 32])],
            sends: Vec::new(),
        });

        // Lifetime totals ignore a rolling-window rotation between the two
        // reads. A window snapshot can reset under plain `cargo test`.
        let counters = crate::gossip::per_kind::per_kind_counters();
        let pub_before = counters.lifetime_published(MessageKind::Eager);
        let del_before = counters.lifetime_delivered(MessageKind::Eager);

        manager
            .publish(topic.clone(), Bytes::from("forward-wire"))
            .await
            .expect("publish");
        let _ = tokio::time::timeout(Duration::from_millis(500), sub.recv())
            .await
            .expect("local delivery timeout")
            .expect("subscriber closed");

        let pub_after = counters.lifetime_published(MessageKind::Eager);
        let del_after = counters.lifetime_delivered(MessageKind::Eager);
        assert!(
            pub_after > pub_before,
            "publish path must record Eager published: before={pub_before} after={pub_after}"
        );
        assert!(
            del_after > del_before,
            "forward/deliver path must record Eager delivered: before={del_before} after={del_after}"
        );
    }

    /// #1170: a `local:` hand-off stays on this daemon and is not an Eager
    /// PlumTree delivery.
    #[tokio::test]
    async fn issue1170_local_handoff_is_not_an_eager_delivery() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic = "local:issue1170-not-eager".to_string();
        let mut sub = manager.subscribe(topic.clone()).await;
        let counters = crate::gossip::per_kind::per_kind_counters();
        let delivered_before = counters.lifetime_delivered(MessageKind::Eager);
        let published_before = counters.lifetime_published(MessageKind::Eager);

        manager
            .publish(topic, Bytes::from("local-only"))
            .await
            .expect("local publish");
        let message = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("local delivery")
            .expect("subscriber closed");
        assert_eq!(message.payload, Bytes::from("local-only"));

        assert_eq!(
            counters.lifetime_delivered(MessageKind::Eager),
            delivered_before,
            "local: hand-off must not count as Eager delivered"
        );
        assert_eq!(
            counters.lifetime_published(MessageKind::Eager),
            published_before,
            "local: hand-off must not count as Eager published"
        );
    }

    /// A broken signer must refuse every network entrypoint before PlumTree.
    /// This protects against reintroducing an unsigned error fallback (#1225).
    #[tokio::test]
    async fn signing_failure_never_emits_or_delivers_unsigned_fallback() {
        let mut signing = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
        signing.secret_key_bytes.clear();
        let manager = PubSubManager::new(test_node().await, Arc::new(signing)).expect("manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![PeerId::new([42; 32])],
            sends: Vec::new(),
        });
        let topic = "issue1225-broken-signer".to_string();
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = manager.subscribe(topic.clone()).await;
        drain_sends(&manager);
        let payload = Bytes::from_static(b"must-not-escape");
        let failures = [
            manager.publish(topic.clone(), payload.clone()).await,
            manager
                .publish_with_fanout(topic.clone(), payload.clone())
                .await
                .map(|_| ()),
            manager
                .publish_and_get_envelope(topic.clone(), payload.clone())
                .await
                .map(|_| ()),
            manager
                .publish_topic_id(topic.clone(), topic_id, payload.clone())
                .await,
            manager
                .publish_topic_id_with_envelope(topic.clone(), topic_id, payload.clone())
                .await
                .map(|_| ()),
            manager
                .publish_signed_kv_v3(topic, payload)
                .await
                .map(|_| ()),
        ];
        for result in failures {
            assert!(matches!(result, Err(NetworkError::SerializationError(_))));
        }
        assert_eq!(manager.stats().publish_failed, 6);
        assert_eq!(manager.stats().publish_total, 0);
        assert_eq!(manager.stats().incoming_total, 0);
        assert!(drain_sends(&manager).is_empty());
        assert!(tokio::time::timeout(Duration::from_millis(50), sub.recv())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn required_signer_keeps_local_topics_off_wire() {
        let signing = test_signing();
        let manager = PubSubManager::new(test_node().await, Arc::clone(&signing)).expect("manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![PeerId::new([42; 32])],
            sends: Vec::new(),
        });
        let topic = "local:issue1225".to_string();
        let mut sub = manager.subscribe(topic.clone()).await;
        let envelope = manager
            .publish_and_get_envelope(topic, Bytes::from_static(b"local"))
            .await
            .expect("local publish");
        assert!(envelope.is_none());
        let message = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("local delivery")
            .expect("message");
        assert_eq!(message.sender, Some(signing.agent_id));
        assert_eq!(message.payload, Bytes::from_static(b"local"));
        assert!(message.verified);
        assert!(message.raw_envelope.is_none());
        assert!(drain_sends(&manager).is_empty());
    }

    #[tokio::test]
    async fn adr014_leaf_and_full_refuse_v1_without_grant_api() {
        // PubSubManager exposes no grant/register/AcceptV1 restore path; both
        // participation modes keep the fixed RejectV1 receive policy.
        for (mode, reason) in [
            (ParticipationMode::Leaf, "default_leaf"),
            (ParticipationMode::Full, "operator_relay"),
        ] {
            let node = test_node().await;
            let manager = PubSubManager::new_with_participation(
                node,
                test_support::signing_context(),
                None,
                mode,
                reason,
            )
            .expect("manager");
            assert_eq!(manager.outer_signature_policy(), "reject_v1");
            let topic = format!("adr014-refuse-{reason}");
            let topic_id = TopicId::from_entity(topic.as_bytes());
            let mut sub = manager.subscribe(topic.clone()).await;
            // #1114: signed inner, so the refusal below is RejectV1's alone.
            let inner = remote_signed_inner(&topic, Bytes::from("still-v1"));
            let frame = signed_outer_frame(&outer_signing_key(), topic_id, inner, false);
            manager
                .handle_incoming(PeerId::new([5; 32]), None, frame)
                .await;
            assert_eq!(manager.outer_v1_receipts(), 1);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(150), sub.recv())
                    .await
                    .ok()
                    .flatten()
                    .is_none(),
                "{reason} must refuse valid outer V1"
            );
            // Positive control: the same shape in an outer V2 frame is delivered.
            let control = signed_outer_frame_with_id(
                &outer_signing_key(),
                topic_id,
                remote_signed_inner(&topic, Bytes::from("modern")),
                true,
                [0x32; 32],
            );
            manager
                .handle_incoming(PeerId::new([0x15; 32]), None, control)
                .await;
            let delivered = tokio::time::timeout(Duration::from_secs(2), sub.recv())
                .await
                .expect("outer V2 control must be delivered")
                .expect("subscription open");
            assert_eq!(delivered.payload, Bytes::from("modern"), "{reason}");
        }
    }

    /// #2456: a relay sees only the topic id of another agent's DM inbox, so
    /// the Critical class has to come from the frame it relays.
    #[tokio::test]
    async fn issue2456_relay_classifies_pass_through_dm_inbox_as_critical() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_signing(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("relay manager");
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![PeerId::new([0x27; 32])],
            sends: Vec::new(),
        });
        let from = PeerId::new([0x26; 32]);
        let outer_key = outer_signing_key();
        let recipient = AgentId([0x56; 32]);
        let inbox_id = crate::dm::dm_inbox_topic(&recipient);
        let inbox = crate::dm_inbox::DmInboxService::inbox_topic_name(&recipient);
        let app = "issue2456-app-topic";
        let app_id = TopicId::from_entity(app.as_bytes());
        assert_eq!(manager.topic_priority_for(&inbox_id), TopicPriority::Normal);

        for (topic_id, topic, msg_id) in [
            (inbox_id, inbox.as_str(), [0x71; 32]),
            (app_id, app, [0x72; 32]),
        ] {
            manager
                .handle_incoming(
                    from,
                    None,
                    signed_outer_frame_with_id(
                        &outer_key,
                        topic_id,
                        remote_signed_inner(topic, Bytes::from("relayed")),
                        true,
                        msg_id,
                    ),
                )
                .await;
        }

        assert_eq!(manager.stage_stats().validator.lazy_forward, 2);
        assert_eq!(
            manager.topic_priority_for(&inbox_id),
            TopicPriority::Critical,
            "the relayed DM inbox must leave the sampled Normal lazy path"
        );
        assert_eq!(manager.topic_priority_for(&app_id), TopicPriority::Normal);
        assert_eq!(
            manager.relay_fanout_diagnostics()["relayed_dm_inbox_critical_topics"],
            1
        );
    }

    /// #1226: refuse an unsigned inner envelope before either eager forwarding
    /// or lazy advertisement. A later IWANT must not retrieve the rejected ID.
    /// Signed V2/V3 controls prove the same subscribed/unsubscribed paths work.
    #[tokio::test]
    async fn issue1226_unsigned_inner_v1_is_not_forwarded_or_served() {
        // Match SG's existing anti-entropy wire enum. A digest may contain
        // retained dedupe IDs; it must never cause refused bytes to be served.
        #[derive(Debug, serde::Serialize, serde::Deserialize)]
        enum AntiEntropyPayload {
            Digest { msg_ids: Vec<[u8; 32]> },
            Response { missing_ids: Vec<[u8; 32]> },
        }

        for consumed in [false, true] {
            let manager = PubSubManager::new_with_participation(
                test_node().await,
                test_signing(),
                None,
                ParticipationMode::Full,
                "operator_relay",
            )
            .expect("relay manager");
            let topic = "issue1226-inner-v1";
            let topic_id = TopicId::from_entity(topic.as_bytes());
            let from = PeerId::new([0x26; 32]);
            let recipient = PeerId::new([0x27; 32]);
            *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
                peers: vec![recipient],
                sends: Vec::new(),
            });
            let mut sub = if consumed {
                Some(manager.subscribe(topic.to_string()).await)
            } else {
                None
            };
            manager
                .set_topic_peers_for_test(topic_id, vec![recipient])
                .await;
            let outer_key = outer_signing_key();
            let rejected_id = [0x61; 32];
            let rewrapped_id = [0x64; 32];
            let unsigned = encode_v1(topic, &Bytes::from("unsigned-v1")).expect("inner V1");
            let rejected = signed_outer_frame_with_id(
                &outer_key,
                topic_id,
                unsigned.clone(),
                true,
                rejected_id,
            );
            manager.handle_incoming(from, None, rejected.clone()).await;
            // A duplicate is suppressed by sg's cache, not counted twice.
            manager.handle_incoming(from, None, rejected).await;
            // A new outer ID with identical rejected bytes must not bypass the
            // validator via SG's payload replay cache (saorsa-gossip #116).
            manager
                .handle_incoming(
                    from,
                    None,
                    signed_outer_frame_with_id(&outer_key, topic_id, unsigned, true, rewrapped_id),
                )
                .await;
            // Payload replays preserve refusal without rerunning the validator.
            assert_eq!(manager.stage_stats().validator.dropped, 1);
            assert_eq!(
                manager.relay_fanout_diagnostics()["unsigned_inner_v1_dropped"],
                1
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(kind_meter(&manager, "eager"), (0, 0));
            assert_eq!(kind_meter(&manager, "ihave"), (0, 0));
            // SG's jittered anti-entropy timer can fire during this wait.
            // The cache retains refused IDs for dedupe, so an ID-only digest
            // is permitted. Reject every other frame, including EAGER/IHAVE.
            for (peer, bytes) in drain_sends(&manager) {
                let frame: saorsa_gossip_pubsub::GossipMessage =
                    postcard::from_bytes(&bytes).expect("recorded frame");
                assert_eq!(peer, recipient);
                assert_eq!(frame.header.topic, topic_id);
                assert_eq!(frame.header.kind, MessageKind::AntiEntropy);
                let digest: AntiEntropyPayload =
                    postcard::from_bytes(frame.payload.as_ref().expect("digest payload"))
                        .expect("anti-entropy payload");
                let AntiEntropyPayload::Digest { msg_ids } = digest else {
                    panic!("unexpected anti-entropy response");
                };
                assert!(!msg_ids.is_empty());
                assert!(msg_ids
                    .iter()
                    .all(|id| *id == rejected_id || *id == rewrapped_id));
            }

            let empty_digest = slice1_signed_frame(
                MessageKind::AntiEntropy,
                topic_id,
                postcard::to_stdvec(&AntiEntropyPayload::Digest { msg_ids: vec![] })
                    .unwrap()
                    .into(),
                [0; 32],
            );
            // An empty remote digest asks us to serve everything it lacks.
            // Both refused IDs must remain unservable on this repair path.
            manager
                .handle_incoming(recipient, None, empty_digest.clone())
                .await;
            assert_eq!(eager_outbound_attempt_msgs(&manager), 0);

            let rejected_request = slice1_signed_frame(
                MessageKind::IWant,
                topic_id,
                postcard::to_stdvec(&vec![rejected_id, rewrapped_id])
                    .unwrap()
                    .into(),
                [0; 32],
            );
            manager
                .handle_incoming(recipient, None, rejected_request)
                .await;
            assert_eq!(eager_outbound_attempt_msgs(&manager), 0);

            let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
            for (version, id) in [
                (SignedVersion::V2, [0x62; 32]),
                (SignedVersion::V3, [0x63; 32]),
            ] {
                let payload = Bytes::from("signed-control");
                let signed_bytes = version
                    .signing_payload(author.agent_id.as_bytes(), topic.as_bytes(), &payload)
                    .expect("signing payload");
                let signature = author.sign(&signed_bytes).expect("inner signature");
                let inner = encode_signed(
                    version,
                    &author.agent_id,
                    &author.public_key_bytes,
                    &signature,
                    topic,
                    &payload,
                )
                .expect("signed inner");
                let before = eager_outbound_attempt_msgs(&manager);
                manager
                    .handle_incoming(
                        from,
                        None,
                        signed_outer_frame_with_id(&outer_key, topic_id, inner.clone(), true, id),
                    )
                    .await;
                if !consumed {
                    assert_eq!(eager_outbound_attempt_msgs(&manager), before);
                    // Wait for the real IHAVE flush, then request the announced ID.
                    tokio::time::timeout(Duration::from_secs(2), async {
                        loop {
                            let announced = drain_sends(&manager).iter().any(|(_, bytes)| {
                                let frame: saorsa_gossip_pubsub::GossipMessage =
                                    postcard::from_bytes(bytes).expect("recorded frame");
                                frame.header.kind == MessageKind::IHave
                                    && frame.payload.as_ref().is_some_and(|body| {
                                        postcard::from_bytes::<Vec<[u8; 32]>>(body)
                                            .expect("IHAVE IDs")
                                            .contains(&id)
                                    })
                            });
                            if announced {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .expect("signed control must be advertised");
                    let request = slice1_signed_frame(
                        MessageKind::IWant,
                        topic_id,
                        postcard::to_stdvec(&vec![id]).unwrap().into(),
                        [0; 32],
                    );
                    manager.handle_incoming(recipient, None, request).await;
                }
                let attempts = (eager_outbound_attempt_msgs(&manager) - before) as usize;
                assert_eq!(attempts, 1, "signed control must be forwarded or served");
                let sent = await_eager_settled_for_msg(&manager, id, attempts).await;
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].0, recipient);
                assert_eq!(sent[0].1.payload.as_ref(), Some(&inner));
                drain_sends(&manager);
                if let Some(sub) = sub.as_mut() {
                    let delivered = tokio::time::timeout(Duration::from_secs(2), sub.recv())
                        .await
                        .expect("signed control delivered")
                        .expect("subscription open");
                    assert_eq!(delivered.payload, payload);
                    assert_eq!(delivered.sender, Some(author.agent_id));
                    assert!(delivered.verified);
                }
            }
            // Positive anti-entropy control: both signed versions are still
            // served, while the two refused IDs remain excluded.
            let before = eager_outbound_attempt_msgs(&manager);
            manager.handle_incoming(recipient, None, empty_digest).await;
            assert_eq!(eager_outbound_attempt_msgs(&manager) - before, 2);
            for id in [[0x62; 32], [0x63; 32]] {
                let sent = await_eager_settled_for_msg(&manager, id, 1).await;
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].0, recipient);
            }
            assert_eq!(
                manager.relay_fanout_diagnostics()["unsigned_inner_v1_dropped"],
                1
            );
        }
    }

    // -----------------------------------------------------------------------
    // #1114 (charter I3): unsigned inner V1 never reaches a subscriber
    // -----------------------------------------------------------------------

    /// WHY (#1114): sg's RejectV1 guards only the OUTER PlumTree frame. A peer
    /// with a valid machine key can wrap an unsigned inner V1 payload in a
    /// valid outer V2 frame; it decoded with `sender = None`, so the inner
    /// signature, RevocationSet and Blocked checks were all skipped and the
    /// payload reached the SDK `Subscription` (and from it SSE/WS). The
    /// signed V2 frame sent right after it is the positive control: the same
    /// path still delivers, so the FIRST delivered message must be the
    /// signed one, and nothing else may follow.
    #[tokio::test]
    async fn issue1114_signed_outer_frame_with_unsigned_inner_v1_is_not_delivered() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic = "issue1114-inner-v1";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = manager.subscribe(topic.to_string()).await;
        let outer_key = outer_signing_key();
        let from = PeerId::new([0x14; 32]);

        let unsigned = encode_v1(topic, &Bytes::from("unsigned-v1")).expect("inner v1");
        manager
            .handle_incoming(
                from,
                None,
                signed_outer_frame_with_id(&outer_key, topic_id, unsigned, true, [0x11; 32]),
            )
            .await;

        let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
        let signed = signed_inner_v2(&author, topic, &Bytes::from("signed-v2"));
        manager
            .handle_incoming(
                from,
                None,
                signed_outer_frame_with_id(&outer_key, topic_id, signed, true, [0x12; 32]),
            )
            .await;

        let first = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("the signed control frame must be delivered")
            .expect("subscription open");
        assert_eq!(
            first.payload,
            Bytes::from("signed-v2"),
            "#1114: an unsigned inner V1 payload must never reach a subscriber"
        );
        assert_eq!(first.sender, Some(author.agent_id));
        assert!(first.verified);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), sub.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "#1114: nothing after the signed control may be delivered"
        );
    }

    /// WHY (#1114): a revoked or Blocked agent must not get through by
    /// downgrading to unsigned V1. Its signed V2 is dropped by the
    /// RevocationSet and ContactStore checks, but both checks key off
    /// `sender`, which V1 does not carry — so the same topic and payload
    /// re-sent as V1 skipped them. Unsigned is never deliverable, with or
    /// without identity stores attached.
    #[tokio::test]
    async fn issue1114_revoked_or_blocked_sender_cannot_downgrade_to_unsigned_v1() {
        let topic = "issue1114-downgrade";
        let payload = Bytes::from("from-a-closed-identity");

        let revoked = AgentKeypair::generate().expect("keygen");
        let revoked_ctx = SigningContext::from_keypair(&revoked);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(revoked_ctx.agent_id),
            revoked.public_key(),
            revoked.secret_key(),
            now,
            None,
        )
        .expect("sign revocation");
        let mut set = crate::revocation::RevocationSet::new();
        set.verify_and_insert(record, None)
            .expect("self-revocation verifies without a cert");
        let rev_set = Arc::new(RwLock::new(set));

        let dir = tempfile::tempdir().expect("tempdir");
        let blocked_ctx = SigningContext::from_keypair(&AgentKeypair::generate().expect("keygen"));
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        store.set_trust(&blocked_ctx.agent_id, TrustLevel::Blocked);
        let contacts = Arc::new(RwLock::new(store));

        // Controls: each closed identity's signed V2 is already dropped.
        assert!(
            decode_for_delivery(
                signed_inner_v2(&revoked_ctx, topic, &payload),
                Some(&contacts),
                Some(&rev_set),
            )
            .await
            .into_message()
            .is_none(),
            "control: a revoked sender's signed V2 is dropped"
        );
        assert!(
            decode_for_delivery(
                signed_inner_v2(&blocked_ctx, topic, &payload),
                Some(&contacts),
                Some(&rev_set),
            )
            .await
            .into_message()
            .is_none(),
            "control: a Blocked sender's signed V2 is dropped"
        );

        // The downgrade: the same topic and payload as unsigned V1.
        let unsigned = encode_v1(topic, &payload).expect("inner v1");
        assert!(
            decode_for_delivery(unsigned.clone(), Some(&contacts), Some(&rev_set))
                .await
                .into_message()
                .is_none(),
            "#1114: unsigned V1 must not bypass the RevocationSet and Blocked checks"
        );
        assert!(
            decode_for_delivery(unsigned, None, None)
                .await
                .into_message()
                .is_none(),
            "#1114: unsigned V1 is never deliverable, even with no identity stores"
        );
    }

    /// WHY (#1230): the subscriber task used to copy the contact store and
    /// the revocation set when `subscribe` returned. Both handles are empty
    /// until the daemon calls `set_contacts` / `set_revocation_set`, so a
    /// subscription opened first kept `None` for its whole life and delivered
    /// a later revoked or Blocked sender. Delivery must read the live
    /// handles. The clean sender is the control: the same subscription still
    /// delivers a sender who is in neither store.
    #[tokio::test]
    async fn issue1230_subscribe_before_stores_drops_revoked_and_blocked() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic = "issue1230-late-stores";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = manager.subscribe(topic.to_string()).await;

        let revoked_kp = AgentKeypair::generate().expect("revoked key");
        let revoked_ctx = SigningContext::from_keypair(&revoked_kp);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(revoked_ctx.agent_id),
            revoked_kp.public_key(),
            revoked_kp.secret_key(),
            now,
            None,
        )
        .expect("sign revocation");
        let mut set = crate::revocation::RevocationSet::new();
        set.verify_and_insert(record, None)
            .expect("self-revocation verifies without a cert");
        manager.set_revocation_set(Arc::new(RwLock::new(set)));

        let blocked_ctx = SigningContext::from_keypair(&AgentKeypair::generate().expect("blocked"));
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = ContactStore::new(dir.path().join("contacts.json"));
        store.set_trust(&blocked_ctx.agent_id, TrustLevel::Blocked);
        manager.set_contacts(Arc::new(RwLock::new(store)));

        let clean_ctx = SigningContext::from_keypair(&AgentKeypair::generate().expect("clean"));
        let outer_key = outer_signing_key();
        let from = PeerId::new([0x30; 32]);
        let closed = [
            (&revoked_ctx, Bytes::from("from-revoked"), [0x31; 32]),
            (&blocked_ctx, Bytes::from("from-blocked"), [0x32; 32]),
        ];
        for (ctx, payload, msg_id) in closed {
            let inner = signed_inner_v2(ctx, topic, &payload);
            manager
                .handle_incoming(
                    from,
                    None,
                    signed_outer_frame_with_id(&outer_key, topic_id, inner, true, msg_id),
                )
                .await;
        }
        let clean_payload = Bytes::from("from-clean");
        manager
            .handle_incoming(
                from,
                None,
                signed_outer_frame_with_id(
                    &outer_key,
                    topic_id,
                    signed_inner_v2(&clean_ctx, topic, &clean_payload),
                    true,
                    [0x33; 32],
                ),
            )
            .await;

        let delivered = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("the clean sender must still be delivered")
            .expect("subscription open");
        assert_eq!(
            delivered.payload, clean_payload,
            "#1230: a subscription opened before the stores are attached must drop revoked and Blocked senders"
        );
        assert_eq!(delivered.sender, Some(clean_ctx.agent_id));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), sub.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "#1230: nothing after the clean sender may be delivered"
        );
    }

    /// WHY (#1230): `AgentBuilder::build` attaches the agent's contact store
    /// and passes the revocation set to `set_group_identity_context`. The
    /// test never calls `Agent::set_contacts`. A subscription on that bare
    /// agent must deliver an author, drop that author after a revocation
    /// lands, drop a sender marked `Blocked` on `agent.contacts()`, count
    /// both refusals, and still deliver a clean author.
    #[tokio::test]
    async fn issue1230_bare_agent_drops_revoked_author_without_set_contacts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agent = crate::Agent::builder()
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            .with_agent_cert_path(dir.path().join("agent.cert"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_identity_dir(dir.path())
            .with_peer_cache_disabled()
            .with_network_config(crate::network::NetworkConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                bootstrap_nodes: Vec::new(),
                mdns_enabled: false,
                port_mapping_enabled: false,
                ..crate::network::NetworkConfig::default()
            })
            .build()
            .await
            .expect("bare agent");

        let topic = "issue1230-bare-agent";
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub = agent.subscribe(topic).await.expect("subscribe");
        let pubsub = agent.pubsub().expect("gossip runtime");
        let author_kp = AgentKeypair::generate().expect("author");
        let author = SigningContext::from_keypair(&author_kp);
        let blocked_ctx = SigningContext::from_keypair(&AgentKeypair::generate().expect("blocked"));
        let clean = SigningContext::from_keypair(&AgentKeypair::generate().expect("clean"));
        let outer_key = outer_signing_key();
        let from = PeerId::new([0x51; 32]);

        let before = Bytes::from("author-before-revoke");
        pubsub
            .handle_incoming(
                from,
                None,
                signed_outer_frame_with_id(
                    &outer_key,
                    topic_id,
                    signed_inner_v2(&author, topic, &before),
                    true,
                    [0x51; 32],
                ),
            )
            .await;
        let delivered = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("the author must be delivered before revocation")
            .expect("subscription open");
        assert_eq!(delivered.payload, before);
        assert_eq!(delivered.sender, Some(author.agent_id));

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs();
        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(author.agent_id),
            author_kp.public_key(),
            author_kp.secret_key(),
            now,
            None,
        )
        .expect("sign revocation");
        agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("self-revocation verifies without a cert");

        agent
            .contacts()
            .write()
            .await
            .set_trust(&blocked_ctx.agent_id, TrustLevel::Blocked);
        let after_revoke = Bytes::from("author-after-revoke");
        let blocked_payload = Bytes::from("blocked-author");
        let clean_payload = Bytes::from("clean-author");
        pubsub
            .handle_incoming(
                from,
                None,
                signed_outer_frame_with_id(
                    &outer_key,
                    topic_id,
                    signed_inner_v2(&author, topic, &after_revoke),
                    true,
                    [0x52; 32],
                ),
            )
            .await;
        pubsub
            .handle_incoming(
                from,
                None,
                signed_outer_frame_with_id(
                    &outer_key,
                    topic_id,
                    signed_inner_v2(&blocked_ctx, topic, &blocked_payload),
                    true,
                    [0x54; 32],
                ),
            )
            .await;
        pubsub
            .handle_incoming(
                from,
                None,
                signed_outer_frame_with_id(
                    &outer_key,
                    topic_id,
                    signed_inner_v2(&clean, topic, &clean_payload),
                    true,
                    [0x53; 32],
                ),
            )
            .await;

        let next = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("the clean author must still be delivered")
            .expect("subscription open");
        assert_eq!(
            next.payload, clean_payload,
            "#1230: a bare agent must drop a revoked author and a Blocked author"
        );
        assert_eq!(next.sender, Some(clean.agent_id));
        let stats = pubsub.stats();
        assert_eq!(
            stats.incoming_sender_refused, 2,
            "#1230: the revoked author and the Blocked author each increment the refusal counter"
        );
        assert_eq!(stats.incoming_decode_failed, 0);
        assert_eq!(stats.in_flight_decode, 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), sub.recv())
                .await
                .ok()
                .flatten()
                .is_none(),
            "#1230: nothing after the clean author may be delivered"
        );
    }

    /// saorsa-gossip 0.5.77 (x0x #613 / #611 / #336): a local publish whose
    /// EAGER fan-out attempted peers but delivered to none is no longer
    /// stranded until anti-entropy — it queues a self-IHAVE and runs one
    /// bounded retry. The recovery is counted on the stage-stats snapshot,
    /// and `GET /diagnostics/gossip` serialises that snapshot verbatim, so
    /// operators can only see the mechanism fire if these five keys survive
    /// the serde seam. Pinning the names here makes a silent crate-side
    /// rename (or a pin regression to 0.5.76) fail this test instead of
    /// quietly blanking the diagnostics.
    #[tokio::test]
    async fn stage_stats_expose_stranded_publish_recovery_counters() {
        let manager = slice1_manager(2, false).await;
        let stages = serde_json::to_value(manager.stage_stats()).unwrap();
        let obj = stages.as_object().unwrap();
        let counters = [
            "stranded_publish_ihave_queued",
            "stranded_publishes_recovered_by_pull",
            "stranded_publishes_recovered_by_retry",
            "stranded_publish_retry_failed",
            "stranded_publish_cache_miss",
        ];
        for key in counters {
            assert_eq!(
                obj.get(key).and_then(|v| v.as_u64()),
                Some(0),
                "fresh manager must expose `{key}` as a zero u64 counter"
            );
        }
    }

    /// saorsa-gossip 0.5.78 (x0x #674): PlumTree now dedups inbound EAGER by
    /// msg_id BEFORE the ML-DSA-65 verify and counts the skipped verifies as
    /// `eager_duplicate_dropped_pre_verify`. `GET /diagnostics/gossip` serialises
    /// the stage snapshot verbatim, so the fleet can only prove the saving if the
    /// key survives the serde seam; pin it so a crate rename (or a pin regression
    /// to 0.5.77) fails here instead of blanking the diagnostics.
    #[tokio::test]
    async fn stage_stats_expose_eager_duplicate_dropped_pre_verify() {
        let manager = slice1_manager(2, false).await;
        let stages = serde_json::to_value(manager.stage_stats()).unwrap();
        assert_eq!(
            stages
                .as_object()
                .unwrap()
                .get("eager_duplicate_dropped_pre_verify")
                .and_then(|v| v.as_u64()),
            Some(0),
            "fresh manager must expose `eager_duplicate_dropped_pre_verify` as a zero u64 counter"
        );
    }

    #[tokio::test]
    async fn gossip_neighbour_notifier_ignores_transport_only_peers_and_fires_for_mesh_peers() {
        let p1 = PeerId::new([1u8; 32]);
        let p2 = PeerId::new([2u8; 32]);
        let manager = membership_manager(2, None, vec![p1, p2]).await;
        let _sub = manager
            .subscribe(crate::IDENTITY_ANNOUNCE_TOPIC.to_string())
            .await;
        let notifier = manager.gossip_neighbour_notifier();

        manager.refresh_topic_peers().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), notifier.notified())
                .await
                .is_err(),
            "transport-only peers must not trigger gossip neighbour notification"
        );

        manager.refresh_topic_peers_with_active_view(&[p1]).await;
        let first = tokio::time::timeout(Duration::from_secs(1), notifier.notified())
            .await
            .expect("HyParView active_view neighbour must notify");
        assert_eq!(first, NeighbourChange::NewNeighbour);

        // Churning p1 out and back into active_view within the 600s window is ignored.
        manager.refresh_topic_peers_with_active_view(&[]).await;
        manager.refresh_topic_peers_with_active_view(&[p1]).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), notifier.notified())
                .await
                .is_err(),
            "reconnecting known neighbour within window must not notify"
        );

        // A confirmed PlumTree mesh peer notifies immediately as NewNeighbour.
        manager.record_plumtree_mesh_peer(p2);
        let second = tokio::time::timeout(Duration::from_secs(1), notifier.notified())
            .await
            .expect("PlumTree mesh neighbour must notify");
        assert_eq!(second, NeighbourChange::NewNeighbour);
    }
}

#[cfg(test)]
mod closed_input_tests {
    use super::recv_from_either;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Wake, Waker};
    use tokio::sync::mpsc;

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn assert_pending<F: Future>(future: Pin<&mut F>, wake: &Arc<WakeCount>) {
        let waker = Waker::from(Arc::clone(wake));
        assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    }

    async fn closed_carrier_preserves_survivor(close_first: bool) {
        let (first_tx, mut first) = mpsc::channel(2);
        let (second_tx, mut second) = mpsc::channel(2);
        let live_tx = if close_first {
            drop(first_tx);
            second_tx
        } else {
            drop(second_tx);
            first_tx
        };
        let wake = Arc::new(WakeCount::default());
        {
            let mut next = std::pin::pin!(recv_from_either(&mut first, &mut second));
            assert_pending(next.as_mut(), &wake);
            live_tx
                .try_send(17)
                .expect("live carrier accepts a message");
            assert_eq!(next.await, Some(17));
        }
        live_tx.try_send(23).expect("survivor remains usable");
        assert_eq!(recv_from_either(&mut first, &mut second).await, Some(23));
        drop(live_tx);
        assert_eq!(recv_from_either(&mut first, &mut second).await, None);
    }

    #[tokio::test]
    async fn first_closed_waits_for_live_second() {
        closed_carrier_preserves_survivor(true).await;
    }

    #[tokio::test]
    async fn second_closed_waits_for_live_first() {
        closed_carrier_preserves_survivor(false).await;
    }

    #[tokio::test]
    async fn both_closed_and_empty_terminate() {
        let (first_tx, mut first) = mpsc::channel::<u8>(1);
        let (second_tx, mut second) = mpsc::channel::<u8>(1);
        drop((first_tx, second_tx));
        assert_eq!(recv_from_either(&mut first, &mut second).await, None);
        assert_eq!(recv_from_either(&mut first, &mut second).await, None);
    }

    #[tokio::test]
    async fn closed_carriers_drain_buffered_values_before_terminating() {
        let (first_tx, mut first) = mpsc::channel(2);
        let (second_tx, mut second) = mpsc::channel(2);
        for value in [1, 2] {
            first_tx.try_send((0, value)).expect("first capacity");
            second_tx.try_send((1, value)).expect("second capacity");
        }
        drop((first_tx, second_tx));
        let mut received = [Vec::new(), Vec::new()];
        while let Some((carrier, value)) = recv_from_either(&mut first, &mut second).await {
            received[carrier].push(value);
        }
        assert_eq!(received, [vec![1, 2], vec![1, 2]]);
    }

    #[tokio::test]
    async fn closing_pending_carriers_wakes_and_terminates() {
        let (first_tx, mut first) = mpsc::channel::<u8>(1);
        let (second_tx, mut second) = mpsc::channel::<u8>(1);
        let wake = Arc::new(WakeCount::default());
        let mut next = std::pin::pin!(recv_from_either(&mut first, &mut second));
        assert_pending(next.as_mut(), &wake);
        let before = wake.0.load(Ordering::Relaxed);
        drop((first_tx, second_tx));
        assert!(wake.0.load(Ordering::Relaxed) > before);
        assert_eq!(next.await, None);
    }

    #[tokio::test]
    async fn cancelled_wait_preserves_both_live_carriers() {
        let (first_tx, mut first) = mpsc::channel(1);
        let (second_tx, mut second) = mpsc::channel(1);
        {
            let mut next = std::pin::pin!(recv_from_either(&mut first, &mut second));
            assert_pending(next.as_mut(), &Arc::new(WakeCount::default()));
        }
        first_tx.try_send(31).expect("first still live");
        assert_eq!(recv_from_either(&mut first, &mut second).await, Some(31));
        second_tx.try_send(47).expect("second still live");
        assert_eq!(recv_from_either(&mut first, &mut second).await, Some(47));
    }
}

#[cfg(test)]
#[path = "pubsub/issue731_tests.rs"]
mod issue731_tests;

/// SG76: marker-aware inbound routing gates, proven without sockets.
///
/// x0x's pre-dispatch gates (inbound-by-topic counters, Leaf unsubscribed
/// refusal, relay fan-out registration) consume SG's public
/// `inspect_message_header`, which recognizes both legacy postcard frames
/// and key-cache v3 frames. These tests prove legacy and v3 forms of the
/// same logical message route identically, and that the reserved SG
/// hop-local control topic is excluded from x0x's gates.
///
/// SG publishes no v3 frame encoder, so the fixtures mirror SG's private
/// v3 wire shape (`marker || postcard { header, payload, signature, key }`)
/// with serde-derived stand-in types. If SG changes that private format,
/// `inspect_message_header` returns `None` here and these tests fail
/// loudly — the intended drift signal. Production code never sees the
/// marker bytes.
#[cfg(test)]
mod sg76_marker_gate_tests {
    #![allow(clippy::unwrap_used)]
    use super::leaf_refuses_unsubscribed_passthrough;
    use super::ParticipationMode;
    use bytes::Bytes;
    use saorsa_gossip_types::{MessageHeader, MessageKind, PeerId, TopicId};
    use serde::Serialize;

    use crate::network::upload_cap::SG_KEY_CACHE_V3_MARKER as V3_MARKER;
    /// SG key-cache reserved hop-local control topic domain (private in
    /// SG; test fixture only).
    const CONTROL_DOMAIN: &str = "saorsa-gossip/key-cache-control/v1";

    /// Mirror of SG's private `key_cache::WireMessage` wire shape.
    #[derive(Serialize)]
    struct MirrorWireMessage {
        header: MessageHeader,
        payload: Option<Bytes>,
        signature: Vec<u8>,
        key: MirrorKeyMaterial,
    }

    /// Mirror of SG's private `key_cache::KeyMaterial` (variant order is
    /// wire-significant: `Full` is variant 0).
    #[derive(Serialize)]
    enum MirrorKeyMaterial {
        Full {
            key_id: PeerId,
            public_key: Vec<u8>,
        },
        #[allow(dead_code)]
        Ref {
            key_id: PeerId,
        },
    }

    fn signed_header_parts(kind: MessageKind, topic: TopicId) -> (MessageHeader, Vec<u8>, Vec<u8>) {
        let key = saorsa_gossip_identity::MlDsaKeyPair::generate().unwrap();
        let header = MessageHeader {
            version: 1,
            topic,
            msg_id: [0u8; 32],
            kind,
            hop: 0,
            ttl: 10,
            payload_hash: None,
            created_at_secs: None,
        };
        let signature = key.sign(&postcard::to_stdvec(&header).unwrap()).unwrap();
        (header, signature, key.public_key().to_vec())
    }

    fn legacy_frame(kind: MessageKind, topic: TopicId) -> Bytes {
        let (header, signature, public_key) = signed_header_parts(kind, topic);
        let msg = saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: None,
            signature,
            public_key,
        };
        postcard::to_stdvec(&msg).unwrap().into()
    }

    fn v3_frame(kind: MessageKind, topic: TopicId) -> Bytes {
        let (header, signature, public_key) = signed_header_parts(kind, topic);
        let key_id = PeerId::from_pubkey(&public_key);
        let wire = MirrorWireMessage {
            header,
            payload: Some(Bytes::from_static(b"p")),
            signature,
            key: MirrorKeyMaterial::Full { key_id, public_key },
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(V3_MARKER);
        bytes.extend_from_slice(&postcard::to_stdvec(&wire).unwrap());
        bytes.into()
    }

    #[test]
    fn legacy_and_v3_reach_the_same_topic_gates() {
        let topic = TopicId::from_entity(b"sg76.gate-equivalence");
        for kind in [
            MessageKind::Eager,
            MessageKind::IHave,
            MessageKind::IWant,
            MessageKind::AntiEntropy,
        ] {
            let legacy = saorsa_gossip_pubsub::inspect_message_header(&legacy_frame(kind, topic))
                .unwrap_or_else(|| panic!("legacy {kind:?} must be inspectable"));
            let v3 = saorsa_gossip_pubsub::inspect_message_header(&v3_frame(kind, topic))
                .unwrap_or_else(|| panic!("v3 {kind:?} must be inspectable"));
            assert_eq!(legacy.topic, v3.topic);
            assert_eq!(legacy.topic, topic);
            assert_eq!(legacy.kind, v3.kind);
            assert_eq!(legacy.kind, kind);
            assert!(!legacy.hop_local_control);
            assert!(!v3.hop_local_control);

            // The Leaf refuse gate (#380 C0) keys off (subscribed, kind)
            // only, so both wire forms must share its verdict: refused
            // when unsubscribed, admitted when subscribed.
            assert_eq!(
                leaf_refuses_unsubscribed_passthrough(ParticipationMode::Leaf, false, legacy.kind),
                leaf_refuses_unsubscribed_passthrough(ParticipationMode::Leaf, false, v3.kind),
            );
            assert!(leaf_refuses_unsubscribed_passthrough(
                ParticipationMode::Leaf,
                false,
                v3.kind
            ));
            assert!(!leaf_refuses_unsubscribed_passthrough(
                ParticipationMode::Leaf,
                true,
                v3.kind
            ));
        }
    }

    #[test]
    fn hop_local_control_topic_is_flagged_and_excluded_from_gates() {
        let control = TopicId::from_entity(CONTROL_DOMAIN.as_bytes());
        // v3 control frame on the reserved topic.
        let v3 =
            saorsa_gossip_pubsub::inspect_message_header(&v3_frame(MessageKind::Ping, control))
                .expect("v3 control frame must be inspectable");
        assert!(v3.hop_local_control);
        assert_eq!(v3.topic, control);

        // Legacy control shape (Ping on the reserved topic) is equally
        // flagged — a legacy sender cannot smuggle the control topic past
        // the exclusion by dropping the marker.
        let legacy =
            saorsa_gossip_pubsub::inspect_message_header(&legacy_frame(MessageKind::Ping, control))
                .expect("legacy control frame must be inspectable");
        assert!(legacy.hop_local_control);

        // Non-control topics on both wire forms never set the flag.
        let ordinary = TopicId::from_entity(b"sg76.ordinary");
        for frame in [
            legacy_frame(MessageKind::Eager, ordinary),
            v3_frame(MessageKind::Eager, ordinary),
        ] {
            let inspected =
                saorsa_gossip_pubsub::inspect_message_header(&frame).expect("inspectable");
            assert!(!inspected.hop_local_control);
        }
    }

    #[test]
    fn structurally_invalid_frames_are_not_gate_routable() {
        // SG's inspect enforces exact ML-DSA signature/key sizes and exact
        // v3 framing; malformed or truncated frames yield `None` and x0x's
        // topic gates skip them (SG's verified dispatcher still rejects
        // the bytes). This is the tightened contract versus the old
        // bare-postcard header peek.
        let topic = TopicId::from_entity(b"sg76.malformed");
        let unsigned = saorsa_gossip_pubsub::GossipMessage {
            header: MessageHeader {
                version: 1,
                topic,
                msg_id: [0u8; 32],
                kind: MessageKind::Eager,
                hop: 0,
                ttl: 10,
                payload_hash: None,
                created_at_secs: None,
            },
            payload: None,
            signature: Vec::new(),
            public_key: Vec::new(),
        };
        let bytes = postcard::to_stdvec(&unsigned).unwrap();
        assert_eq!(saorsa_gossip_pubsub::inspect_message_header(&bytes), None);

        // Truncated v3 marker alone is also not routable.
        assert_eq!(
            saorsa_gossip_pubsub::inspect_message_header(V3_MARKER),
            None
        );
    }
}

#[cfg(test)]
mod issue869 {
    use super::test_support::{outer_v2_frame, signed_inner_v2};
    use super::*;
    use crate::history::HistoryRecord;
    use crate::identity::AgentKeypair;

    async fn test_node() -> Arc<NetworkNode> {
        Arc::new(
            NetworkNode::new(
                crate::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..crate::network::NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .expect("test node"),
        )
    }

    fn eager_frame(payload: &'static [u8], msg_id: [u8; 32]) -> (Bytes, TransportMsgId) {
        eager_frame_on("issue869", payload, msg_id)
    }

    fn eager_frame_on(
        topic: &str,
        payload: &'static [u8],
        msg_id: [u8; 32],
    ) -> (Bytes, TransportMsgId) {
        let app = Bytes::from_static(payload);
        let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("author"));
        let inner = signed_inner_v2(&author, topic, &app);
        let frame = outer_v2_frame(TopicId::from_entity(topic.as_bytes()), inner, msg_id);
        (frame, TransportMsgId(msg_id))
    }

    fn same_payload_frames() -> (Bytes, Bytes, TransportMsgId, TransportMsgId) {
        let app = Bytes::from_static(b"same-bytes");
        let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("author"));
        let inner = signed_inner_v2(&author, "issue869", &app);
        let topic = TopicId::from_entity(b"issue869");
        let id_a = TransportMsgId([0x11; 32]);
        let id_b = TransportMsgId([0x22; 32]);
        let frame_a = outer_v2_frame(topic, inner.clone(), id_a.as_bytes());
        let frame_b = outer_v2_frame(topic, inner, id_b.as_bytes());
        (frame_a, frame_b, id_a, id_b)
    }

    async fn recv_note(sub: &mut Subscription) -> PubSubNotification {
        tokio::time::timeout(std::time::Duration::from_secs(2), sub.recv_notification())
            .await
            .expect("subscription timed out")
            .expect("subscription closed")
    }

    #[tokio::test]
    async fn two_subscriptions_on_one_topic_see_the_same_transport_id() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let mut first = manager.subscribe("issue869".to_string()).await;
        let mut second = manager.subscribe("issue869".to_string()).await;
        let peer = PeerId::new([7; 32]);
        let (frame_a, id_a) = eager_frame(b"one", [0x11; 32]);
        manager.handle_incoming(peer, None, frame_a).await;

        let left = recv_note(&mut first).await;
        let right = recv_note(&mut second).await;
        assert_eq!(left.transport_msg_id, Some(id_a));
        assert_eq!(
            right.transport_msg_id,
            Some(id_a),
            "the second subscription must see the id the first reader used to consume"
        );
        assert_eq!(left.message.payload, right.message.payload);
        assert_ne!(
            id_a.as_bytes(),
            HistoryRecord::compute_msg_id(None, &left.message.payload),
            "the transport id is not HistoryRecord.msg_id"
        );

        drop(first);
        let (frame_b, id_b) = eager_frame(b"two", [0x22; 32]);
        assert_ne!(id_a, id_b);
        manager.handle_incoming(peer, None, frame_b).await;
        let only = recv_note(&mut second).await;
        assert_eq!(only.transport_msg_id, Some(id_b));
        assert_eq!(only.message.payload.as_ref(), b"two");
    }

    #[tokio::test]
    async fn second_valid_frame_with_the_same_payload_does_not_relabel_the_delivery() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let mut first = manager.subscribe("issue869".to_string()).await;
        let mut second = manager.subscribe("issue869".to_string()).await;
        let peer = PeerId::new([9; 32]);
        let (frame_a, frame_b, id_a, id_b) = same_payload_frames();
        assert_ne!(id_a, id_b);
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        manager.handle_incoming(peer, None, frame_a.clone()).await;
        manager.handle_incoming(peer, None, frame_b).await;
        manager.handle_incoming(peer, None, frame_a).await;

        let left = recv_note(&mut first).await;
        let right = recv_note(&mut second).await;
        assert_eq!(
            left.transport_msg_id,
            Some(id_a),
            "the admitted delivery keeps frame A's id"
        );
        assert_eq!(
            right.transport_msg_id,
            Some(id_a),
            "both subscribers receive the id bound before fan-out"
        );
        assert_ne!(left.transport_msg_id, Some(id_b));
        assert_eq!(left.message.payload, right.message.payload);
        assert_ne!(
            id_a.as_bytes(),
            HistoryRecord::compute_msg_id(None, &left.message.payload),
            "the transport id is not HistoryRecord.msg_id"
        );
        assert_ne!(
            id_a.as_bytes(),
            *blake3::hash(&left.message.payload).as_bytes()
        );
        let extra = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            first.recv_notification(),
        )
        .await;
        assert!(
            extra.is_err(),
            "a replay and a duplicate must not deliver another copy"
        );
        let extra = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            second.recv_notification(),
        )
        .await;
        assert!(
            extra.is_err(),
            "the second subscriber sees the same one delivery"
        );
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before + 1,
            "only the admitted frame is read; the replay and the duplicate are not"
        );
    }

    #[tokio::test]
    async fn unvalidated_frame_is_not_given_a_transport_id() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let mut sub = manager.subscribe("issue869".to_string()).await;
        let peer = PeerId::new([4; 32]);
        let (frame, _id) = eager_frame(b"one", [0x44; 32]);
        let mut bad = frame.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0x5a;
        let mut v3 = SG_KEY_CACHE_V3_MARKER.to_vec();
        v3.extend_from_slice(&frame);
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        manager.handle_incoming(peer, None, Bytes::from(bad)).await;
        manager.handle_incoming(peer, None, Bytes::from(v3)).await;
        let early = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            sub.recv_notification(),
        )
        .await;
        assert!(
            early.is_err(),
            "a broken signature and an unverified v3 frame are not delivered"
        );
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before,
            "a frame PlumTree does not deliver is not decoded for a transport id"
        );
    }

    #[tokio::test]
    async fn late_subscriber_misses_a_publish_from_before_it_subscribed() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = PubSubManager::new(test_node().await, ctx).expect("manager");
        let topic = "issue869-before-subscribe";
        let mut first = manager.subscribe(topic.to_string()).await;
        manager
            .publish(topic.to_string(), Bytes::from_static(b"before"))
            .await
            .expect("publish before the second subscribe");
        let mut second = manager.subscribe(topic.to_string()).await;
        let early = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            second.recv_notification(),
        )
        .await;
        assert!(
            early.is_err(),
            "a subscriber must not observe a publish from before it subscribed"
        );
        manager
            .publish(topic.to_string(), Bytes::from_static(b"after"))
            .await
            .expect("publish after both subscribed");
        let followed = recv_note(&mut second).await;
        assert_eq!(followed.message.payload.as_ref(), b"after");
        assert!(followed.transport_msg_id.is_none());
        let first_before = recv_note(&mut first).await;
        assert_eq!(first_before.message.payload.as_ref(), b"before");
        let first_after = recv_note(&mut first).await;
        assert_eq!(first_after.message.payload.as_ref(), b"after");
    }

    #[tokio::test]
    async fn full_relay_without_local_subscribers_skips_transport_claim() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "relay",
        )
        .expect("manager");
        let (frame, id) = eager_frame(b"unread", [0x33; 32]);
        assert_eq!(
            transport_id_from_admitted_frame(&frame),
            Some(id),
            "the fixture itself carries a header id"
        );
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        manager
            .handle_incoming(PeerId::new([7; 32]), None, frame)
            .await;
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before,
            "a Full relay with no local subscriber must not decode a transport id"
        );
    }

    #[test]
    fn transport_id_from_admitted_frame_handles_priority_hint_prefix() {
        use crate::network::upload_cap::{SG_KEY_CACHE_V3_MARKER, SG_PRIORITY_HINT_MARKER};

        let (frame, id) = eager_frame(b"hinted", [0x77; 32]);
        for tag in [0u8, 2u8] {
            let hinted_legacy = [SG_PRIORITY_HINT_MARKER, &[tag], frame.as_ref()].concat();
            assert_eq!(transport_id_from_admitted_frame(&hinted_legacy), Some(id));

            let hinted_v3 = [
                SG_PRIORITY_HINT_MARKER,
                &[tag],
                SG_KEY_CACHE_V3_MARKER,
                frame.as_ref(),
            ]
            .concat();
            assert_eq!(transport_id_from_admitted_frame(&hinted_v3), None);
        }

        let bad_tag = [SG_PRIORITY_HINT_MARKER, &[1u8], frame.as_ref()].concat();
        assert_eq!(transport_id_from_admitted_frame(&bad_tag), None);
    }

    #[tokio::test]
    async fn quiet_unsubscribe_stops_the_forwarder() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let sub = manager.subscribe("issue869-quiet".to_string()).await;
        let slot = Arc::clone(
            sub.topic_delivery
                .as_ref()
                .expect("subscribed topic has a forwarder"),
        );
        manager.unsubscribe("issue869-quiet").await;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !slot.forwarder_stopped.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("quiet unsubscribe left the forwarder parked");
        drop(sub);
    }

    use crate::network::upload_cap::SG_KEY_CACHE_V3_MARKER as V3_MARKER;
    const CONTROL_DOMAIN: &str = "saorsa-gossip/key-cache-control/v1";
    const CONTROL_MAGIC: [u8; 8] = *b"SGKEYC01";

    #[derive(serde::Serialize)]
    struct MirrorWireMessage {
        header: MessageHeader,
        payload: Option<Bytes>,
        signature: Vec<u8>,
        key: MirrorKeyMaterial,
    }

    #[derive(serde::Serialize)]
    enum MirrorKeyMaterial {
        #[allow(dead_code)]
        Full {
            key_id: PeerId,
            public_key: Vec<u8>,
        },
        Ref {
            key_id: PeerId,
        },
    }

    #[derive(serde::Serialize)]
    struct MirrorControlPayload {
        magic: [u8; 8],
        version: u8,
        body: MirrorControl,
    }

    #[derive(serde::Serialize)]
    enum MirrorControl {
        #[allow(dead_code)]
        Hello {
            key_ref_version: u8,
        },
        #[allow(dead_code)]
        Ack {
            key_ids: Vec<PeerId>,
        },
        #[allow(dead_code)]
        Request {
            key_ids: Vec<PeerId>,
        },
        Response {
            entries: Vec<(PeerId, Vec<u8>)>,
        },
    }

    fn eager_message(
        topic: TopicId,
        inner: Bytes,
        msg_id: [u8; 32],
        key: &saorsa_gossip_identity::MlDsaKeyPair,
    ) -> saorsa_gossip_pubsub::GossipMessage {
        let mut header = MessageHeader {
            version: 1,
            payload_hash: None,
            topic,
            msg_id,
            kind: MessageKind::Eager,
            hop: 0,
            ttl: 10,
            created_at_secs: None,
        };
        header.seal_payload_hash(Some(inner.as_ref()));
        let header_bytes = postcard::to_stdvec(&header).expect("header");
        let signature = key.sign(&header_bytes).expect("sign eager");
        saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(inner),
            signature,
            public_key: key.public_key().to_vec(),
        }
    }

    fn v3_ref(message: &saorsa_gossip_pubsub::GossipMessage) -> Bytes {
        let wire = MirrorWireMessage {
            header: message.header.clone(),
            payload: message.payload.clone(),
            signature: message.signature.clone(),
            key: MirrorKeyMaterial::Ref {
                key_id: PeerId::from_pubkey(&message.public_key),
            },
        };
        let mut bytes = V3_MARKER.to_vec();
        bytes.extend(postcard::to_stdvec(&wire).expect("v3 ref"));
        bytes.into()
    }

    fn control_response(
        from_key: &saorsa_gossip_identity::MlDsaKeyPair,
        key_id: PeerId,
        public_key: Vec<u8>,
    ) -> Bytes {
        let body = postcard::to_stdvec(&MirrorControlPayload {
            magic: CONTROL_MAGIC,
            version: 1,
            body: MirrorControl::Response {
                entries: vec![(key_id, public_key)],
            },
        })
        .expect("control body");
        let mut header = MessageHeader {
            version: 1,
            payload_hash: None,
            topic: TopicId::from_entity(CONTROL_DOMAIN.as_bytes()),
            msg_id: [0x5a; 32],
            kind: MessageKind::Ping,
            hop: 0,
            ttl: 10,
            created_at_secs: None,
        };
        header.seal_payload_hash(Some(&body));
        let signature = from_key
            .sign(&postcard::to_stdvec(&header).expect("control header"))
            .expect("sign control");
        let frame = saorsa_gossip_pubsub::GossipMessage {
            header,
            payload: Some(Bytes::from(body)),
            signature,
            public_key: from_key.public_key().to_vec(),
        };
        postcard::to_stdvec(&frame).expect("control frame").into()
    }

    fn install_session(
        manager: &PubSubManager,
        peer: PeerId,
    ) -> saorsa_gossip_transport::AuthenticatedSession {
        let session = saorsa_gossip_transport::AuthenticatedSession {
            peer,
            generation: 3,
        };
        manager.transport.set_session_override(Some(session));
        session
    }

    #[tokio::test]
    async fn quiet_key_cache_recovery_delivers_without_another_pump() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic_name = "issue869-recover";
        let mut sub = manager.subscribe(topic_name.to_string()).await;
        let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("author"));
        let inner = signed_inner_v2(&author, topic_name, &Bytes::from_static(b"recovered"));
        let eager_key = saorsa_gossip_identity::MlDsaKeyPair::generate().expect("eager key");
        let message = eager_message(
            TopicId::from_entity(topic_name.as_bytes()),
            inner,
            [0x33; 32],
            &eager_key,
        );
        let from_key = saorsa_gossip_identity::MlDsaKeyPair::generate().expect("peer key");
        let from = PeerId::from_pubkey(from_key.public_key());
        let session = install_session(&manager, from);
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        manager
            .handle_incoming(from, Some(session), v3_ref(&message))
            .await;
        let missed = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            sub.recv_notification(),
        )
        .await;
        assert!(
            missed.is_err(),
            "a key-reference miss stays queued until the control response"
        );
        manager
            .handle_incoming(
                from,
                Some(session),
                control_response(
                    &from_key,
                    PeerId::from_pubkey(eager_key.public_key()),
                    eager_key.public_key().to_vec(),
                ),
            )
            .await;
        let note = recv_note(&mut sub).await;
        assert_eq!(note.message.payload.as_ref(), b"recovered");
        assert!(
            note.transport_msg_id.is_none(),
            "recovery omits the id: the subscriber tuple does not carry the header"
        );
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before,
            "recovery does not decode the control frame for a transport id"
        );
        let (frame, id) = eager_frame_on(topic_name, b"after-recovery", [0x44; 32]);
        manager
            .handle_incoming(PeerId::new([8; 32]), None, frame)
            .await;
        let next = recv_note(&mut sub).await;
        assert_eq!(next.message.payload.as_ref(), b"after-recovery");
        assert_eq!(
            next.transport_msg_id,
            Some(id),
            "a later plain delivery keeps its own id"
        );
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before + 1
        );
    }

    #[tokio::test]
    async fn invalid_duplicate_does_not_stamp_a_recovered_delivery() {
        let manager = Arc::new(
            PubSubManager::new(test_node().await, test_support::signing_context())
                .expect("manager"),
        );
        let mut sub = manager.subscribe("issue869".to_string()).await;
        let peer = PeerId::new([9; 32]);
        let (frame_b, id_b) = eager_frame(b"bee", [0x22; 32]);
        manager.handle_incoming(peer, None, frame_b.clone()).await;
        let first = recv_note(&mut sub).await;
        assert_eq!(first.transport_msg_id, Some(id_b));
        let reads_after_b = manager.admitted_transport_id_reads.load(Ordering::Relaxed);

        let (from, session, response) =
            queue_miss(&manager, "issue869", b"recovered-a", [0x33; 32]).await;
        manager
            .handle_incoming(peer, None, invalidate(&frame_b))
            .await;
        let early = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            sub.recv_notification(),
        )
        .await;
        assert!(early.is_err(), "an invalid duplicate is not delivered");
        manager.handle_incoming(from, Some(session), response).await;
        let note = recv_note(&mut sub).await;
        assert_eq!(note.message.payload.as_ref(), b"recovered-a");
        assert!(
            note.transport_msg_id.is_none(),
            "the recovered delivery must not wear the duplicate's id"
        );
        assert_ne!(note.transport_msg_id, Some(id_b));
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_after_b,
            "the invalid duplicate and the recovery are not read for an id"
        );
        let (frame_c, id_c) = eager_frame(b"after", [0x44; 32]);
        manager.handle_incoming(peer, None, frame_c).await;
        let next = recv_note(&mut sub).await;
        assert_eq!(next.message.payload.as_ref(), b"after");
        assert_eq!(
            next.transport_msg_id,
            Some(id_c),
            "a later plain delivery must not relabel the recovered payload"
        );
    }

    fn invalidate(frame: &Bytes) -> Bytes {
        let mut duplicate: saorsa_gossip_pubsub::GossipMessage =
            postcard::from_bytes(frame).expect("decode");
        duplicate.signature[0] ^= 0xff;
        Bytes::from(postcard::to_stdvec(&duplicate).expect("encode duplicate"))
    }

    async fn queue_miss(
        manager: &PubSubManager,
        topic_name: &str,
        payload: &'static [u8],
        msg_id: [u8; 32],
    ) -> (PeerId, saorsa_gossip_transport::AuthenticatedSession, Bytes) {
        let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("author"));
        let inner = signed_inner_v2(&author, topic_name, &Bytes::from_static(payload));
        let eager_key = saorsa_gossip_identity::MlDsaKeyPair::generate().expect("eager key");
        let message = eager_message(
            TopicId::from_entity(topic_name.as_bytes()),
            inner,
            msg_id,
            &eager_key,
        );
        let from_key = saorsa_gossip_identity::MlDsaKeyPair::generate().expect("peer key");
        let from = PeerId::from_pubkey(from_key.public_key());
        let session = install_session(manager, from);
        manager
            .handle_incoming(from, Some(session), v3_ref(&message))
            .await;
        let response = control_response(
            &from_key,
            PeerId::from_pubkey(eager_key.public_key()),
            eager_key.public_key().to_vec(),
        );
        (from, session, response)
    }

    fn arm_pause(
        pause: &std::sync::Mutex<Option<(Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>)>>,
    ) -> (Arc<tokio::sync::Barrier>, Arc<tokio::sync::Barrier>) {
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *pause.lock().unwrap() = Some((Arc::clone(&entered), Arc::clone(&release)));
        (entered, release)
    }

    #[tokio::test]
    async fn cancelled_inbound_dispatch_still_delivers_the_admitted_frame() {
        let manager = Arc::new(
            PubSubManager::new(test_node().await, test_support::signing_context())
                .expect("manager"),
        );
        let mut sub = manager.subscribe("issue869".to_string()).await;
        let (frame, id) = eager_frame(b"kept", [0x11; 32]);
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        let (entered, _release) = arm_pause(&manager.after_producer_pause);
        let dispatch = {
            let manager = Arc::clone(&manager);
            tokio::spawn(async move {
                manager
                    .handle_incoming(PeerId::new([7; 32]), None, frame)
                    .await;
            })
        };
        entered.wait().await;
        dispatch.abort();
        let joined = dispatch.await;
        assert!(joined.expect_err("abort joins").is_cancelled());
        *manager.after_producer_pause.lock().unwrap() = None;
        let note = recv_note(&mut sub).await;
        assert_eq!(note.message.payload.as_ref(), b"kept");
        assert!(
            note.transport_msg_id.is_none(),
            "a cancelled producer omits the id"
        );
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before,
            "cancellation does not read the frame for an id"
        );
        let (next, next_id) = eager_frame(b"after-cancel", [0x55; 32]);
        assert_ne!(id, next_id);
        manager
            .handle_incoming(PeerId::new([7; 32]), None, next)
            .await;
        let followed = recv_note(&mut sub).await;
        assert_eq!(followed.message.payload.as_ref(), b"after-cancel");
        assert_eq!(
            followed.transport_msg_id,
            Some(next_id),
            "a later plain delivery must not wear the cancelled payload"
        );
    }

    #[tokio::test]
    async fn cancelled_local_publish_still_delivers() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(PubSubManager::new(test_node().await, ctx).expect("manager"));
        let topic = "issue869-cancel-publish";
        let mut sub = manager.subscribe(topic.to_string()).await;
        let (entered, _release) = arm_pause(&manager.after_producer_pause);
        let publish = {
            let manager = Arc::clone(&manager);
            let topic = topic.to_string();
            tokio::spawn(async move {
                manager
                    .publish(topic, Bytes::from_static(b"kept-publish"))
                    .await
                    .expect("publish");
            })
        };
        entered.wait().await;
        publish.abort();
        let joined = publish.await;
        assert!(joined.expect_err("abort joins").is_cancelled());
        *manager.after_producer_pause.lock().unwrap() = None;
        let note = recv_note(&mut sub).await;
        assert_eq!(note.message.payload.as_ref(), b"kept-publish");
        assert!(
            note.transport_msg_id.is_none(),
            "a local publish has no inbound header to stamp"
        );
    }

    #[tokio::test]
    async fn stalled_remote_send_on_one_topic_lets_another_finish() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(PubSubManager::new(test_node().await, ctx).expect("manager"));
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![PeerId::new([3; 32])],
            sends: Vec::new(),
        });
        let topic_a = "issue869-stall-a";
        let topic_b = "issue869-stall-b";
        let mut sub_a = manager.subscribe(topic_a.to_string()).await;
        let mut sub_b = manager.subscribe(topic_b.to_string()).await;
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.transport.remote_send_pause.lock().unwrap() = Some((
            TopicId::from_entity(topic_a.as_bytes()),
            Arc::clone(&entered),
            Arc::clone(&release),
        ));
        let mut publish_a = {
            let manager = Arc::clone(&manager);
            let topic = topic_a.to_string();
            tokio::spawn(async move {
                manager
                    .publish(topic, Bytes::from_static(b"from-a"))
                    .await
                    .expect("publish A");
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.wait())
            .await
            .expect("topic A reaches its remote send");
        let still_sending =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut publish_a).await;
        assert!(
            still_sending.is_err(),
            "topic A stays inside the remote send"
        );

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            manager
                .publish(topic_b.to_string(), Bytes::from_static(b"from-b"))
                .await
                .expect("publish B");
        })
        .await
        .expect("topic B finishes while topic A's remote send is held");
        let note_b = tokio::time::timeout(std::time::Duration::from_secs(2), recv_note(&mut sub_b))
            .await
            .expect("topic B delivery");
        assert_eq!(note_b.message.payload.as_ref(), b"from-b");
        assert!(note_b.transport_msg_id.is_none());

        let mut sub_c = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            manager.subscribe("issue869-stall-c".to_string()),
        )
        .await
        .expect("subscribe finishes while topic A's remote send is held");
        let (frame_c, id_c) = eager_frame_on("issue869-stall-c", b"from-c", [0x88; 32]);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            manager.handle_incoming(PeerId::new([5; 32]), None, frame_c),
        )
        .await
        .expect("topic C dispatch while topic A's remote send is held");
        let note_c = recv_note(&mut sub_c).await;
        assert_eq!(note_c.message.payload.as_ref(), b"from-c");
        assert_eq!(note_c.transport_msg_id, Some(id_c));

        release.wait().await;
        tokio::time::timeout(std::time::Duration::from_secs(2), &mut publish_a)
            .await
            .expect("topic A finishes after its remote send")
            .expect("publish A task");
        let note_a = recv_note(&mut sub_a).await;
        assert_eq!(note_a.message.payload.as_ref(), b"from-a");
        assert!(note_a.transport_msg_id.is_none());
    }

    #[tokio::test]
    async fn stalled_topic_does_not_fill_the_receive_workers() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(PubSubManager::new(test_node().await, ctx).expect("manager"));
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![PeerId::new([3; 32])],
            sends: Vec::new(),
        });
        let topic_a = "issue869-workers-a";
        let topic_b = "issue869-workers-b";
        let _sub_a = manager.subscribe(topic_a.to_string()).await;
        let mut sub_b = manager.subscribe(topic_b.to_string()).await;
        let entered = Arc::new(tokio::sync::Barrier::new(2));
        let release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.transport.remote_send_pause.lock().unwrap() = Some((
            TopicId::from_entity(topic_a.as_bytes()),
            Arc::clone(&entered),
            Arc::clone(&release),
        ));
        let mut publish_a = {
            let manager = Arc::clone(&manager);
            let topic = topic_a.to_string();
            tokio::spawn(async move {
                manager
                    .publish(topic, Bytes::from_static(b"held-a"))
                    .await
                    .expect("publish A");
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.wait())
            .await
            .expect("topic A reaches its remote send");

        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        let worker_count = 4;
        let mut workers = Vec::new();
        for _ in 0..worker_count {
            let rx = Arc::clone(&rx);
            let manager = Arc::clone(&manager);
            workers.push(tokio::spawn(async move {
                loop {
                    let next = {
                        let mut rx = rx.lock().await;
                        rx.recv().await
                    };
                    let Some((peer, frame)) = next else {
                        return;
                    };
                    manager.handle_incoming(peer, None, frame).await;
                }
            }));
        }
        for (index, payload) in [b"w0" as &[u8], b"w1", b"w2", b"w3"]
            .into_iter()
            .enumerate()
        {
            let (frame, _) = eager_frame_on(topic_a, payload, [0xA0 + index as u8; 32]);
            tx.send((PeerId::new([4; 32]), frame))
                .await
                .expect("queue topic A");
        }
        let (frame_b, id_b) = eager_frame_on(topic_b, b"worker-b", [0xB1; 32]);
        tx.send((PeerId::new([6; 32]), frame_b))
            .await
            .expect("queue topic B");
        drop(tx);

        let note_b = tokio::time::timeout(std::time::Duration::from_secs(5), recv_note(&mut sub_b))
            .await
            .expect("topic B proceeds while topic A fills the workers");
        assert_eq!(note_b.message.payload.as_ref(), b"worker-b");
        assert_eq!(note_b.transport_msg_id, Some(id_b));
        let still_sending =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut publish_a).await;
        assert!(
            still_sending.is_err(),
            "topic A stays inside the remote send"
        );

        release.wait().await;
        tokio::time::timeout(std::time::Duration::from_secs(2), &mut publish_a)
            .await
            .expect("topic A finishes")
            .expect("publish A task");
        for worker in workers {
            tokio::time::timeout(std::time::Duration::from_secs(2), worker)
                .await
                .expect("worker finishes")
                .expect("worker task");
        }
    }

    #[tokio::test]
    async fn replaced_receiver_still_delivers_the_accepted_payload() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(PubSubManager::new(test_node().await, ctx).expect("manager"));
        let topic = "issue869-replace-receiver";
        let original = manager.subscribe(topic.to_string()).await;
        let (entered, release) = arm_pause(&manager.before_admission_pause);
        let publish = {
            let manager = Arc::clone(&manager);
            let topic = topic.to_string();
            tokio::spawn(async move {
                manager
                    .publish(topic, Bytes::from_static(b"kept-on-new"))
                    .await
                    .expect("publish");
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.wait())
            .await
            .expect("publish captured the original receiver");
        manager.unsubscribe(topic).await;
        drop(original);
        let mut replacement = manager.subscribe(topic.to_string()).await;
        release.wait().await;
        *manager.before_admission_pause.lock().unwrap() = None;
        tokio::time::timeout(std::time::Duration::from_secs(5), publish)
            .await
            .expect("publish finishes")
            .expect("publish task");
        let note = recv_note(&mut replacement).await;
        assert_eq!(note.message.payload.as_ref(), b"kept-on-new");
        assert!(
            note.transport_msg_id.is_none(),
            "a receiver change omits the id"
        );
    }

    #[tokio::test]
    async fn cancelled_publish_reaches_the_replacement_receiver() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(PubSubManager::new(test_node().await, ctx).expect("manager"));
        let topic = "issue869-replace-cancel";
        let original = manager.subscribe(topic.to_string()).await;
        let (before_entered, before_release) = arm_pause(&manager.before_admission_pause);
        let (after_entered, _after_release) = arm_pause(&manager.after_publish_pause);
        let publish = {
            let manager = Arc::clone(&manager);
            let topic = topic.to_string();
            tokio::spawn(async move {
                manager
                    .publish(topic, Bytes::from_static(b"kept-cancel"))
                    .await
                    .expect("publish");
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), before_entered.wait())
            .await
            .expect("publish captured the original receiver");
        manager.unsubscribe(topic).await;
        drop(original);
        let mut replacement = manager.subscribe(topic.to_string()).await;
        before_release.wait().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), after_entered.wait())
            .await
            .expect("publish queued on the replacement receiver");
        publish.abort();
        let joined = publish.await;
        assert!(joined.expect_err("abort joins").is_cancelled());
        *manager.before_admission_pause.lock().unwrap() = None;
        *manager.after_publish_pause.lock().unwrap() = None;
        let note = recv_note(&mut replacement).await;
        assert_eq!(note.message.payload.as_ref(), b"kept-cancel");
        assert!(
            note.transport_msg_id.is_none(),
            "cancellation after a receiver change still omits the id"
        );
    }

    #[tokio::test]
    async fn cached_duplicate_does_not_stamp_another_calls_payload() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(
            PubSubManager::new_with_participation(
                test_node().await,
                ctx,
                None,
                ParticipationMode::Full,
                "relay",
            )
            .expect("manager"),
        );
        let topic = "issue869-cached-id";
        let peer = PeerId::new([9; 32]);
        let (frame_b, id_b) = eager_frame_on(topic, b"cached-b", [0x22; 32]);
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        manager.handle_incoming(peer, None, frame_b.clone()).await;
        let (before_entered, before_release) = arm_pause(&manager.before_admission_pause);
        let (queued_entered, queued_release) = arm_pause(&manager.after_publish_pause);
        let publish = {
            let manager = Arc::clone(&manager);
            let topic = topic.to_string();
            tokio::spawn(async move {
                manager
                    .publish(topic, Bytes::from_static(b"from-a"))
                    .await
                    .expect("publish");
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), before_entered.wait())
            .await
            .expect("publish waits before admission");
        let mut sub = manager.subscribe(topic.to_string()).await;
        let duplicates_before = manager.stage_stats().eager_duplicate_dropped_pre_verify;
        let (dup_entered, dup_release) = arm_pause(&manager.after_producer_pause);
        let duplicate = {
            let manager = Arc::clone(&manager);
            let frame = invalidate(&frame_b);
            tokio::spawn(async move {
                manager.handle_incoming(peer, None, frame).await;
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), dup_entered.wait())
            .await
            .expect("cached duplicate returned before its drain");
        assert!(
            manager.stage_stats().eager_duplicate_dropped_pre_verify > duplicates_before,
            "the forged duplicate must be a cache hit"
        );
        before_release.wait().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), queued_entered.wait())
            .await
            .expect("publish queued its payload");
        dup_release.wait().await;
        duplicate.await.expect("duplicate task");
        let note = recv_note(&mut sub).await;
        assert_eq!(note.message.payload.as_ref(), b"from-a");
        assert!(
            note.transport_msg_id.is_none(),
            "a cached frame must not label another call's payload"
        );
        assert_ne!(note.transport_msg_id, Some(id_b));
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before,
            "the cached duplicate is not read for an id"
        );
        *manager.before_admission_pause.lock().unwrap() = None;
        *manager.after_publish_pause.lock().unwrap() = None;
        *manager.after_producer_pause.lock().unwrap() = None;
        queued_release.wait().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), publish)
            .await
            .expect("publish finishes")
            .expect("publish task");
        let extra = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            sub.recv_notification(),
        )
        .await;
        assert!(
            extra.is_err(),
            "the cached duplicate must not deliver a copy"
        );
    }

    #[tokio::test]
    async fn payload_replay_does_not_stamp_a_publish_that_started_without_a_receiver() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(
            PubSubManager::new_with_participation(
                test_node().await,
                ctx,
                None,
                ParticipationMode::Full,
                "relay",
            )
            .expect("manager"),
        );
        let topic = "issue869-replay-id";
        let peer = PeerId::new([9; 32]);
        let (frame_b0, frame_b1) = {
            let author = SigningContext::from_keypair(&AgentKeypair::generate().expect("author"));
            let inner = signed_inner_v2(&author, topic, &Bytes::from_static(b"cached-b"));
            let topic_id = TopicId::from_entity(topic.as_bytes());
            (
                outer_v2_frame(topic_id, inner.clone(), [0x11; 32]),
                outer_v2_frame(topic_id, inner, [0x22; 32]),
            )
        };
        let id_b1 = TransportMsgId([0x22; 32]);
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        manager.handle_incoming(peer, None, frame_b0).await;
        let (before_entered, before_release) = arm_pause(&manager.before_admission_pause);
        let (queued_entered, queued_release) = arm_pause(&manager.after_publish_pause);
        let publish = {
            let manager = Arc::clone(&manager);
            let topic = topic.to_string();
            tokio::spawn(async move {
                manager
                    .publish(topic, Bytes::from_static(b"from-a"))
                    .await
                    .expect("publish");
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), before_entered.wait())
            .await
            .expect("publish waits before admission");
        let mut sub = manager.subscribe(topic.to_string()).await;
        let (replay_entered, replay_release) = arm_pause(&manager.after_producer_pause);
        let replay = {
            let manager = Arc::clone(&manager);
            tokio::spawn(async move {
                manager.handle_incoming(peer, None, frame_b1).await;
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), replay_entered.wait())
            .await
            .expect("payload replay returned before its drain");
        before_release.wait().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), queued_entered.wait())
            .await
            .expect("publish queued its payload");
        replay_release.wait().await;
        replay.await.expect("replay task");
        let note = recv_note(&mut sub).await;
        assert_eq!(note.message.payload.as_ref(), b"from-a");
        assert!(
            note.transport_msg_id.is_none(),
            "a verified payload replay must not label another call's payload"
        );
        assert_ne!(note.transport_msg_id, Some(id_b1));
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before,
            "the replay is not read for an id"
        );
        *manager.before_admission_pause.lock().unwrap() = None;
        *manager.after_publish_pause.lock().unwrap() = None;
        *manager.after_producer_pause.lock().unwrap() = None;
        queued_release.wait().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), publish)
            .await
            .expect("publish finishes")
            .expect("publish task");
    }

    #[tokio::test]
    async fn cancelled_owner_keeps_a_sender_that_joined_the_same_slot() {
        let ctx = Arc::new(SigningContext::from_keypair(
            &AgentKeypair::generate().expect("keygen"),
        ));
        let manager = Arc::new(PubSubManager::new(test_node().await, ctx).expect("manager"));
        let topic = "issue869-owner-cancel";
        let (entered, _release) = arm_pause(&manager.after_claim_pause);
        let owner = {
            let manager = Arc::clone(&manager);
            let topic = topic.to_string();
            tokio::spawn(async move { manager.subscribe(topic).await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), entered.wait())
            .await
            .expect("owner claimed the slot");
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let slot = live_slot(&manager.topic_deliveries, topic_id).expect("live slot");
        let (tx, mut rx) = mpsc::channel(8);
        slot.insert(tx, false);
        let mut ready = slot.ready.subscribe();
        owner.abort();
        match owner.await {
            Err(err) => assert!(err.is_cancelled(), "owner subscribe was not cancelled"),
            Ok(_) => panic!("owner subscribe finished"),
        }
        *manager.after_claim_pause.lock().unwrap() = None;
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            ready.wait_for(|value| *value),
        )
        .await
        .expect("replacement forwarder did not start")
        .expect("ready watch open");
        manager
            .publish(topic.to_string(), Bytes::from_static(b"kept-joiner"))
            .await
            .expect("publish");
        let note = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("joiner timed out")
            .expect("joiner channel stayed open");
        assert_eq!(note.message.payload.as_ref(), b"kept-joiner");
    }

    #[tokio::test]
    async fn authenticated_v3_delivery_omits_the_header_id() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic_name = "issue869-v3-session";
        let mut sub = manager.subscribe(topic_name.to_string()).await;
        let header_id = [0xab; 32];
        let (from, session, response) =
            queue_miss(&manager, topic_name, b"v3-body", header_id).await;
        let reads_before = manager.admitted_transport_id_reads.load(Ordering::Relaxed);
        manager.handle_incoming(from, Some(session), response).await;
        let note = recv_note(&mut sub).await;
        assert_eq!(note.message.payload.as_ref(), b"v3-body");
        assert!(
            note.transport_msg_id.is_none(),
            "a key-cache v3 delivery does not copy the header id"
        );
        assert_ne!(note.transport_msg_id, Some(TransportMsgId(header_id)));
        assert_eq!(
            manager.admitted_transport_id_reads.load(Ordering::Relaxed),
            reads_before,
            "a v3 session frame is not decoded as a legacy transport id"
        );
    }
}

#[cfg(test)]
mod auto_promote_tests {
    use super::*;
    use crate::network::NetworkConfig;

    async fn test_node() -> Arc<NetworkNode> {
        Arc::new(
            NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .expect("test node"),
        )
    }

    #[tokio::test]
    async fn set_participation_switches_leaf_to_operator_full() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        assert_eq!(manager.participation(), ParticipationMode::Leaf);

        manager
            .set_participation(ParticipationMode::Full, "operator_relay")
            .await;
        assert_eq!(manager.participation(), ParticipationMode::Full);

        let snap = manager.participation_snapshot();
        assert_eq!(snap.mode, ParticipationMode::Full);
        assert_eq!(snap.reason, "operator_relay");
    }

    #[tokio::test]
    async fn set_participation_switches_full_to_leaf() {
        let manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("manager");
        assert_eq!(manager.participation(), ParticipationMode::Full);

        manager
            .set_participation(ParticipationMode::Leaf, "default_leaf")
            .await;
        assert_eq!(manager.participation(), ParticipationMode::Leaf);

        let snap = manager.participation_snapshot();
        assert_eq!(snap.reason, "default_leaf");
    }

    #[tokio::test]
    async fn auto_promote_state_reflects_in_snapshot() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");

        let snap = manager.participation_snapshot();
        assert!(!snap.auto_promote_public);
        assert!(!snap.auto_promoted);

        manager.set_auto_promote_state(true, false);
        let snap = manager.participation_snapshot();
        assert!(snap.auto_promote_public);
        assert!(!snap.auto_promoted);

        manager.set_auto_promote_state(true, true);
        let snap = manager.participation_snapshot();
        assert!(snap.auto_promote_public);
        assert!(snap.auto_promoted);
    }

    async fn auto_promote_test_node(max_upload_mbps: Option<f64>) -> Arc<NetworkNode> {
        Arc::new(
            NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    relay_service_enabled: false,
                    max_upload_mbps,
                    ..NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .expect("test node"),
        )
    }

    async fn relay_serving(manager: &PubSubManager) -> bool {
        manager
            .network
            .node_status()
            .await
            .expect("status")
            .relay_service_enabled
    }

    #[tokio::test]
    async fn auto_promotion_keeps_default_upload_cap_enforced() {
        let leaf_cap =
            crate::network::upload_cap::resolve_max_upload_mbps(None, ParticipationMode::Leaf);
        let manager = PubSubManager::new(
            auto_promote_test_node(leaf_cap).await,
            test_support::signing_context(),
        )
        .expect("manager");

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );

        let status = manager.network.upload_cap_status();
        assert!(status.enabled);
        assert_eq!(
            status.max_upload_mbps,
            Some(crate::network::upload_cap::DEFAULT_LEAF_MAX_UPLOAD_MBPS)
        );
        assert_eq!(status.cap_bytes_per_sec, 375_000);
        assert!(manager.network.upload_cap().is_enabled());

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Demote, true, None, None)
                .await
        );
        let after_demote = manager.network.upload_cap_status();
        assert!(after_demote.enabled);
        assert_eq!(after_demote.cap_bytes_per_sec, 375_000);
    }

    #[tokio::test]
    async fn auto_promotion_stays_leaf_and_serves_bounded_relay() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(3.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                byte_policy: LeafBytePolicy::ShedNormal,
                leaf_egress_hard_bytes_per_sec: 100_000,
                ..GossipConfig::default()
            })
            .await
            .expect("configure");
        assert!(!relay_serving(&manager).await);

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        assert!(
            !manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );

        assert_eq!(manager.participation(), ParticipationMode::Leaf);
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
        let snap = manager.participation_snapshot();
        assert_eq!(snap.mode, ParticipationMode::Leaf);
        assert_eq!(snap.reason, "auto_promoted_relay");
        assert!(snap.auto_promoted);

        let unsubscribed = TopicId::from_entity(b"x0x.groups.public.v1");
        for kind in [MessageKind::Eager, MessageKind::IHave, MessageKind::IWant] {
            manager
                .handle_incoming(
                    PeerId::new([7; 32]),
                    None,
                    super::tests::passthrough_frame(kind, unsubscribed),
                )
                .await;
        }
        let snap = manager.participation_snapshot();
        assert_eq!(snap.unsubscribed_refused_frames, 3);
        assert_eq!(snap.relay_msgs, 0);
        assert!(!manager
            .plumtree
            .all_topic_ids()
            .await
            .contains(&unsubscribed));

        assert!(relay_serving(&manager).await);
        let quota = manager
            .network
            .relay_service_quota()
            .await
            .expect("relay quota");
        assert_eq!(quota.max_sessions, 8);
        assert_eq!(quota.max_global_bytes_per_sec, 250_000);
        assert_eq!(quota.max_session_bytes_per_sec, 62_500);

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Demote, true, None, None)
                .await
        );
        assert_eq!(manager.participation(), ParticipationMode::Leaf);
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
        let snap = manager.participation_snapshot();
        assert_eq!(snap.reason, "default_leaf");
        assert!(!snap.auto_promoted);
        assert!(!relay_serving(&manager).await);
    }

    #[tokio::test]
    async fn auto_promotion_honours_explicit_relay_service_off() {
        let manager = PubSubManager::new(
            auto_promote_test_node(None).await,
            test_support::signing_context(),
        )
        .expect("manager");
        assert!(
            !manager
                .apply_auto_promote_transition(
                    AutoPromoteTransition::Promote,
                    true,
                    Some(false),
                    None
                )
                .await
        );
        assert_not_promoted(&manager).await;
        assert!(
            !manager
                .apply_auto_promote_transition(
                    AutoPromoteTransition::Demote,
                    true,
                    Some(false),
                    None
                )
                .await
        );
        assert_not_promoted(&manager).await;
    }

    #[tokio::test]
    async fn auto_promotion_withheld_when_upload_cap_too_small_or_disabled() {
        let manager = PubSubManager::new(
            auto_promote_test_node(Some(0.1)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        assert!(
            !manager
                .apply_auto_promote_transition(
                    AutoPromoteTransition::Promote,
                    true,
                    None,
                    Some(0.1)
                )
                .await
        );
        assert_not_promoted(&manager).await;
        assert!(
            !manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, false, None, None)
                .await
        );
        assert_not_promoted(&manager).await;
    }

    async fn assert_not_promoted(manager: &PubSubManager) {
        let snap = manager.participation_snapshot();
        assert_eq!(snap.mode, ParticipationMode::Leaf);
        assert_eq!(snap.reason, "default_leaf");
        assert!(!snap.auto_promoted);
        assert!(!relay_serving(manager).await);
    }

    #[tokio::test]
    async fn configured_full_backbone_stays_uncapped_pass_through() {
        let full_cap =
            crate::network::upload_cap::resolve_max_upload_mbps(None, ParticipationMode::Full);
        let mut manager = PubSubManager::new_with_participation(
            auto_promote_test_node(full_cap).await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "seed",
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                participation: ParticipationMode::Full,
                byte_policy: LeafBytePolicy::ShedNormal,
                leaf_egress_hard_bytes_per_sec: 100_000,
                ..GossipConfig::default()
            })
            .await
            .expect("configure");

        let mut tracker = crate::gossip::PublicAutoPromoteTracker::new(true, true);
        for _ in 0..(crate::gossip::participation::AUTO_PROMOTE_POSITIVE_THRESHOLD + 2) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        for transition in [
            AutoPromoteTransition::Promote,
            AutoPromoteTransition::Demote,
            AutoPromoteTransition::None,
        ] {
            assert!(
                !manager
                    .apply_auto_promote_transition(transition, true, None, None)
                    .await
            );
        }

        assert_eq!(manager.participation(), ParticipationMode::Full);
        assert!(!manager.participation_snapshot().auto_promoted);
        assert_eq!(manager.participation_snapshot().reason, "seed");
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ObserveOnly);
        let budget = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(budget["applies_to_leaf"], false);
        assert_eq!(budget["auto_promoted_budget"], false);
        assert_eq!(budget["byte_policy"], "observe_only");
        assert!(!leaf_refuses_unsubscribed_passthrough(
            manager.participation(),
            false,
            MessageKind::Eager
        ));
        let status = manager.network.upload_cap_status();
        assert!(!status.enabled);
        assert_eq!(status.max_upload_mbps, None);
    }

    #[test]
    fn auto_promoted_egress_plan_applies_s2_rules() {
        let default_leaf = GossipConfig::default();
        let plan = auto_promoted_egress_plan(&default_leaf);
        assert_eq!(
            plan.config.soft_bytes_per_second,
            AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC
        );
        assert_eq!(
            plan.config.hard_bytes_per_second,
            AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC
        );
        assert_eq!(plan.config.policy, BytePolicy::ShedNormal);
        assert!(plan.config.burst_bytes >= MAX_LEAF_GOSSIP_FRAME_BYTES as u64);
        assert!(plan.auto_promoted_budget);
        assert!(!plan.below_promoted_floor);

        // Unmetered Leaf (hard == 0, even with shed_normal and small burst) gets 256/512 KiB/s.
        let unmetered = GossipConfig {
            byte_policy: LeafBytePolicy::ShedNormal,
            leaf_egress_soft_bytes_per_sec: 0,
            leaf_egress_hard_bytes_per_sec: 0,
            leaf_egress_burst_bytes: 1,
            ..GossipConfig::default()
        };
        let plan = auto_promoted_egress_plan(&unmetered);
        assert_eq!(
            plan.config.soft_bytes_per_second,
            AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC
        );
        assert_eq!(
            plan.config.hard_bytes_per_second,
            AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC
        );
        assert_eq!(plan.config.burst_bytes, MAX_LEAF_GOSSIP_FRAME_BYTES as u64);
        assert_eq!(plan.config.policy, BytePolicy::ShedNormal);
        assert!(plan.auto_promoted_budget);
        assert!(!plan.below_promoted_floor);

        // Explicit shed_normal below 256/512 KiB/s keeps operator budget and flags below_floor.
        let mac_profile = GossipConfig {
            byte_policy: LeafBytePolicy::ShedNormal,
            leaf_egress_soft_bytes_per_sec: 128 * 1024,
            leaf_egress_hard_bytes_per_sec: 256 * 1024,
            ..GossipConfig::default()
        };
        let plan = auto_promoted_egress_plan(&mac_profile);
        assert_eq!(plan.config.soft_bytes_per_second, 128 * 1024);
        assert_eq!(plan.config.hard_bytes_per_second, 256 * 1024);
        assert_eq!(plan.config.policy, BytePolicy::ShedNormal);
        assert!(!plan.auto_promoted_budget);
        assert!(plan.below_promoted_floor);

        // Explicit shed_normal at or above 256/512 KiB/s keeps operator budget with no warning.
        let high_explicit = GossipConfig {
            byte_policy: LeafBytePolicy::ShedNormal,
            leaf_egress_soft_bytes_per_sec: 512 * 1024,
            leaf_egress_hard_bytes_per_sec: 1024 * 1024,
            ..GossipConfig::default()
        };
        let plan = auto_promoted_egress_plan(&high_explicit);
        assert_eq!(plan.config.soft_bytes_per_second, 512 * 1024);
        assert_eq!(plan.config.hard_bytes_per_second, 1024 * 1024);
        assert_eq!(plan.config.policy, BytePolicy::ShedNormal);
        assert!(!plan.auto_promoted_budget);
        assert!(!plan.below_promoted_floor);
    }

    #[tokio::test]
    async fn auto_promotion_installs_and_restores_256_512_shed_normal_budget() {
        let leaf_cap =
            crate::network::upload_cap::resolve_max_upload_mbps(None, ParticipationMode::Leaf);
        let mut manager = PubSubManager::new(
            auto_promote_test_node(leaf_cap).await,
            test_support::signing_context(),
        )
        .expect("manager");
        let default_cfg = GossipConfig::default();
        manager
            .configure_egress(&default_cfg)
            .await
            .expect("configure default leaf");

        let before = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(before["byte_policy"], "observe_only");
        assert_eq!(before["byte_policy_requested"], "observe_only");
        assert_eq!(before["auto_promoted_budget"], false);
        assert_eq!(
            before["leaf_egress_soft_bytes_per_sec"],
            default_cfg.leaf_egress_soft_bytes_per_sec
        );
        assert_eq!(
            before["leaf_egress_hard_bytes_per_sec"],
            default_cfg.leaf_egress_hard_bytes_per_sec
        );

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
        let promoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(promoted["byte_policy"], "shed_normal");
        assert_eq!(promoted["byte_policy_requested"], "observe_only");
        assert_eq!(promoted["auto_promoted_budget"], true);
        assert_eq!(
            promoted["leaf_egress_soft_bytes_per_sec"],
            AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC
        );
        assert_eq!(
            promoted["leaf_egress_hard_bytes_per_sec"],
            AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC
        );
        let active = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("active promoted egress config");
        assert_eq!(
            active.soft_bytes_per_second,
            AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC
        );
        assert_eq!(
            active.hard_bytes_per_second,
            AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC
        );
        assert_eq!(active.policy, BytePolicy::ShedNormal);
        assert_eq!(
            manager.network.upload_cap_status().cap_bytes_per_sec,
            375_000
        );
        let quota = manager
            .network
            .relay_service_quota()
            .await
            .expect("relay quota");
        assert_eq!(quota.max_global_bytes_per_sec, 250_000);

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Demote, true, None, None)
                .await
        );
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ObserveOnly);
        let demoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(demoted["byte_policy"], "observe_only");
        assert_eq!(demoted["byte_policy_requested"], "observe_only");
        assert_eq!(demoted["auto_promoted_budget"], false);
        assert_eq!(
            demoted["leaf_egress_soft_bytes_per_sec"],
            default_cfg.leaf_egress_soft_bytes_per_sec
        );
        assert_eq!(
            demoted["leaf_egress_hard_bytes_per_sec"],
            default_cfg.leaf_egress_hard_bytes_per_sec
        );
        let restored = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("restored baseline egress config");
        assert_eq!(
            restored.soft_bytes_per_second,
            default_cfg.leaf_egress_soft_bytes_per_sec
        );
        assert_eq!(
            restored.hard_bytes_per_second,
            default_cfg.leaf_egress_hard_bytes_per_sec
        );
        assert_eq!(restored.policy, BytePolicy::ObserveOnly);
    }

    #[tokio::test]
    async fn auto_promotion_keeps_explicit_shed_normal_budget() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(3.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                byte_policy: LeafBytePolicy::ShedNormal,
                leaf_egress_soft_bytes_per_sec: 128 * 1024,
                leaf_egress_hard_bytes_per_sec: 256 * 1024,
                ..GossipConfig::default()
            })
            .await
            .expect("configure explicit shed_normal");

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
        let promoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(promoted["byte_policy"], "shed_normal");
        assert_eq!(promoted["byte_policy_requested"], "shed_normal");
        assert_eq!(promoted["auto_promoted_budget"], false);
        assert_eq!(promoted["leaf_egress_soft_bytes_per_sec"], 128 * 1024);
        assert_eq!(promoted["leaf_egress_hard_bytes_per_sec"], 256 * 1024);
        let active = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("active explicit egress config");
        assert_eq!(active.soft_bytes_per_second, 128 * 1024);
        assert_eq!(active.hard_bytes_per_second, 256 * 1024);
        assert_eq!(active.policy, BytePolicy::ShedNormal);

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Demote, true, None, None)
                .await
        );
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
        let demoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(demoted["auto_promoted_budget"], false);
        assert_eq!(demoted["leaf_egress_soft_bytes_per_sec"], 128 * 1024);
        assert_eq!(demoted["leaf_egress_hard_bytes_per_sec"], 256 * 1024);
    }

    #[tokio::test]
    async fn auto_promotion_installs_budget_when_baseline_hard_is_zero_and_restores_on_demote() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(3.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                byte_policy: LeafBytePolicy::ObserveOnly,
                leaf_egress_soft_bytes_per_sec: 0,
                leaf_egress_hard_bytes_per_sec: 0,
                leaf_egress_burst_bytes: 1,
                ..GossipConfig::default()
            })
            .await
            .expect("configure unmetered leaf");

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
        let promoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(promoted["auto_promoted_budget"], true);
        assert_eq!(
            promoted["leaf_egress_soft_bytes_per_sec"],
            AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC
        );
        assert_eq!(
            promoted["leaf_egress_hard_bytes_per_sec"],
            AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC
        );

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Demote, true, None, None)
                .await
        );
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ObserveOnly);
        let demoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(demoted["auto_promoted_budget"], false);
        assert_eq!(demoted["leaf_egress_soft_bytes_per_sec"], 0);
        assert_eq!(demoted["leaf_egress_hard_bytes_per_sec"], 0);
    }

    #[tokio::test]
    async fn auto_promoted_sample_egress_uses_live_budget_without_false_exceed() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(3.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                byte_policy: LeafBytePolicy::ObserveOnly,
                leaf_egress_soft_bytes_per_sec: 1,
                leaf_egress_hard_bytes_per_sec: 2,
                ..GossipConfig::default()
            })
            .await
            .expect("configure tiny observe-only leaf");

        let peer = PeerId::new([0x44; 32]);
        *manager.transport.recorder.lock().unwrap() = Some(super::super::egress::Recorder {
            peers: vec![peer],
            sends: Vec::new(),
        });
        let topic = "x0x.autopromote.live.meter.v1";
        let _sub = manager.subscribe(topic.to_string()).await;
        manager
            .set_topic_peers_for_test(TopicId::from_entity(topic.as_bytes()), vec![peer])
            .await;

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        manager
            .publish(
                topic.to_string(),
                Bytes::from_static(b"promoted-meter-check"),
            )
            .await
            .expect("publish");
        manager.sample_egress();
        let promoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert!(
            promoted["subscribed_outbound_bytes_per_sec_60s"]
                .as_f64()
                .unwrap_or(0.0)
                > 2.0,
            "outbound rate must exceed baseline 2 B/s"
        );
        assert_eq!(promoted["egress_budget_soft_exceeded"], 0);
        assert_eq!(promoted["egress_budget_hard_exceeded"], 0);

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Demote, true, None, None)
                .await
        );
        manager.sample_egress();
        let demoted = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(demoted["egress_budget_soft_exceeded"], 1);
        assert_eq!(demoted["egress_budget_hard_exceeded"], 1);
    }

    #[tokio::test]
    async fn auto_promotion_fails_closed_when_egress_budget_rejected_and_retries() {
        let leaf_cap =
            crate::network::upload_cap::resolve_max_upload_mbps(None, ParticipationMode::Leaf);
        let mut manager = PubSubManager::new(
            auto_promote_test_node(leaf_cap).await,
            test_support::signing_context(),
        )
        .expect("manager");
        let default_cfg = GossipConfig::default();
        manager
            .configure_egress(&default_cfg)
            .await
            .expect("configure default leaf");
        manager
            .reject_runtime_leaf_egress
            .store(true, Ordering::Relaxed);

        let mut tracker = crate::gossip::PublicAutoPromoteTracker::new(true, false);
        for _ in 0..(crate::gossip::participation::AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        let transition = tracker.tick(true);
        assert_eq!(transition, AutoPromoteTransition::Promote);

        let applied = manager
            .apply_auto_promote_transition(transition, true, None, None)
            .await;
        assert!(!applied);
        tracker.revert_promote();
        assert!(!tracker.is_promoted());

        let snap = manager.participation_snapshot();
        assert_eq!(snap.mode, ParticipationMode::Leaf);
        assert_eq!(snap.reason, "default_leaf");
        assert!(!snap.auto_promoted);
        assert!(snap
            .auto_promote_blocked_reason
            .as_deref()
            .is_some_and(|r| r.contains("leaf_egress_rejected")));
        assert!(!relay_serving(&manager).await);
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ObserveOnly);
        let budget = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(budget["auto_promoted_budget"], false);
        assert_eq!(budget["byte_policy"], "observe_only");
        assert_eq!(
            budget["leaf_egress_soft_bytes_per_sec"],
            default_cfg.leaf_egress_soft_bytes_per_sec
        );
        assert_eq!(
            budget["leaf_egress_hard_bytes_per_sec"],
            default_cfg.leaf_egress_hard_bytes_per_sec
        );
        assert!(manager.network.upload_cap_status().enabled);
        assert_eq!(
            manager.network.upload_cap_status().cap_bytes_per_sec,
            375_000
        );

        // Once the rejection clears, a subsequent positive tick retries and promotes.
        manager
            .reject_runtime_leaf_egress
            .store(false, Ordering::Relaxed);
        let retry = tracker.tick(true);
        assert_eq!(retry, AutoPromoteTransition::Promote);
        assert!(
            manager
                .apply_auto_promote_transition(retry, true, None, None)
                .await
        );
        assert!(tracker.is_promoted());
        let promoted_snap = manager.participation_snapshot();
        assert_eq!(promoted_snap.mode, ParticipationMode::Leaf);
        assert_eq!(promoted_snap.reason, "auto_promoted_relay");
        assert!(promoted_snap.auto_promoted);
        assert_eq!(promoted_snap.auto_promote_blocked_reason, None);
        assert!(relay_serving(&manager).await);
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
        let promoted_budget = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(promoted_budget["auto_promoted_budget"], true);
        assert_eq!(promoted_budget["byte_policy"], "shed_normal");
        assert_eq!(
            promoted_budget["leaf_egress_soft_bytes_per_sec"],
            AUTO_PROMOTED_EGRESS_SOFT_BYTES_PER_SEC
        );
        assert_eq!(
            promoted_budget["leaf_egress_hard_bytes_per_sec"],
            AUTO_PROMOTED_EGRESS_HARD_BYTES_PER_SEC
        );
        assert!(manager.network.upload_cap_status().enabled);
        assert_eq!(
            manager.network.upload_cap_status().cap_bytes_per_sec,
            375_000
        );
    }

    #[tokio::test]
    async fn auto_promotion_fails_closed_when_explicit_shed_normal_budget_rejected() {
        let leaf_cap =
            crate::network::upload_cap::resolve_max_upload_mbps(None, ParticipationMode::Leaf);
        let mut manager = PubSubManager::new(
            auto_promote_test_node(leaf_cap).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager.egress_config = GossipConfig {
            byte_policy: LeafBytePolicy::ShedNormal,
            leaf_egress_soft_bytes_per_sec: 128 * 1024,
            leaf_egress_hard_bytes_per_sec: 256 * 1024,
            ..GossipConfig::default()
        };
        manager
            .reject_runtime_leaf_egress
            .store(true, Ordering::Relaxed);

        assert!(
            !manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        let snap = manager.participation_snapshot();
        assert_eq!(snap.mode, ParticipationMode::Leaf);
        assert_eq!(snap.reason, "default_leaf");
        assert!(!snap.auto_promoted);
        assert!(snap
            .auto_promote_blocked_reason
            .as_deref()
            .is_some_and(|r| r.contains("leaf_egress_rejected")));
        assert!(!relay_serving(&manager).await);
        assert!(manager.network.upload_cap_status().enabled);
        assert_eq!(
            manager.network.upload_cap_status().cap_bytes_per_sec,
            375_000
        );

        manager
            .reject_runtime_leaf_egress
            .store(false, Ordering::Relaxed);
        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        let promoted_snap = manager.participation_snapshot();
        assert!(promoted_snap.auto_promoted);
        assert_eq!(promoted_snap.reason, "auto_promoted_relay");
        assert_eq!(promoted_snap.auto_promote_blocked_reason, None);
        assert!(relay_serving(&manager).await);
        let promoted_budget = manager.egress_diagnostics()["egress_budget"].clone();
        assert_eq!(promoted_budget["auto_promoted_budget"], false);
        assert_eq!(promoted_budget["byte_policy"], "shed_normal");
        assert_eq!(
            promoted_budget["leaf_egress_soft_bytes_per_sec"],
            128 * 1024
        );
        assert_eq!(
            promoted_budget["leaf_egress_hard_bytes_per_sec"],
            256 * 1024
        );
        assert_eq!(
            manager.network.upload_cap_status().cap_bytes_per_sec,
            375_000
        );
    }

    #[tokio::test]
    async fn sync_leaf_egress_never_switches_observe_only_to_shed_normal() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(2.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        let default_cfg = GossipConfig::default();
        manager
            .configure_egress(&default_cfg)
            .await
            .expect("configure default leaf");

        manager.sync_leaf_egress_to_upload_cap(Some(125_000));
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ObserveOnly);
        let active = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("active egress");
        assert_eq!(active.policy, BytePolicy::ObserveOnly);
        assert_eq!(
            active.hard_bytes_per_second,
            default_cfg.leaf_egress_hard_bytes_per_sec
        );
    }

    #[tokio::test]
    async fn sync_leaf_egress_clamps_explicit_shed_normal_and_restores() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(2.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig {
                byte_policy: LeafBytePolicy::ShedNormal,
                leaf_egress_soft_bytes_per_sec: 150_000,
                leaf_egress_hard_bytes_per_sec: 262_144,
                ..GossipConfig::default()
            })
            .await
            .expect("configure shed_normal leaf");

        manager.sync_leaf_egress_to_upload_cap(Some(125_000));
        let clamped = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("clamped egress");
        assert_eq!(clamped.policy, BytePolicy::ShedNormal);
        assert_eq!(clamped.hard_bytes_per_second, 125_000);
        assert_eq!(clamped.soft_bytes_per_second, 125_000);

        manager.sync_leaf_egress_to_upload_cap(Some(250_000));
        let raised = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("raised egress");
        assert_eq!(raised.hard_bytes_per_second, 250_000);
        assert_eq!(raised.soft_bytes_per_second, 150_000);

        manager.sync_leaf_egress_to_upload_cap(None);
        let restored = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("restored egress");
        assert_eq!(restored.hard_bytes_per_second, 262_144);
        assert_eq!(restored.soft_bytes_per_second, 150_000);
    }

    #[tokio::test]
    async fn auto_promotion_clamps_promoted_shed_normal_when_site_budget_explicit() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(3.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig::default())
            .await
            .expect("configure observe_only leaf");

        manager.network.upload_cap().apply_site_budget(
            crate::network::upload_cap::SiteBudgetUpdate {
                effective_mbps: Some(1.0),
                site_max_upload_mbps: Some(2.0),
                site_max_explicit: true,
                site_peer_count: 2,
                site_min_peers: 2,
                site_effective_peers: 2,
                site_cap_active: true,
            },
        );

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        let promoted = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("promoted egress");
        assert_eq!(promoted.policy, BytePolicy::ShedNormal);
        assert_eq!(promoted.hard_bytes_per_second, 125_000);
        assert_eq!(promoted.soft_bytes_per_second, 125_000);

        manager.sync_leaf_egress_to_upload_cap(Some(83_333));
        let reclamped = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("reclamped egress");
        assert_eq!(reclamped.hard_bytes_per_second, 83_333);
        assert_eq!(reclamped.soft_bytes_per_second, 83_333);

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Demote, true, None, None)
                .await
        );
        let demoted = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("demoted egress");
        assert_eq!(demoted.policy, BytePolicy::ObserveOnly);
    }

    #[tokio::test]
    async fn auto_promotion_default_leaf_with_site_max_unset_keeps_512kib_egress_at_n3() {
        let mut manager = PubSubManager::new(
            auto_promote_test_node(Some(3.0)).await,
            test_support::signing_context(),
        )
        .expect("manager");
        manager
            .configure_egress(&GossipConfig::default())
            .await
            .expect("configure default leaf");

        manager.network.upload_cap().apply_site_budget(
            crate::network::upload_cap::SiteBudgetUpdate {
                effective_mbps: Some(8.0 / 3.0),
                site_max_upload_mbps: Some(8.0),
                site_max_explicit: false,
                site_peer_count: 3,
                site_min_peers: 1,
                site_effective_peers: 3,
                site_cap_active: true,
            },
        );
        assert_eq!(manager.network.upload_cap().site_egress_clamp_bps(), None);

        assert!(
            manager
                .apply_auto_promote_transition(AutoPromoteTransition::Promote, true, None, None)
                .await
        );
        let promoted = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("promoted egress");
        assert_eq!(promoted.policy, BytePolicy::ShedNormal);
        assert_eq!(promoted.soft_bytes_per_second, 262_144);
        assert_eq!(promoted.hard_bytes_per_second, 524_288);

        manager
            .sync_leaf_egress_to_upload_cap(manager.network.upload_cap().site_egress_clamp_bps());
        let after_tick = manager
            .active_egress_config
            .read()
            .unwrap()
            .expect("post-tick egress");
        assert_eq!(after_tick.policy, BytePolicy::ShedNormal);
        assert_eq!(after_tick.soft_bytes_per_second, 262_144);
        assert_eq!(after_tick.hard_bytes_per_second, 524_288);
    }

    #[tokio::test]
    async fn topic_subscription_query_by_id() {
        let manager = PubSubManager::new(test_node().await, test_support::signing_context())
            .expect("manager");
        let topic_name = "auto-promote-test-topic";
        let topic_id = *TopicId::from_entity(topic_name.as_bytes()).as_bytes();

        assert!(!manager.is_topic_subscribed_by_id(&topic_id));

        let _sub = manager.subscribe(topic_name.to_string()).await;
        assert!(manager.is_topic_subscribed_by_id(&topic_id));

        let ids = manager.subscribed_topic_ids_snapshot();
        assert!(ids.contains(&topic_id));
    }

    #[tokio::test]
    async fn set_participation_reconfigures_leaf_egress_byte_policy_round_trip() {
        let mut manager = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Leaf,
            "default_leaf",
        )
        .expect("manager");
        let cfg = GossipConfig {
            participation: ParticipationMode::Leaf,
            byte_policy: LeafBytePolicy::ShedNormal,
            leaf_egress_hard_bytes_per_sec: 100_000,
            ..GossipConfig::default()
        };
        manager.configure_egress(&cfg).await.expect("configure");
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);

        manager
            .set_participation(ParticipationMode::Full, "operator_relay")
            .await;
        assert_eq!(manager.participation(), ParticipationMode::Full);
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ObserveOnly);

        manager
            .set_participation(ParticipationMode::Leaf, "default_leaf")
            .await;
        assert_eq!(manager.participation(), ParticipationMode::Leaf);
        assert_eq!(manager.effective_byte_policy(), LeafBytePolicy::ShedNormal);
    }

    fn sign_test_envelope(
        topic: &str,
        payload: &[u8],
        ctx: &SigningContext,
        version: SignedVersion,
    ) -> Bytes {
        let payload_bytes = Bytes::copy_from_slice(payload);
        let to_sign = version
            .signing_payload(ctx.agent_id.as_bytes(), topic.as_bytes(), &payload_bytes)
            .expect("signing payload");
        let sig = ctx.sign(&to_sign).expect("sign");
        encode_signed(
            version,
            &ctx.agent_id,
            &ctx.public_key_bytes,
            &sig,
            topic,
            &payload_bytes,
        )
        .expect("encode signed")
    }

    #[tokio::test]
    async fn inject_carrier_payload_accepts_v2_and_v3_and_rejects_unsigned_tampered_and_mismatch() {
        let relay = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("relay");
        let author_kp = crate::identity::AgentKeypair::generate().expect("author kp");
        let author_ctx = SigningContext::from_keypair(&author_kp);
        let topic = "wave-c.carrier.test";
        let topic_id = *TopicId::from_entity(topic.as_bytes()).as_bytes();

        let v2_env = sign_test_envelope(topic, b"hello-v2", &author_ctx, SignedVersion::V2);
        let v3_env = sign_test_envelope(topic, b"hello-v3", &author_ctx, SignedVersion::V3);

        let dec_v2 = decode_verified_signed_envelope(&v2_env).expect("decode v2");
        assert_eq!(dec_v2.sender, Some(author_kp.agent_id()));
        assert_eq!(dec_v2.topic, topic);
        let dec_v3 = decode_verified_signed_envelope(&v3_env).expect("decode v3");
        assert_eq!(dec_v3.sender, Some(author_kp.agent_id()));
        assert_eq!(dec_v3.topic, topic);

        relay
            .inject_carrier_payload(&topic_id, v2_env.clone())
            .await
            .expect("valid v2 injects");
        relay
            .inject_carrier_payload(&topic_id, v3_env.clone())
            .await
            .expect("valid v3 injects");

        let v1_bytes = Bytes::from_static(&[0x01, 0x00, 0x04, b't', b'e', b's', b't', b'x']);
        assert!(relay
            .inject_carrier_payload(&topic_id, v1_bytes)
            .await
            .is_err());

        let mut tampered = v2_env.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(relay
            .inject_carrier_payload(&topic_id, Bytes::from(tampered))
            .await
            .is_err());

        let wrong_topic_id = *TopicId::from_entity(b"wave-c.other.topic").as_bytes();
        assert!(relay
            .inject_carrier_payload(&wrong_topic_id, v2_env)
            .await
            .is_err());
        assert!(relay
            .inject_carrier_payload(&wrong_topic_id, v3_env)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn leaf_protocol_end_to_end_push_tap_dedupe_topic_binding_and_lightpush() {
        use crate::leaf_protocol::{
            leaf_topic_id, LeafFilterMessage, LeafFilterOp, LeafFilterStatus, LeafLightPushMessage,
            LeafLightPushStatus, LeafProtocolHandle,
        };

        let relay = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Full,
            "operator_relay",
        )
        .expect("relay");
        let leaf = PubSubManager::new_with_participation(
            test_node().await,
            test_support::signing_context(),
            None,
            ParticipationMode::Leaf,
            "default_leaf",
        )
        .expect("leaf");

        let topic = "wave-c.leaf.e2e.topic";
        let tid_bytes = leaf_topic_id(topic);
        let tid = TopicId::new(tid_bytes);

        let mut leaf_sub = leaf.subscribe(topic.to_string()).await;
        assert!(leaf.is_topic_subscribed_by_id(&tid_bytes));
        assert!(!relay.is_topic_subscribed_by_id(&tid_bytes));

        let relay_handle = LeafProtocolHandle::new();
        let leaf_handle = LeafProtocolHandle::new();
        let relay_id = crate::identity::AgentId([0x11; 32]);
        let leaf_id = crate::identity::AgentId([0x22; 32]);
        let now = Instant::now();

        assert!(matches!(
            leaf_handle
                .registry
                .lock()
                .expect("reg")
                .handle_filter_request(
                    leaf.participation(),
                    relay_id,
                    1,
                    LeafFilterOp::Subscribe {
                        topics: vec![tid_bytes],
                        lease_secs: 300,
                    },
                    now,
                ),
            LeafFilterMessage::Response {
                status: LeafFilterStatus::NotFullRelay,
                ..
            }
        ));

        let sub_op = LeafFilterOp::Subscribe {
            topics: vec![tid_bytes],
            lease_secs: 300,
        };
        leaf_handle
            .client
            .lock()
            .expect("client")
            .register_pending_op(2, relay_id, &sub_op, now);
        let sub_resp = relay_handle
            .registry
            .lock()
            .expect("reg")
            .handle_filter_request(relay.participation(), leaf_id, 2, sub_op, now);
        relay_handle.sync_has_subscribers(now);
        let LeafFilterMessage::Response {
            request_id,
            status,
            active_topic_count,
            lease_secs,
        } = sub_resp
        else {
            panic!("expected filter response");
        };
        assert_eq!(status, LeafFilterStatus::Accepted);
        assert!(leaf_handle.client.lock().expect("client").handle_response(
            relay_id,
            request_id,
            status,
            active_topic_count,
            lease_secs,
            now,
        ));

        let (tap_tx, mut tap_rx) = tokio::sync::mpsc::channel(16);
        relay.install_leaf_push_tap(
            tap_tx,
            Arc::clone(&relay_handle.metrics.push_dropped_full),
            Arc::clone(&relay_handle.has_leaf_subscribers),
        );

        let author_kp = crate::identity::AgentKeypair::generate().expect("author");
        let author_ctx = SigningContext::from_keypair(&author_kp);
        let v3_env =
            sign_test_envelope(topic, b"origin-v3-payload", &author_ctx, SignedVersion::V3);
        let action = relay.relay_fanout.verdict_for_test(&tid, &v3_env);
        assert_eq!(action, saorsa_gossip_pubsub::ValidationAction::LazyForward);
        let (tapped_tid, tapped_payload, exclude) = tap_rx.try_recv().expect("tap fired");
        assert_eq!(tapped_tid, tid_bytes);
        assert!(exclude.is_none());

        let matched = relay_handle
            .registry
            .lock()
            .expect("reg")
            .matching_leaves(&tapped_tid, now);
        assert_eq!(matched, vec![leaf_id]);
        let push_bytes = LeafFilterMessage::Push {
            topic_id: tapped_tid,
            payload: tapped_payload.to_vec(),
        }
        .encode()
        .expect("encode push");

        let LeafFilterMessage::Push {
            topic_id: rx_tid,
            payload: rx_payload,
        } = LeafFilterMessage::decode(&push_bytes).expect("decode push")
        else {
            panic!("expected Push");
        };
        let decoded = decode_verified_signed_envelope(&rx_payload).expect("verify v3 push");
        assert_eq!(
            *TopicId::from_entity(decoded.topic.as_bytes()).as_bytes(),
            rx_tid
        );
        assert!(leaf.claim_leaf_push_delivery(&rx_payload, now));
        let digest = *blake3::hash(&rx_payload).as_bytes();
        let outcome = leaf
            .deliver_terminal_local(
                TopicId::new(rx_tid),
                decoded.sender.expect("origin"),
                decoded.sender_public_key.unwrap_or_default(),
                decoded.payload.clone(),
                digest,
            )
            .await;
        assert_eq!(outcome, TerminalLocalDelivery::Delivered(1));

        assert!(!leaf.claim_leaf_push_delivery(&rx_payload, now));

        let received = leaf_sub.recv().await.expect("leaf received push");
        assert_eq!(received.sender, Some(author_kp.agent_id()));
        assert_eq!(received.payload.as_ref(), b"origin-v3-payload");
        assert!(received.raw_envelope.is_none());

        let slot = leaf.live_topic_delivery(tid).expect("live slot");
        let env = ForwardEnv {
            stats: &leaf.stats,
            contacts: &leaf.contacts,
            revocation_set: &leaf.revocation_set,
            group_identity: &leaf.group_identity,
            sub_topic: topic,
            local_agent: Some(leaf.signing.agent_id),
            leaf_push_dedupe: &leaf.leaf_push_dedupe,
        };
        forward_plumtree_payload(&slot, &env, v3_env.clone(), None).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), leaf_sub.recv())
                .await
                .is_err()
        );

        let v2_env = sign_test_envelope(topic, b"plumtree-first", &author_ctx, SignedVersion::V2);
        forward_plumtree_payload(&slot, &env, v2_env.clone(), None).await;
        let first = leaf_sub.recv().await.expect("plumtree delivered");
        assert_eq!(first.payload.as_ref(), b"plumtree-first");
        assert!(!leaf.claim_leaf_push_delivery(&v2_env, now));

        let ltp_env =
            sign_test_envelope(topic, b"leaf-lightpush-v2", &author_ctx, SignedVersion::V2);
        let ltp_bytes = LeafLightPushMessage::Request {
            request_id: 7,
            topic: topic.to_string(),
            payload: ltp_env.to_vec(),
        }
        .encode()
        .expect("encode ltp");
        let LeafLightPushMessage::Request {
            request_id: ltp_id,
            topic: ltp_topic,
            payload: ltp_payload,
        } = LeafLightPushMessage::decode(&ltp_bytes).expect("decode ltp")
        else {
            panic!("expected LightPush Request");
        };
        let verified_ltp =
            decode_verified_signed_envelope(&ltp_payload).expect("origin verified ltp");
        assert_eq!(verified_ltp.topic, ltp_topic);
        let admit = relay_handle.registry.lock().expect("reg").admit_lightpush(
            relay.participation(),
            leaf_id,
            ltp_id,
            &ltp_topic,
            &ltp_payload,
            now,
        );
        assert!(matches!(
            admit,
            Ok(LeafLightPushMessage::Response {
                status: LeafLightPushStatus::Accepted,
                ..
            })
        ));
        relay
            .inject_carrier_payload(&leaf_topic_id(&ltp_topic), Bytes::from(ltp_payload))
            .await
            .expect("verbatim lightpush injects");
    }
}

#[cfg(test)]
mod publish_with_target_tests {
    use super::*;
    use crate::network::upload_cap::UploadClass;
    use crate::network::NetworkConfig;

    async fn loopback_node() -> Arc<NetworkNode> {
        Arc::new(
            NetworkNode::new(
                NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .expect("loopback node"),
        )
    }

    #[tokio::test]
    async fn publish_with_target_keeps_envelope_priority_class_and_stats() {
        let node = loopback_node().await;
        let ctx = test_support::signing_context();
        let manager = PubSubManager::new(node, Arc::clone(&ctx)).expect("manager");
        assert_eq!(manager.participation(), ParticipationMode::Leaf);

        let topic = crate::REVOCATION_TOPIC.to_string();
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let payload = Bytes::from(
            crate::revocation::encode_empty_set_statement().expect("empty-set statement"),
        );

        let mut sub = manager.subscribe(topic.clone()).await;

        let stats_before = manager.stats();
        let publish_env = manager
            .publish_and_get_envelope(topic.clone(), payload.clone())
            .await
            .expect("ordinary publish")
            .expect("non-local envelope");
        let _ordinary_rx = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("ordinary local delivery")
            .expect("sub open");

        let pause_entered = Arc::new(tokio::sync::Barrier::new(2));
        let pause_release = Arc::new(tokio::sync::Barrier::new(2));
        *manager.after_producer_pause.lock().expect("pause lock") =
            Some((Arc::clone(&pause_entered), Arc::clone(&pause_release)));

        let target_peer = PeerId::new([0xAA; 32]);
        let manager_task = {
            let topic = topic.clone();
            let payload = payload.clone();
            async {
                manager
                    .publish_with_target(topic, payload, target_peer, Duration::from_secs(4))
                    .await
            }
        };
        let observer = async {
            tokio::time::timeout(Duration::from_secs(2), pause_entered.wait())
                .await
                .expect("producer_drain must run on publish_with_target");
            pause_release.wait().await;
        };
        let (outcome, ()) = tokio::join!(manager_task, observer);
        *manager.after_producer_pause.lock().expect("pause lock") = None;

        let outcome = outcome.expect("targeted publish");
        assert_ne!(
            outcome,
            TargetedPublishOutcome::Sent,
            "unconnected peer cannot report Sent"
        );

        let targeted_rx = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .expect("targeted local delivery")
            .expect("sub open");
        let targeted_env = targeted_rx
            .raw_envelope
            .expect("targeted publish must carry V2 envelope");

        let decoded_pub = decode_v2(&publish_env).expect("decode publish envelope");
        let decoded_tgt = decode_v2(&targeted_env).expect("decode targeted envelope");
        assert!(decoded_pub.verified && decoded_tgt.verified);
        assert_eq!(decoded_tgt.topic, decoded_pub.topic);
        assert_eq!(decoded_tgt.sender, decoded_pub.sender);
        assert_eq!(decoded_tgt.sender_public_key, decoded_pub.sender_public_key);
        assert_eq!(decoded_tgt.payload, decoded_pub.payload);
        assert_eq!(targeted_env[0], 0x02, "inner V2 format preserved");

        assert_eq!(
            manager.topic_priority_for(&topic_id),
            TopicPriority::Critical
        );
        let env_hash = *blake3::hash(targeted_env.as_ref()).as_bytes();
        assert_eq!(
            manager
                .network
                .upload_cap()
                .lookup_local_publish_class(&env_hash),
            Some(UploadClass::NeverWait),
            "targeted revocation publish must record NeverWait keyed by blake3(encoded)"
        );
        assert!(
            manager
                .publisher_topics
                .allows_iwant(&topic_id, Instant::now()),
            "Leaf publisher_topics must be recorded so later IWANTs pass"
        );
        assert!(
            manager.relay_fanout.registered_topics() > 0,
            "initialize_topic_peers must register topic with relay_fanout"
        );
        assert_eq!(
            manager.stats().publish_total,
            stats_before.publish_total + 2,
            "publish_total must count targeted publish identically to publish()"
        );
    }

    #[tokio::test]
    async fn publish_with_target_skips_legacy_target_under_publish_v3() {
        let node = loopback_node().await;
        let ctx = test_support::signing_context();
        let manager = PubSubManager::new(node, ctx).expect("manager");
        manager
            .plumtree
            .set_content_bound_msg_id_policy(SgContentBoundMsgIdPolicy::PublishV3);

        let legacy_peer = PeerId::new([0xBB; 32]);
        let before = manager.plumtree.wave2_stats().v3_egress_skipped_legacy;
        let outcome = manager
            .publish_with_target(
                crate::REVOCATION_V2_TOPIC.to_string(),
                Bytes::from_static(b"v2-payload"),
                legacy_peer,
                Duration::from_secs(4),
            )
            .await
            .expect("publish_with_target");
        assert_eq!(
            outcome,
            TargetedPublishOutcome::Failed,
            "legacy peer without CAP_CONTENT_BOUND_MSG_ID must fail v3 targeted egress"
        );
        let after = manager.plumtree.wave2_stats().v3_egress_skipped_legacy;
        assert!(
            after > before,
            "v3_egress_skipped_legacy must increment: before={before}, after={after}"
        );
    }

    #[tokio::test]
    async fn publish_with_target_reaches_connected_loopback_peer_and_returns_sent() {
        let node_a = loopback_node().await;
        let node_b = loopback_node().await;
        let mut addr_b = node_b.bound_addr().await.expect("node_b bound");
        if addr_b.ip().is_unspecified() {
            addr_b.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        let peer_b = PeerId::new(node_b.peer_id().0);

        let runtime_a = crate::gossip::GossipRuntime::new(
            GossipConfig::default(),
            Arc::clone(&node_a),
            test_support::signing_context(),
        )
        .await
        .expect("runtime a");
        let runtime_b = crate::gossip::GossipRuntime::new(
            GossipConfig::default(),
            Arc::clone(&node_b),
            test_support::signing_context(),
        )
        .await
        .expect("runtime b");
        runtime_a.start().await.expect("start a");
        runtime_b.start().await.expect("start b");

        let mut sub_b = runtime_b
            .pubsub()
            .subscribe(crate::REVOCATION_TOPIC.to_string())
            .await;

        node_a.connect_addr(addr_b).await.expect("loopback connect");
        // Outlive saorsa-gossip 0.7.10's 1 Hz connected_peers_snapshot refresh.
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let statement = Bytes::from(
            crate::revocation::encode_empty_set_statement().expect("empty-set statement"),
        );
        let outcome = runtime_a
            .pubsub()
            .publish_with_target(
                crate::REVOCATION_TOPIC.to_string(),
                statement.clone(),
                peer_b,
                Duration::from_secs(4),
            )
            .await
            .expect("publish_with_target");
        assert_eq!(
            outcome,
            TargetedPublishOutcome::Sent,
            "settled connected peer must return Sent"
        );

        let delivered = tokio::time::timeout(Duration::from_secs(4), sub_b.recv())
            .await
            .expect("peer B must receive targeted revocation frame")
            .expect("sub B open");
        assert_eq!(delivered.payload, statement);
        assert!(delivered.verified);
    }

    #[tokio::test]
    async fn peer_rtt_reaches_plumtree_graft_timer_on_loopback() {
        async fn wait_for_event(pubsub: &PubSubManager, mut predicate: impl FnMut() -> bool) {
            loop {
                let notified = pubsub.transport.test_event_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if predicate() {
                    return;
                }
                notified.await;
            }
        }

        let node_a = loopback_node().await;
        let node_b = loopback_node().await;
        let mut addr_b = node_b.bound_addr().await.expect("node_b bound");
        if addr_b.ip().is_unspecified() {
            addr_b.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        let peer_b = PeerId::new(node_b.peer_id().0);

        // Connect before creating the gossip runtimes so the initial
        // connected-peers snapshot refresh observes the peer immediately.
        node_a.connect_addr(addr_b).await.expect("loopback connect");

        let runtime_a = crate::gossip::GossipRuntime::new(
            GossipConfig::default(),
            Arc::clone(&node_a),
            test_support::signing_context(),
        )
        .await
        .expect("runtime a");
        let runtime_b = crate::gossip::GossipRuntime::new(
            GossipConfig::default(),
            Arc::clone(&node_b),
            test_support::signing_context(),
        )
        .await
        .expect("runtime b");
        runtime_a.start().await.expect("start a");
        runtime_b.start().await.expect("start b");

        let topic = "x0x.test.peer-rtt.graft".to_string();
        let topic_id = TopicId::from_entity(topic.as_bytes());
        let mut sub_a = runtime_a.pubsub().subscribe(topic.clone()).await;
        let _sub_b = runtime_b.pubsub().subscribe(topic.clone()).await;

        tokio::time::timeout(
            Duration::from_secs(4),
            wait_for_event(runtime_a.pubsub(), || {
                runtime_a
                    .pubsub()
                    .transport
                    .peer_rtt_queries
                    .load(Ordering::Acquire)
                    > 0
            }),
        )
        .await
        .expect("runtime A connected-peers snapshot did not observe peer RTT within 4s");
        tokio::time::timeout(
            Duration::from_secs(4),
            wait_for_event(runtime_b.pubsub(), || {
                runtime_b
                    .pubsub()
                    .transport
                    .peer_rtt_queries
                    .load(Ordering::Acquire)
                    > 0
            }),
        )
        .await
        .expect("runtime B connected-peers snapshot did not observe peer RTT within 4s");

        runtime_b
            .pubsub()
            .publish(topic.clone(), Bytes::from_static(b"wave2-warmup"))
            .await
            .expect("warmup publish");
        let _warmup = tokio::time::timeout(Duration::from_secs(4), sub_a.recv())
            .await
            .expect("peer A receives warmup")
            .expect("sub A open");

        tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_event(runtime_a.pubsub(), || {
                runtime_a.pubsub().confirmed_wave2_session_count() > 0
            }),
        )
        .await
        .expect("Wave 2 capability handshake did not confirm within 5s");

        let measured_rtt = GossipTransport::peer_rtt(runtime_a.pubsub().transport.as_ref(), peer_b)
            .expect("live loopback peer must report QUIC SRTT");
        assert!(
            measured_rtt > Duration::ZERO && measured_rtt < Duration::from_secs(5),
            "expected finite positive loopback RTT, got {measured_rtt:?}"
        );

        let before_stats = runtime_a.pubsub().wave2_stats();

        // Baseline (before peer_rtt wiring): transport reports None -> 250 ms default delay.
        runtime_a
            .pubsub()
            .transport
            .suppress_peer_rtt
            .store(true, Ordering::Relaxed);
        runtime_a
            .pubsub()
            .plumtree
            .handle_ihave(peer_b, topic_id, vec![[0x41; 32]])
            .await
            .expect("handle_ihave baseline");
        assert_eq!(
            runtime_a.pubsub().wave2_stats().graft_timer_armed,
            before_stats.graft_timer_armed + 1
        );
        let baseline_target = before_stats.graft_timer_primary_fired + 1;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(200),
                wait_for_event(runtime_a.pubsub(), || {
                    runtime_a.pubsub().wave2_stats().graft_timer_primary_fired >= baseline_target
                }),
            )
            .await
            .is_err(),
            "baseline without peer_rtt must wait for the 250 ms default and not fire within 200 ms"
        );
        tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_event(runtime_a.pubsub(), || {
                runtime_a.pubsub().wave2_stats().graft_timer_primary_fired >= baseline_target
            }),
        )
        .await
        .expect("baseline GRAFT timer did not fire within 1.2s");

        // Live peer_rtt path: loopback SRTT clamps primary GRAFT delay to the 80 ms floor.
        runtime_a
            .pubsub()
            .transport
            .suppress_peer_rtt
            .store(false, Ordering::Relaxed);
        runtime_a
            .pubsub()
            .plumtree
            .handle_ihave(peer_b, topic_id, vec![[0x42; 32]])
            .await
            .expect("handle_ihave with rtt");
        assert_eq!(
            runtime_a.pubsub().wave2_stats().graft_timer_armed,
            before_stats.graft_timer_armed + 2
        );
        let rtt_target = before_stats.graft_timer_primary_fired + 2;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                wait_for_event(runtime_a.pubsub(), || {
                    runtime_a.pubsub().wave2_stats().graft_timer_primary_fired >= rtt_target
                }),
            )
            .await
            .is_err(),
            "RTT-aware GRAFT timer must respect the 80 ms floor and not fire within 50 ms"
        );
        tokio::time::timeout(
            Duration::from_millis(150),
            wait_for_event(runtime_a.pubsub(), || {
                runtime_a.pubsub().wave2_stats().graft_timer_primary_fired >= rtt_target
            }),
        )
        .await
        .expect(
            "RTT-aware GRAFT timer must fire within 200 ms (near 80 ms floor, before 250 ms baseline)",
        );

        eprintln!(
            "peer_rtt loopback proof: srtt={measured_rtt:?}, baseline_fired_window=>200ms..<=1200ms (250ms default), rtt_fired_window=>50ms..<=200ms (80ms floor)"
        );

        runtime_a.shutdown().await.expect("shutdown a");
        runtime_b.shutdown().await.expect("shutdown b");
    }

    #[test]
    fn estimate_local_publish_wire_bytes_scales_by_clamped_fanout() {
        assert_eq!(estimate_local_publish_wire_bytes(1024, 0, 2), 1024);
        assert_eq!(estimate_local_publish_wire_bytes(1024, 1, 2), 1024);
        assert_eq!(estimate_local_publish_wire_bytes(1024, 5, 2), 2048);
        assert_eq!(
            estimate_local_publish_wire_bytes(1024, 5, FULL_EAGER_DEGREE_CEILING),
            3072
        );
        assert_eq!(estimate_local_publish_wire_bytes(1024, 20, 0), 12 * 1024);
    }

    #[test]
    fn gossip_neighbour_tracker_fires_on_first_and_new_neighbour_only() {
        let p1 = PeerId::new([1u8; 32]);
        let p2 = PeerId::new([2u8; 32]);
        let t0 = Instant::now();
        let mut tracker = GossipNeighbourTracker::default();

        assert_eq!(tracker.update(&[], t0), NeighbourChange::None);
        assert_eq!(tracker.update(&[p1], t0), NeighbourChange::NewNeighbour);
        assert_eq!(
            tracker.update(&[p1], t0 + Duration::from_secs(1)),
            NeighbourChange::None
        );
        assert_eq!(
            tracker.update(&[p1, p2], t0 + Duration::from_secs(2)),
            NeighbourChange::NewNeighbour
        );
        assert_eq!(
            tracker.update(&[p1], t0 + Duration::from_secs(3)),
            NeighbourChange::None
        );
        // Reconnecting p2 within the 600s window must not fire.
        assert_eq!(
            tracker.update(&[p1, p2], t0 + Duration::from_secs(4)),
            NeighbourChange::None
        );
    }

    #[test]
    fn gossip_neighbour_tracker_ignores_steady_churn_of_known_neighbours_within_window() {
        let p1 = PeerId::new([1u8; 32]);
        let p2 = PeerId::new([2u8; 32]);
        let p3 = PeerId::new([3u8; 32]);
        let t0 = Instant::now();
        let mut tracker = GossipNeighbourTracker::new(Duration::from_secs(600));

        assert_eq!(tracker.update(&[p1, p2], t0), NeighbourChange::NewNeighbour);

        // Steady churn of p1 and p2 every 20s inside the 600s window is ignored.
        for step in 1..=20 {
            let t = t0 + Duration::from_secs(step * 20);
            assert_eq!(tracker.update(&[p1], t), NeighbourChange::None);
            assert_eq!(
                tracker.update(&[p1, p2], t + Duration::from_secs(1)),
                NeighbourChange::None
            );
            assert_eq!(
                tracker.note_neighbour(p2, t + Duration::from_secs(2)),
                NeighbourChange::None
            );
        }

        // After p1 stays gone for >= 600s, returning is classified as ReturningNeighbour.
        let t_gone = t0 + Duration::from_secs(410);
        assert_eq!(tracker.update(&[p2], t_gone), NeighbourChange::None);
        let t_return = t_gone + Duration::from_secs(600);
        assert_eq!(
            tracker.update(&[p1, p2], t_return),
            NeighbourChange::ReturningNeighbour
        );

        // A genuinely new neighbour returns NewNeighbour.
        assert_eq!(
            tracker.update(&[p1, p2, p3], t_return + Duration::from_secs(1)),
            NeighbourChange::NewNeighbour
        );
    }
}
