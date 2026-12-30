//! Gossip participation mode.
//!
//! Ordinary desktop/client daemons default to [`ParticipationMode::Leaf`]:
//! they refresh PlumTree eager sets only for topics they subscribe to and
//! refuse inbound GRAFT-equivalent / eager / IHAVE / IWANT work on topics
//! they do not subscribe to.
//! Backbone processes (seed, dual-listen `:443`, managed `/opt/x0x/x0xd*`,
//! or explicit `--relay` / `gossip.relay`) stay [`ParticipationMode::Full`]
//! and keep today's pass-through refresh so they forward unsubscribed topics.
//!
//! Detection fail-closes to Full: any backbone signal wins over a missing
//! or contradictory Leaf intent. Never silent Leaf on the backbone.

use crate::network::DEFAULT_BOOTSTRAP_PEERS;
use saorsa_gossip_types::{MessageKind, TopicId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const DUAL_LISTEN_PORT: u16 = 443;

const MANAGED_BINARY_PREFIX: &str = "/opt/x0x/x0xd";

/// How this process participates in PlumTree topic-peer refresh.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParticipationMode {
    /// Subscribe/publish only. Do not expand eager sets for unsubscribed
    /// PlumTree topics, and refuse inbound GRAFT-equivalent / eager /
    /// IHAVE / IWANT frames for those topics.
    #[default]
    Leaf,
    /// Today's pass-through loop: every PlumTree-known topic gets the plane
    /// peer list so this node can forward traffic it does not subscribe to.
    Full,
}

impl ParticipationMode {
    /// True when `refresh_topic_peers` should still feed unsubscribed topics
    /// and inbound pass-through frames should still reach PlumTree.
    #[must_use]
    pub const fn forwards_passthrough(self) -> bool {
        matches!(self, Self::Full)
    }

    pub(crate) const fn as_u8(self) -> u8 {
        match self {
            Self::Leaf => 0,
            Self::Full => 1,
        }
    }

    pub(crate) const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Full,
            _ => Self::Leaf,
        }
    }
}

/// C0 meaning of `relay_bytes`: outbound on topics this node neither
/// subscribes to nor has published to itself.
pub const RELAY_BYTES_SEMANTICS: &str = "non_subscribed_forward_excluding_own_publish";

/// Wire kinds that join or feed a pass-through PlumTree topic.
///
/// GRAFT is not a `MessageKind`. saorsa-gossip piggybacks tree repair on
/// EAGER / IHAVE / IWANT (and anti-entropy serve). Refusing those frames
/// on an unsubscribed topic is how a Leaf refuses GRAFT and eager-forward.
#[must_use]
pub fn is_passthrough_wire_kind(kind: MessageKind) -> bool {
    matches!(
        kind,
        MessageKind::Eager | MessageKind::IHave | MessageKind::IWant | MessageKind::AntiEntropy
    )
}

/// True when a Leaf must drop this inbound frame before `handle_message`.
///
/// Full nodes always return false. Subscribed topics
/// always return false so epidemic publish/subscribe still works.
#[must_use]
pub fn leaf_refuses_unsubscribed_passthrough(
    mode: ParticipationMode,
    subscribed: bool,
    kind: MessageKind,
) -> bool {
    !mode.forwards_passthrough() && !subscribed && is_passthrough_wire_kind(kind)
}

/// saorsa-gossip-pubsub 0.5.90 `MAX_CACHE_AGE_SECS` (`lib.rs:79`): how long
/// the sg message cache keeps an entry.
const SG_MESSAGE_CACHE_AGE: Duration = Duration::from_secs(60);

/// saorsa-gossip-pubsub 0.5.90 key-cache replay delay: `PENDING_TTL` (5 s,
/// `key_cache.rs:30`) plus the 250 ms pending flusher tick. A v3 "Ref"
/// EAGER with an unknown signer key is queued, not cached, and a later
/// hop-local key-cache `Response` replays it through `dispatch_message`
/// without the C0 gate.
const SG_KEY_CACHE_REPLAY_DELAY: Duration = Duration::from_millis(5_250);

pub(crate) const PUBLISHER_IWANT_WINDOW: Duration = SG_MESSAGE_CACHE_AGE;

pub(crate) const UNSUBSCRIBE_QUIET: Duration = Duration::from_secs(120);

const _: () = assert!(
    UNSUBSCRIBE_QUIET.as_millis()
        >= SG_KEY_CACHE_REPLAY_DELAY
            .saturating_add(super::runtime::PUBSUB_MESSAGE_HANDLE_TIMEOUT)
            .saturating_add(SG_MESSAGE_CACHE_AGE)
            .as_millis()
);

pub(crate) const PUBLISHER_TOPICS_CAP: usize = 1024;

#[derive(Debug, Default)]
struct PublisherTopicsInner {
    published: HashMap<TopicId, Instant>,
    unsubscribed: HashMap<TopicId, Instant>,
    blocked_at: Option<Instant>,
}

#[derive(Debug, Default)]
pub(crate) struct PublisherTopics {
    inner: Mutex<PublisherTopicsInner>,
}

impl PublisherTopics {
    fn lock(&self) -> std::sync::MutexGuard<'_, PublisherTopicsInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn record(&self, topic: TopicId, now: Instant) {
        let mut inner = self.lock();
        let map = &mut inner.published;
        if !map.contains_key(&topic) && map.len() >= PUBLISHER_TOPICS_CAP {
            map.retain(|_, at| now.saturating_duration_since(*at) < PUBLISHER_IWANT_WINDOW);
            if map.len() >= PUBLISHER_TOPICS_CAP {
                let oldest = map.iter().min_by_key(|(_, at)| **at).map(|(t, _)| *t);
                if let Some(oldest) = oldest {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(topic, now);
    }

    /// Call this before the topic leaves the subscribed set, so the gate
    /// never sees an unsubscribed topic without this mark.
    pub(crate) fn note_unsubscribed(&self, topic: TopicId, now: Instant) {
        let mut inner = self.lock();
        inner.published.remove(&topic);
        let map = &mut inner.unsubscribed;
        if !map.contains_key(&topic) && map.len() >= PUBLISHER_TOPICS_CAP {
            map.retain(|_, at| now.saturating_duration_since(*at) < UNSUBSCRIBE_QUIET);
            if map.len() >= PUBLISHER_TOPICS_CAP {
                inner.blocked_at = Some(now);
                return;
            }
        }
        map.insert(topic, now);
    }

    #[must_use]
    pub(crate) fn allows_iwant(&self, topic: &TopicId, now: Instant) -> bool {
        let inner = self.lock();
        let quiet = |at: &Instant| now.saturating_duration_since(*at) < UNSUBSCRIBE_QUIET;
        if inner.blocked_at.as_ref().is_some_and(quiet)
            || inner.unsubscribed.get(topic).is_some_and(quiet)
        {
            return false;
        }
        inner
            .published
            .get(topic)
            .is_some_and(|at| now.saturating_duration_since(*at) < PUBLISHER_IWANT_WINDOW)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().published.len()
    }
}

pub(crate) const LOCAL_PUBLISH_TOPICS_CAP: usize = 1024;

/// Topics this node has published to. Never evicts: once full, new topics
/// stay unrecorded and their outbound stays metered as relay.
#[derive(Debug, Default)]
pub(crate) struct BoundedTopicSet {
    inner: std::sync::RwLock<HashSet<TopicId>>,
}

impl BoundedTopicSet {
    pub(crate) fn insert(&self, topic: TopicId) {
        if self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&topic)
        {
            return;
        }
        let mut set = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if set.len() < LOCAL_PUBLISH_TOPICS_CAP {
            set.insert(topic);
        }
    }

    /// Keys in the `TopicId` Display form used by `outbound_by_topic`.
    #[must_use]
    pub(crate) fn keys(&self) -> HashSet<String> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

/// Corrected Leaf/Full outbound split for soak gating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelayMetering {
    /// Bytes forwarded on topics this node neither subscribes to nor
    /// published to itself.
    pub relay_bytes: u64,
    pub relay_msgs: u64,
    /// EAGER forwards of other nodes' messages on topics this node
    /// subscribes to or publishes to. saorsa-gossip's origin meter
    /// (`outbound_publish_origin.relay_bytes`) mis-labels this as relay.
    /// See [`Self::repair_bytes`] for the accuracy of the byte fields.
    pub epidemic_forward_bytes: u64,
    pub epidemic_forward_msgs: u64,
    /// EAGER sends of messages this node published itself.
    pub own_publish_bytes: u64,
    pub own_publish_msgs: u64,
    /// IHAVE, IWANT, anti-entropy, and EAGER sent in reply to an IWANT or an
    /// anti-entropy digest, on the same topics as `epidemic_forward_bytes`,
    /// plus node-wide GRAFT and PRUNE.
    ///
    /// Message counts split by send cause and are exact on a node that does
    /// not relay. saorsa-gossip meters the bytes of deferred IWANT replies
    /// and anti-entropy pushes by message origin only, so those bytes stay in
    /// `own_publish_bytes` or `epidemic_forward_bytes` once the node has
    /// published or forwarded; until then they are here with their messages.
    /// So `repair_bytes` can drop once, at the first publish or forward.
    pub repair_bytes: u64,
    pub repair_msgs: u64,
    pub relay_bytes_semantics: &'static str,
}

/// Node-wide saorsa-gossip counters that the per-topic meters do not carry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct NodeOutboundMeters {
    pub own_publish_bytes: u64,
    pub own_publish_msgs: u64,
    pub forward_bytes: u64,
    pub forward_msgs: u64,
    pub tree_control_bytes: u64,
    pub tree_control_msgs: u64,
}

impl NodeOutboundMeters {
    pub(crate) fn from_stages(stages: &saorsa_gossip_pubsub::PubSubStageStatsSnapshot) -> Self {
        let origin = &stages.outbound_publish_origin;
        let causes = &stages.eager_send_causes;
        let own_publish_msgs = causes
            .publish_fanout
            .saturating_add(causes.publish_targeted)
            .saturating_add(causes.stranded_publish_retry);
        let forward_msgs = causes.relay_forward;
        // The origin meters also hold anti-entropy pushes and deferred IWANT
        // replies, whose causes carry no origin. With no publish (or forward)
        // send, all bytes of that origin are such repair sends.
        let mut meters = Self {
            own_publish_bytes: if own_publish_msgs == 0 {
                0
            } else {
                origin.local_bytes
            },
            own_publish_msgs,
            forward_bytes: if forward_msgs == 0 {
                0
            } else {
                origin.relay_bytes
            },
            forward_msgs,
            ..Self::default()
        };
        for kind in ["graft", "prune"] {
            if let Some(meter) = stages.outbound_by_kind.get(kind) {
                meters.tree_control_bytes = meters.tree_control_bytes.saturating_add(meter.bytes);
                meters.tree_control_msgs = meters.tree_control_msgs.saturating_add(meter.msgs);
            }
        }
        meters
    }
}

/// Split non-relay EAGER traffic into `(own, forwarded, served as repair)`.
fn split_eager(eager: u64, own: u64, forwarded: u64) -> (u64, u64, u64) {
    let own = own.min(eager);
    let forwarded = forwarded.min(eager - own);
    (own, forwarded, eager - own - forwarded)
}

impl RelayMetering {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            relay_bytes: 0,
            relay_msgs: 0,
            epidemic_forward_bytes: 0,
            epidemic_forward_msgs: 0,
            own_publish_bytes: 0,
            own_publish_msgs: 0,
            repair_bytes: 0,
            repair_msgs: 0,
            relay_bytes_semantics: RELAY_BYTES_SEMANTICS,
        }
    }

    /// Re-split the non-relay EAGER traffic by message origin, which the
    /// per-topic meters cannot tell apart. What the node-wide publish and
    /// forward meters leave over is repair.
    ///
    /// Those meters include relayed topics, so on a node with `relay_bytes`
    /// above zero the forwards are an upper bound and repair a lower bound.
    #[must_use]
    pub(crate) fn split_by_origin(mut self, node: NodeOutboundMeters) -> Self {
        let (own, forwarded, served) = split_eager(
            self.epidemic_forward_bytes
                .saturating_add(self.own_publish_bytes),
            node.own_publish_bytes,
            node.forward_bytes,
        );
        self.own_publish_bytes = own;
        self.epidemic_forward_bytes = forwarded;
        self.repair_bytes = self
            .repair_bytes
            .saturating_add(served)
            .saturating_add(node.tree_control_bytes);

        let (own, forwarded, served) = split_eager(
            self.epidemic_forward_msgs
                .saturating_add(self.own_publish_msgs),
            node.own_publish_msgs,
            node.forward_msgs,
        );
        self.own_publish_msgs = own;
        self.epidemic_forward_msgs = forwarded;
        self.repair_msgs = self
            .repair_msgs
            .saturating_add(served)
            .saturating_add(node.tree_control_msgs);
        self
    }
}

/// Split sg `outbound_by_topic` into subscribed epidemic, own publish on
/// unsubscribed topics, repair on both, and relay (all kinds on the rest).
///
/// EAGER is attributed by topic only; `RelayMetering::split_by_origin`
/// refines it.
///
/// Topic keys match `TopicId`'s Display (first 8 hex bytes).
#[must_use]
pub fn classify_outbound_relay_json(
    outbound_by_topic: &serde_json::Value,
    subscribed_keys: &HashSet<String>,
    local_publish_keys: &HashSet<String>,
) -> RelayMetering {
    let Some(map) = outbound_by_topic.as_object() else {
        return RelayMetering::empty();
    };
    let mut metering = RelayMetering::empty();
    for (topic_key, row) in map {
        let (eager_msgs, eager_bytes) = outbound_totals(row, &["eager"]);
        let (repair_msgs, repair_bytes) = outbound_totals(row, &["ihave", "iwant", "anti_entropy"]);
        let subscribed = subscribed_keys.contains(topic_key);
        if !subscribed && !local_publish_keys.contains(topic_key) {
            metering.relay_msgs = metering
                .relay_msgs
                .saturating_add(eager_msgs)
                .saturating_add(repair_msgs);
            metering.relay_bytes = metering
                .relay_bytes
                .saturating_add(eager_bytes)
                .saturating_add(repair_bytes);
            continue;
        }
        metering.repair_msgs = metering.repair_msgs.saturating_add(repair_msgs);
        metering.repair_bytes = metering.repair_bytes.saturating_add(repair_bytes);
        if subscribed {
            metering.epidemic_forward_msgs =
                metering.epidemic_forward_msgs.saturating_add(eager_msgs);
            metering.epidemic_forward_bytes =
                metering.epidemic_forward_bytes.saturating_add(eager_bytes);
        } else {
            metering.own_publish_msgs = metering.own_publish_msgs.saturating_add(eager_msgs);
            metering.own_publish_bytes = metering.own_publish_bytes.saturating_add(eager_bytes);
        }
    }
    metering
}

fn outbound_totals(row: &serde_json::Value, kinds: &[&str]) -> (u64, u64) {
    let mut msgs: u64 = 0;
    let mut bytes: u64 = 0;
    for kind in kinds {
        if let Some(pair) = row.get(kind) {
            msgs = msgs.saturating_add(json_u64(pair, "msgs"));
            bytes = bytes.saturating_add(json_u64(pair, "bytes"));
        }
    }
    (msgs, bytes)
}

fn json_u64(value: &serde_json::Value, key: &str) -> u64 {
    value
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

impl std::fmt::Display for ParticipationMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Leaf => f.write_str("leaf"),
            Self::Full => f.write_str("full"),
        }
    }
}

/// Inputs used to classify Leaf vs Full. Built from existing daemon bind,
/// seed list, managed-install path, and the operator `--relay` / `gossip.relay`
/// opt-in — no new identity and no root requirement.
#[derive(Debug, Clone)]
pub struct ParticipationInputs<'a> {
    /// `--relay` and/or TOML `gossip.relay = true`.
    pub operator_relay: bool,
    /// Final QUIC bind address after named-instance / dual-stack promotion.
    pub bind_addr: SocketAddr,
    /// Extra listen candidates (tests). Empty means "derive from `bind_addr`
    /// plus local interfaces when the bind IP is unspecified".
    pub local_addrs: &'a [SocketAddr],
    /// `std::env::current_exe()` when known.
    pub current_exe: Option<&'a Path>,
}

/// Resolved mode plus the first fail-closed reason that selected it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipationSelection {
    pub mode: ParticipationMode,
    pub reason: &'static str,
}

/// Snapshot exposed on `GET /diagnostics/gossip`.
#[derive(Debug, Clone, Serialize)]
pub struct ParticipationSnapshot {
    pub mode: ParticipationMode,
    pub reason: String,
    pub passthrough_refresh_runs: u64,
    pub passthrough_refresh_ran: bool,
    /// Inbound GRAFT-equivalent / eager / IHAVE / IWANT / anti-entropy
    /// frames dropped because this Leaf does not subscribe to the topic.
    pub unsubscribed_refused_frames: u64,
    pub unsubscribed_refused_bytes: u64,
    /// Subset of refused frames that would have triggered a local GRAFT
    /// (EAGER / IHAVE / IWANT).
    pub unsubscribed_refused_graft_equiv: u64,
    /// Non-subscribed outbound forward (C0 meaning of `relay_bytes`).
    pub relay_bytes: u64,
    pub relay_msgs: u64,
    /// EAGER forwards of other nodes' messages (see [`RelayMetering`]).
    pub epidemic_forward_bytes: u64,
    pub epidemic_forward_msgs: u64,
    /// EAGER sends of messages this node published itself.
    pub own_publish_bytes: u64,
    pub own_publish_msgs: u64,
    /// Tree repair traffic (see [`RelayMetering::repair_bytes`]).
    pub repair_bytes: u64,
    pub repair_msgs: u64,
    pub relay_bytes_semantics: &'static str,
    /// Whether `[network] auto_promote_public` is enabled.
    pub auto_promote_public: bool,
    /// True when this node is currently promoted via auto-promotion.
    pub auto_promoted: bool,
    /// Reason auto-promotion was blocked on the last promotion attempt, or
    /// `None` when not blocked.
    pub auto_promote_blocked_reason: Option<String>,
    /// True when this daemon is elected as the sole auto-promoter for its
    /// local site (lowest eligible `MachineId` among co-located site peers).
    pub site_promoter_elected: bool,
}

/// Consecutive 30 s positive reachability checks required to auto-promote (15 min).
pub(crate) const AUTO_PROMOTE_POSITIVE_THRESHOLD: u32 = 30;
/// Consecutive 30 s negative reachability checks required to auto-demote (5 min).
pub(crate) const AUTO_PROMOTE_NEGATIVE_THRESHOLD: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoPromoteState {
    Idle,
    Promoted,
}

/// Hysteresis-protected auto-promotion of a `Leaf` node to bounded relay
/// duty when `ant-quic` proves sustained global direct inbound reachability.
#[derive(Debug)]
pub struct PublicAutoPromoteTracker {
    enabled: bool,
    static_backbone: bool,
    state: AutoPromoteState,
    consecutive_positive: u32,
    consecutive_negative: u32,
}

/// Transition emitted by [`PublicAutoPromoteTracker::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoPromoteTransition {
    Promote,
    Demote,
    None,
}

impl PublicAutoPromoteTracker {
    /// `enabled`: `auto_promote_public` config value.
    /// `static_backbone`: true when the initial participation resolved to
    /// a static backbone `Full` reason (not `default_leaf`).
    #[must_use]
    pub fn new(enabled: bool, static_backbone: bool) -> Self {
        Self {
            enabled,
            static_backbone,
            state: AutoPromoteState::Idle,
            consecutive_positive: 0,
            consecutive_negative: 0,
        }
    }

    /// Feed one periodic check result.
    ///
    /// `is_globally_directly_reachable`: [`crate::network::is_plausibly_public`]
    /// (`status.direct_reachability_scope == Some(ReachabilityScope::Global)` or
    /// explicit `[network] force_advertise_public = true`; a port mapping alone
    /// never qualifies).
    pub fn tick(&mut self, is_globally_directly_reachable: bool) -> AutoPromoteTransition {
        if !self.enabled || self.static_backbone {
            return AutoPromoteTransition::None;
        }

        match self.state {
            AutoPromoteState::Idle => {
                if is_globally_directly_reachable {
                    self.consecutive_positive += 1;
                    self.consecutive_negative = 0;
                    if self.consecutive_positive >= AUTO_PROMOTE_POSITIVE_THRESHOLD {
                        self.state = AutoPromoteState::Promoted;
                        self.consecutive_positive = 0;
                        return AutoPromoteTransition::Promote;
                    }
                } else {
                    self.consecutive_positive = 0;
                }
                AutoPromoteTransition::None
            }
            AutoPromoteState::Promoted => {
                if is_globally_directly_reachable {
                    self.consecutive_negative = 0;
                } else {
                    self.consecutive_negative += 1;
                    if self.consecutive_negative >= AUTO_PROMOTE_NEGATIVE_THRESHOLD {
                        self.state = AutoPromoteState::Idle;
                        self.consecutive_negative = 0;
                        return AutoPromoteTransition::Demote;
                    }
                }
                AutoPromoteTransition::None
            }
        }
    }

    #[must_use]
    pub fn is_promoted(&self) -> bool {
        self.state == AutoPromoteState::Promoted
    }

    /// Roll back an unapplied `Promote` transition so the tracker stays
    /// unpromoted and retries on the next positive tick while still resetting
    /// on any negative check.
    pub fn revert_promote(&mut self) {
        if self.state == AutoPromoteState::Promoted {
            self.state = AutoPromoteState::Idle;
            self.consecutive_positive = AUTO_PROMOTE_POSITIVE_THRESHOLD.saturating_sub(1);
            self.consecutive_negative = 0;
        }
    }
}

/// Classify this process. Full wins on any backbone or opt-in signal.
#[must_use]
pub fn resolve_participation(inputs: ParticipationInputs<'_>) -> ParticipationSelection {
    if is_dual_listen(inputs.bind_addr) {
        return ParticipationSelection {
            mode: ParticipationMode::Full,
            reason: "dual_listen",
        };
    }
    if is_seed_listen(inputs.bind_addr, inputs.local_addrs) {
        return ParticipationSelection {
            mode: ParticipationMode::Full,
            reason: "seed_addr",
        };
    }
    if is_managed_binary(inputs.current_exe) {
        return ParticipationSelection {
            mode: ParticipationMode::Full,
            reason: "managed_binary",
        };
    }
    if inputs.operator_relay {
        return ParticipationSelection {
            mode: ParticipationMode::Full,
            reason: "operator_relay",
        };
    }
    ParticipationSelection {
        mode: ParticipationMode::Leaf,
        reason: "default_leaf",
    }
}

fn is_dual_listen(bind_addr: SocketAddr) -> bool {
    bind_addr.port() == DUAL_LISTEN_PORT
}

fn is_managed_binary(current_exe: Option<&Path>) -> bool {
    current_exe
        .and_then(Path::to_str)
        .is_some_and(|path| path.starts_with(MANAGED_BINARY_PREFIX))
}

fn is_seed_listen(bind_addr: SocketAddr, extra: &[SocketAddr]) -> bool {
    let seeds = seed_addrs();
    listen_candidates(bind_addr, extra)
        .iter()
        .any(|addr| seeds.contains(addr))
}

fn listen_candidates(bind_addr: SocketAddr, extra: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = extra.to_vec();
    if !bind_addr.ip().is_unspecified() {
        out.push(bind_addr);
    } else if extra.is_empty() {
        out.extend(crate::collect_local_interface_addrs(bind_addr.port()));
    }
    out
}

fn seed_addrs() -> &'static HashSet<SocketAddr> {
    static SEEDS: OnceLock<HashSet<SocketAddr>> = OnceLock::new();
    SEEDS.get_or_init(|| {
        DEFAULT_BOOTSTRAP_PEERS
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT_QUIC_PORT: u16 = 5483;

    fn loopback(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn ephemeral() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 0))
    }

    #[test]
    fn ordinary_client_defaults_to_leaf() {
        let selection = resolve_participation(ParticipationInputs {
            operator_relay: false,
            bind_addr: ephemeral(),
            local_addrs: &[loopback(CLIENT_QUIC_PORT)],
            current_exe: Some(Path::new("/home/user/.local/bin/x0xd")),
        });
        assert_eq!(selection.mode, ParticipationMode::Leaf);
        assert_eq!(selection.reason, "default_leaf");
        assert!(!selection.mode.forwards_passthrough());
    }

    #[test]
    fn operator_relay_opts_in_to_full() {
        let selection = resolve_participation(ParticipationInputs {
            operator_relay: true,
            bind_addr: ephemeral(),
            local_addrs: &[],
            current_exe: Some(Path::new("/home/user/.local/bin/x0xd")),
        });
        assert_eq!(selection.mode, ParticipationMode::Full);
        assert_eq!(selection.reason, "operator_relay");
        assert!(selection.mode.forwards_passthrough());
    }

    #[test]
    fn dual_listen_port_fail_closes_to_full() {
        let selection = resolve_participation(ParticipationInputs {
            operator_relay: false,
            bind_addr: SocketAddr::from(([0, 0, 0, 0], DUAL_LISTEN_PORT)),
            local_addrs: &[],
            current_exe: Some(Path::new("/home/user/.local/bin/x0xd")),
        });
        assert_eq!(selection.mode, ParticipationMode::Full);
        assert_eq!(selection.reason, "dual_listen");
    }

    #[test]
    fn seed_listen_addr_fail_closes_to_full() {
        let seed: SocketAddr = DEFAULT_BOOTSTRAP_PEERS[0].parse().expect("seed");
        let selection = resolve_participation(ParticipationInputs {
            operator_relay: false,
            bind_addr: SocketAddr::from(([0, 0, 0, 0], CLIENT_QUIC_PORT)),
            local_addrs: &[seed],
            current_exe: Some(Path::new("/home/user/.local/bin/x0xd")),
        });
        assert_eq!(selection.mode, ParticipationMode::Full);
        assert_eq!(selection.reason, "seed_addr");
    }

    #[test]
    fn managed_binary_fail_closes_to_full() {
        for path in ["/opt/x0x/x0xd", "/opt/x0x/x0xd-testnet"] {
            let selection = resolve_participation(ParticipationInputs {
                operator_relay: false,
                bind_addr: ephemeral(),
                local_addrs: &[],
                current_exe: Some(Path::new(path)),
            });
            assert_eq!(
                selection.mode,
                ParticipationMode::Full,
                "{path} must be Full"
            );
            assert_eq!(selection.reason, "managed_binary");
        }
    }

    #[test]
    fn backbone_signals_override_missing_operator_opt_in() {
        let seed: SocketAddr = "142.93.199.50:5483".parse().expect("nyc seed");
        let selection = resolve_participation(ParticipationInputs {
            operator_relay: false,
            bind_addr: seed,
            local_addrs: &[seed],
            current_exe: Some(Path::new("/opt/x0x/x0xd")),
        });
        assert_eq!(selection.mode, ParticipationMode::Full);
        assert_ne!(selection.reason, "default_leaf");
    }

    #[test]
    fn desktop_5483_without_seed_ip_stays_leaf() {
        let selection = resolve_participation(ParticipationInputs {
            operator_relay: false,
            bind_addr: SocketAddr::from(([192, 168, 1, 10], CLIENT_QUIC_PORT)),
            local_addrs: &[SocketAddr::from(([192, 168, 1, 10], CLIENT_QUIC_PORT))],
            current_exe: Some(Path::new("/usr/local/bin/x0xd")),
        });
        assert_eq!(selection.mode, ParticipationMode::Leaf);
        assert_eq!(selection.reason, "default_leaf");
    }

    #[test]
    fn participation_mode_serializes_snake_case() {
        assert_eq!(
            serde_json::to_string(&ParticipationMode::Leaf).expect("leaf"),
            "\"leaf\""
        );
        assert_eq!(
            serde_json::to_string(&ParticipationMode::Full).expect("full"),
            "\"full\""
        );
    }

    #[test]
    fn leaf_refuses_graft_equivalent_and_eager_for_unsubscribed_topics() {
        for kind in [
            MessageKind::Eager,
            MessageKind::IHave,
            MessageKind::IWant,
            MessageKind::AntiEntropy,
        ] {
            assert!(
                leaf_refuses_unsubscribed_passthrough(ParticipationMode::Leaf, false, kind),
                "Leaf must refuse {kind:?} on an unsubscribed topic"
            );
            assert!(
                !leaf_refuses_unsubscribed_passthrough(ParticipationMode::Leaf, true, kind),
                "Leaf must still accept {kind:?} on a subscribed topic"
            );
            assert!(
                !leaf_refuses_unsubscribed_passthrough(ParticipationMode::Full, false, kind),
                "Full must keep today's pass-through for {kind:?}"
            );
        }
    }

    #[test]
    fn leaf_does_not_refuse_non_passthrough_kinds() {
        assert!(!leaf_refuses_unsubscribed_passthrough(
            ParticipationMode::Leaf,
            false,
            MessageKind::Ping
        ));
        assert!(!leaf_refuses_unsubscribed_passthrough(
            ParticipationMode::Leaf,
            false,
            MessageKind::Presence
        ));
    }

    #[test]
    fn classify_outbound_relay_splits_unsubscribed_from_subscribed_epidemic() {
        let outbound = serde_json::json!({
            "aaaaaaaa": {
                "eager": { "msgs": 10, "bytes": 1_000_000 },
                "ihave": { "msgs": 2, "bytes": 200 }
            },
            "bbbbbbbb": {
                "eager": { "msgs": 3, "bytes": 30_000 }
            }
        });
        let subscribed = HashSet::from(["bbbbbbbb".to_string()]);
        let metering = classify_outbound_relay_json(&outbound, &subscribed, &HashSet::new());
        assert_eq!(metering.relay_bytes, 1_000_200);
        assert_eq!(metering.relay_msgs, 12);
        assert_eq!(metering.epidemic_forward_bytes, 30_000);
        assert_eq!(metering.epidemic_forward_msgs, 3);
        assert_eq!(metering.own_publish_bytes, 0);
        assert_eq!(metering.own_publish_msgs, 0);
        assert_eq!(metering.relay_bytes_semantics, RELAY_BYTES_SEMANTICS);
    }

    #[test]
    fn classify_outbound_relay_counts_own_publish_on_unsubscribed_topic_apart_from_relay() {
        let outbound = serde_json::json!({
            "aaaaaaaa": { "eager": { "msgs": 4, "bytes": 4_000 } }
        });
        let local = HashSet::from(["aaaaaaaa".to_string()]);
        let metering = classify_outbound_relay_json(&outbound, &HashSet::new(), &local);
        assert_eq!(metering.relay_bytes, 0);
        assert_eq!(metering.relay_msgs, 0);
        assert_eq!(metering.own_publish_bytes, 4_000);
        assert_eq!(metering.own_publish_msgs, 4);
        assert_eq!(metering.epidemic_forward_bytes, 0);
    }

    #[test]
    fn classify_outbound_relay_subscribed_wins_over_own_publish() {
        let outbound = serde_json::json!({
            "aaaaaaaa": { "eager": { "msgs": 1, "bytes": 100 } }
        });
        let keys = HashSet::from(["aaaaaaaa".to_string()]);
        let metering = classify_outbound_relay_json(&outbound, &keys, &keys);
        assert_eq!(metering.epidemic_forward_bytes, 100);
        assert_eq!(metering.own_publish_bytes, 0);
        assert_eq!(metering.relay_bytes, 0);
    }

    #[test]
    fn classify_outbound_relay_splits_mixed_subscribed_own_publish_and_foreign() {
        let outbound = serde_json::json!({
            "aaaaaaaa": { "eager": { "msgs": 1, "bytes": 100 } },
            "bbbbbbbb": { "eager": { "msgs": 2, "bytes": 200 } },
            "cccccccc": {
                "eager": { "msgs": 3, "bytes": 300 },
                "iwant": { "msgs": 1, "bytes": 10 }
            }
        });
        let subscribed = HashSet::from(["aaaaaaaa".to_string()]);
        let local = HashSet::from(["bbbbbbbb".to_string()]);
        let metering = classify_outbound_relay_json(&outbound, &subscribed, &local);
        assert_eq!(metering.epidemic_forward_bytes, 100);
        assert_eq!(metering.epidemic_forward_msgs, 1);
        assert_eq!(metering.own_publish_bytes, 200);
        assert_eq!(metering.own_publish_msgs, 2);
        assert_eq!(metering.relay_bytes, 310);
        assert_eq!(metering.relay_msgs, 4);
    }

    #[test]
    fn repair_kinds_never_count_as_epidemic_forward_or_own_publish() {
        let row = serde_json::json!({
            "eager": { "msgs": 1, "bytes": 1_000 },
            "ihave": { "msgs": 2, "bytes": 20 },
            "iwant": { "msgs": 3, "bytes": 30 },
            "anti_entropy": { "msgs": 4, "bytes": 40 }
        });
        let outbound = serde_json::json!({ "aaaaaaaa": row, "bbbbbbbb": row, "cccccccc": row });
        let subscribed = HashSet::from(["aaaaaaaa".to_string()]);
        let local = HashSet::from(["bbbbbbbb".to_string()]);
        let metering = classify_outbound_relay_json(&outbound, &subscribed, &local);
        assert_eq!(metering.epidemic_forward_bytes, 1_000);
        assert_eq!(metering.own_publish_bytes, 1_000);
        assert_eq!((metering.repair_msgs, metering.repair_bytes), (18, 180));
        assert_eq!((metering.relay_msgs, metering.relay_bytes), (10, 1_090));
    }

    #[test]
    fn origin_split_separates_own_forwarded_and_served_eager() {
        let outbound = serde_json::json!({
            "aaaaaaaa": {
                "eager": { "msgs": 10, "bytes": 1_000 },
                "ihave": { "msgs": 5, "bytes": 50 }
            }
        });
        let subscribed = HashSet::from(["aaaaaaaa".to_string()]);
        let by_topic = classify_outbound_relay_json(&outbound, &subscribed, &HashSet::new());
        let metering = by_topic.split_by_origin(NodeOutboundMeters {
            own_publish_bytes: 200,
            own_publish_msgs: 2,
            forward_bytes: 500,
            forward_msgs: 5,
            tree_control_bytes: 7,
            tree_control_msgs: 1,
        });
        assert_eq!(metering.own_publish_bytes, 200);
        assert_eq!(metering.epidemic_forward_bytes, 500);
        assert_eq!(metering.repair_bytes, 50 + 300 + 7);
        assert_eq!(metering.own_publish_msgs, 2);
        assert_eq!(metering.epidemic_forward_msgs, 5);
        assert_eq!(metering.repair_msgs, 5 + 3 + 1);
        assert_eq!(metering.relay_bytes, 0);
    }

    #[test]
    fn origin_split_never_exceeds_the_metered_eager_bytes() {
        let outbound = serde_json::json!({
            "aaaaaaaa": { "eager": { "msgs": 1, "bytes": 100 } }
        });
        let subscribed = HashSet::from(["aaaaaaaa".to_string()]);
        let metering = classify_outbound_relay_json(&outbound, &subscribed, &HashSet::new())
            .split_by_origin(NodeOutboundMeters {
                own_publish_bytes: 60,
                own_publish_msgs: 1,
                forward_bytes: u64::MAX,
                forward_msgs: u64::MAX,
                ..NodeOutboundMeters::default()
            });
        assert_eq!(metering.own_publish_bytes, 60);
        assert_eq!(metering.epidemic_forward_bytes, 40);
        assert_eq!(metering.repair_bytes, 0);
    }

    #[test]
    fn bounded_topic_set_stops_growing_at_cap_and_never_evicts() {
        let set = BoundedTopicSet::default();
        let topic = |i: usize| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
            TopicId::new(bytes)
        };
        for i in 0..LOCAL_PUBLISH_TOPICS_CAP {
            set.insert(topic(i));
        }
        set.insert(topic(0));
        assert_eq!(set.len(), LOCAL_PUBLISH_TOPICS_CAP);
        set.insert(topic(LOCAL_PUBLISH_TOPICS_CAP));
        assert_eq!(set.len(), LOCAL_PUBLISH_TOPICS_CAP);
        let keys = set.keys();
        assert!(keys.contains(&topic(0).to_string()));
        assert!(!keys.contains(&topic(LOCAL_PUBLISH_TOPICS_CAP).to_string()));
    }
    #[test]
    fn auto_promote_promotes_after_thirty_positive_ticks() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
            assert!(!tracker.is_promoted());
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);
        assert!(tracker.is_promoted());
    }

    #[test]
    fn auto_promote_ignores_local_and_loopback_scope() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);
        for _ in 0..AUTO_PROMOTE_POSITIVE_THRESHOLD {
            assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
        }
        assert!(!tracker.is_promoted());
    }

    #[test]
    fn auto_promote_honours_disabled_config() {
        let mut tracker = PublicAutoPromoteTracker::new(false, false);
        for _ in 0..AUTO_PROMOTE_POSITIVE_THRESHOLD {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        assert!(!tracker.is_promoted());
    }

    #[test]
    fn auto_promote_never_promotes_static_backbone() {
        let mut tracker = PublicAutoPromoteTracker::new(true, true);
        for _ in 0..AUTO_PROMOTE_POSITIVE_THRESHOLD {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        assert!(!tracker.is_promoted());
    }

    #[test]
    fn auto_promote_resets_on_transient_loss() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
        assert!(!tracker.is_promoted());
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
            assert!(!tracker.is_promoted());
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);
        assert!(tracker.is_promoted());
    }

    #[test]
    fn auto_promote_demotes_after_ten_negative_ticks() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);

        for _ in 0..(AUTO_PROMOTE_NEGATIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(false), AutoPromoteTransition::Demote);
        assert!(!tracker.is_promoted());
    }

    #[test]
    fn auto_promote_demote_resets_on_intermittent_recovery() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);

        for _ in 0..5 {
            assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        for _ in 0..(AUTO_PROMOTE_NEGATIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(false), AutoPromoteTransition::Demote);
    }

    #[test]
    fn refusal_flips_across_unsubscribe_resubscribe_cycle() {
        use saorsa_gossip_types::MessageKind;
        for kind in [
            MessageKind::Eager,
            MessageKind::IHave,
            MessageKind::IWant,
            MessageKind::AntiEntropy,
        ] {
            assert!(!leaf_refuses_unsubscribed_passthrough(
                ParticipationMode::Leaf,
                true,
                kind
            ));
            assert!(leaf_refuses_unsubscribed_passthrough(
                ParticipationMode::Leaf,
                false,
                kind
            ));
            assert!(!leaf_refuses_unsubscribed_passthrough(
                ParticipationMode::Full,
                false,
                kind
            ));
            assert!(!leaf_refuses_unsubscribed_passthrough(
                ParticipationMode::Leaf,
                true,
                kind
            ));
        }
    }

    #[test]
    fn participation_mode_round_trips_through_u8() {
        assert_eq!(
            ParticipationMode::from_u8(ParticipationMode::Leaf.as_u8()),
            ParticipationMode::Leaf
        );
        assert_eq!(
            ParticipationMode::from_u8(ParticipationMode::Full.as_u8()),
            ParticipationMode::Full
        );
        assert_eq!(ParticipationMode::from_u8(255), ParticipationMode::Leaf);
    }

    #[test]
    fn auto_promote_revert_unlatches_and_retries_on_later_tick() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);
        assert!(tracker.is_promoted());

        tracker.revert_promote();
        assert!(!tracker.is_promoted());

        // Retries on the next positive tick without latching promoted.
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);
        assert!(tracker.is_promoted());

        // A negative tick after revert resets the stability window.
        tracker.revert_promote();
        assert!(!tracker.is_promoted());
        assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
            assert!(!tracker.is_promoted());
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);
        assert!(tracker.is_promoted());
    }

    #[test]
    fn auto_promote_revert_while_idle_is_noop() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);
        tracker.revert_promote();
        assert!(!tracker.is_promoted());
        assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        assert!(!tracker.is_promoted());
    }

    #[test]
    fn participation_snapshot_includes_auto_promote_fields() {
        let snap = ParticipationSnapshot {
            mode: ParticipationMode::Leaf,
            reason: "auto_promoted_relay".to_string(),
            passthrough_refresh_runs: 0,
            passthrough_refresh_ran: false,
            unsubscribed_refused_frames: 0,
            unsubscribed_refused_bytes: 0,
            unsubscribed_refused_graft_equiv: 0,
            relay_bytes: 0,
            relay_msgs: 0,
            epidemic_forward_bytes: 0,
            epidemic_forward_msgs: 0,
            own_publish_bytes: 0,
            own_publish_msgs: 0,
            repair_bytes: 0,
            repair_msgs: 0,
            relay_bytes_semantics: "",
            auto_promote_public: true,
            auto_promoted: true,
            auto_promote_blocked_reason: None,
            site_promoter_elected: true,
        };
        let json = serde_json::to_value(&snap).expect("serialize");
        assert_eq!(json["auto_promote_public"], true);
        assert_eq!(json["auto_promoted"], true);
        assert_eq!(json["auto_promote_blocked_reason"], serde_json::Value::Null);
        assert_eq!(json["site_promoter_elected"], true);
        assert_eq!(json["mode"], "leaf");
        assert_eq!(json["reason"], "auto_promoted_relay");

        let blocked = ParticipationSnapshot {
            auto_promoted: false,
            reason: "default_leaf".to_string(),
            auto_promote_blocked_reason: Some(
                crate::network::site_budget::SITE_PROMOTER_DEFERRED_REASON.to_string(),
            ),
            site_promoter_elected: false,
            ..snap
        };
        let blocked_json = serde_json::to_value(&blocked).expect("serialize blocked");
        assert_eq!(
            blocked_json["auto_promote_blocked_reason"],
            "site_peer_lower_machine_id"
        );
        assert_eq!(blocked_json["site_promoter_elected"], false);
    }

    #[test]
    fn auto_promote_respects_site_promoter_election_failover_and_demotion() {
        let mut tracker = PublicAutoPromoteTracker::new(true, false);

        // Globally reachable, but a lower-ID site peer holds the promoter slot.
        for _ in 0..40 {
            assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
            assert!(!tracker.is_promoted());
        }

        // Lower-ID site peer exits; this node wins election and promotes after 30 ticks.
        for _ in 0..(AUTO_PROMOTE_POSITIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(true), AutoPromoteTransition::None);
        }
        assert_eq!(tracker.tick(true), AutoPromoteTransition::Promote);
        assert!(tracker.is_promoted());

        // Lower-ID site peer returns; this node loses election and demotes after 10 ticks.
        for _ in 0..(AUTO_PROMOTE_NEGATIVE_THRESHOLD - 1) {
            assert_eq!(tracker.tick(false), AutoPromoteTransition::None);
            assert!(tracker.is_promoted());
        }
        assert_eq!(tracker.tick(false), AutoPromoteTransition::Demote);
        assert!(!tracker.is_promoted());
    }
}
