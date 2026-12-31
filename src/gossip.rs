//! Gossip overlay networking for x0x.
//!
//! This module provides the gossip network layer built on saorsa-gossip,
//! enabling pub/sub messaging and HyParView membership management.

pub mod config;
mod egress;
pub mod group_delivery;
pub(crate) mod join_seeds;
pub mod participation;
pub mod per_kind;
pub mod pubsub;
pub(crate) mod reconnect_partners;
pub(crate) mod relay_fanout;
pub mod runtime;
pub(crate) mod stale_targets;
pub(crate) mod wire;

pub use config::{ContentBoundMsgIdPolicy, GossipConfig, LeafBytePolicy};
pub use egress::{EgressBudgetWarning, EgressTopicUsage, SUSTAINED_EGRESS_EXCEED_SECS};
pub use group_delivery::{
    GroupDelivery, GroupDeliveryStats, GroupGossipRoster, GroupStoreDelivery,
};
pub use participation::{
    classify_outbound_relay_json, leaf_refuses_unsubscribed_passthrough, resolve_participation,
    AutoPromoteTransition, ParticipationInputs, ParticipationMode, ParticipationSelection,
    ParticipationSnapshot, PublicAutoPromoteTracker, RelayMetering, RELAY_BYTES_SEMANTICS,
};
pub use per_kind::{
    per_kind_gossip_stats, KindCountersSnapshot, PerKindGossipSnapshot, PerKindHealthVerdict,
    PerKindInterval, PER_KIND_BUS_SHARE_THRESHOLD, PER_KIND_ROLLING_WINDOW,
};
pub use pubsub::RefusedTopicStats;
pub use pubsub::{
    inner_verify_stats, HopLocalControlSnapshot, InboundByTopicSnapshot, InnerVerifyStats,
    InnerVerifyStatsSnapshot, PubSubManager, PubSubMessage, PubSubStats, PubSubStatsSnapshot,
    SigningContext, Subscription,
};
pub use runtime::{
    DispatchQueueDepthSnapshot, DispatchQueueStatsSnapshot, DispatchStreamStats,
    DispatchStreamStatsSnapshot, GossipDispatchStats, GossipDispatchStatsSnapshot, GossipRuntime,
};
pub use saorsa_gossip_pubsub::{PubSubStageStatsSnapshot, StageTimingStatsSnapshot};
