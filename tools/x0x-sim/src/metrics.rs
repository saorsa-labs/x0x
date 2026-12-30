//! Counters and histograms.

use crate::frames::TOPICS;

/// Traffic classes. The first eight are the SIM-PLAN control classes that the idle gates use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Class {
    Identity,
    Capabilities,
    Revocation,
    Dht,
    Overlay,
    Lease,
    Presence,
    KeyCache,
    Cards,
    Group,
    Refused,
    App,
    Dm,
    Relay,
}

pub const CLASSES: usize = 14;
pub const PLAN_CLASSES: usize = 8;
/// Everything before `App` is idle traffic.
pub const IDLE_CLASSES: usize = 11;
pub const CLASS_NAMES: [&str; CLASSES] = [
    "identity",
    "capabilities",
    "revocation",
    "dht",
    "overlay",
    "lease",
    "presence",
    "key_cache",
    "space_cards",
    "group_sync",
    "refused",
    "app",
    "dm",
    "relay_forward",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Purpose {
    Payload,
    Repair,
    Push,
}

/// Gossip frame kinds, as `/diagnostics/gossip` counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Frame {
    Eager,
    IHave,
    Graft,
    Prune,
    IDontWant,
    AntiEntropy,
    KeyCache,
}

pub const FRAMES: usize = 7;
pub const FRAME_NAMES: [&str; FRAMES] = [
    "eager",
    "ihave",
    "graft",
    "prune",
    "idontwant",
    "anti_entropy",
    "key_cache_control",
];

/// Highest load over 60 s as a share of capacity, and longest backlog in microseconds.
#[derive(Clone, Copy, Default)]
pub struct Peak {
    pub load: f64,
    pub backlog: f64,
}

impl Peak {
    pub fn add(&mut self, load: f64, backlog: f64) {
        self.load = self.load.max(load);
        self.backlog = self.backlog.max(backlog);
    }
}

#[derive(Clone, Copy, Default)]
pub struct Account {
    /// UDP payload bytes: frames, datagram overhead, retransmissions and ACK packets.
    pub tx: [[f64; 3]; CLASSES],
    pub rx: [[f64; 3]; CLASSES],
    /// Bytes that the application hands to the transport. A node's own meters count these.
    pub app_tx: [[f64; 3]; CLASSES],
    pub app_rx: [[f64; 3]; CLASSES],
    /// Gossip bytes sent per topic and frame kind (application bytes), and eager frames.
    pub frames: [[f64; FRAMES]; TOPICS],
    pub eager_frames: [f64; TOPICS],
    pub uplink: Peak,
    pub verify: Peak,
    /// Plan-class bytes, both directions, that a Full moves for attached Leaves.
    pub leaf_service: f64,
    pub cpu_us: f64,
    /// Gossip payload bytes sent for this node's own publishes.
    pub own_publish: f64,
    /// Bytes, both directions, of the revocations that the simulator injects.
    pub injected: f64,
    /// Minutes online, and attached Leaves summed over those minutes.
    pub minutes: f64,
    pub lease_minutes: f64,
    /// The same without standby leases.
    pub active_lease_minutes: f64,
}

pub fn class_sum(dir: &[[f64; 3]; CLASSES], classes: std::ops::Range<usize>) -> f64 {
    dir[classes].iter().flatten().sum()
}

/// Histogram with 2% wide buckets over microseconds; the maximum is exact.
#[derive(Clone)]
pub struct Hist {
    buckets: Vec<u64>,
    pub count: u64,
    pub max: u64,
}

impl Default for Hist {
    fn default() -> Self {
        Self {
            buckets: vec![0; 1_200],
            count: 0,
            max: 0,
        }
    }
}

const STEP: f64 = 0.019_802_627_296_179_73; // ln(1.02)

impl Hist {
    pub fn add(&mut self, us: u64) {
        let i = ((us.max(1) as f64).ln() / STEP) as usize;
        self.buckets[i.min(1_199)] += 1;
        self.count += 1;
        self.max = self.max.max(us);
    }

    /// Quantile in milliseconds, or `None` when empty.
    pub fn q(&self, q: f64) -> Option<f64> {
        let rank = (self.count as f64 * q).ceil() as u64;
        let mut seen = 0;
        for (i, b) in self.buckets.iter().enumerate() {
            seen += b;
            if self.count > 0 && seen >= rank.max(1) {
                let upper = ((i + 1) as f64 * STEP).exp();
                return Some(upper.min(self.max as f64) / 1_000.0);
            }
        }
        None
    }

    pub fn max_ms(&self) -> Option<f64> {
        (self.count > 0).then_some(self.max as f64 / 1_000.0)
    }
}

/// Running count, mean and maximum of a sampled gauge.
#[derive(Clone, Copy, Default)]
pub struct Gauge {
    pub sum: f64,
    pub count: f64,
    pub max: f64,
}

impl Gauge {
    pub fn add(&mut self, v: f64) {
        self.sum += v;
        self.count += 1.0;
        self.max = self.max.max(v);
    }

    pub fn mean(&self) -> Option<f64> {
        (self.count > 0.0).then(|| self.sum / self.count)
    }
}

/// Delivered / eligible pairs.
#[derive(Clone, Copy, Default)]
pub struct Ratio {
    pub ok: u64,
    pub all: u64,
}

impl Ratio {
    pub fn add(&mut self, ok: bool) {
        self.ok += u64::from(ok);
        self.all += 1;
    }

    pub fn value(&self) -> Option<f64> {
        (self.all > 0).then(|| self.ok as f64 / self.all as f64)
    }
}

/// Fleet-wide results that are not per-node byte counts.
#[derive(Default)]
pub struct Metrics {
    pub app_latency_full: Hist,
    pub app_latency_leaf: Hist,
    pub app_latency_healing: Hist,
    pub dm_latency: Hist,
    pub rev_online: Hist,
    pub rev_waking: Hist,
    /// Wakes that lasted 60 s and ended (sleep or end of run) without the whole set.
    pub rev_waking_open: u64,
    /// Wakes that ended before 60 s without the whole set.
    pub rev_waking_short: u64,
    /// Everything outside the healing window, by phase in the other fields.
    pub app_delivery: Ratio,
    pub app_delivery_healing: Ratio,
    pub app_delivery_after: Ratio,
    pub app_delivery_legacy: Ratio,
    pub rev_delivery: Ratio,
    pub rev_delivery_healing: Ratio,
    pub rev_delivery_after: Ratio,
    pub dm_delivery: Ratio,
    pub dm_delivery_before: Ratio,
    pub dm_delivery_healing: Ratio,
    pub dm_delivery_after: Ratio,
    /// Payload arrivals and first arrivals for application and revocation probes.
    pub app_copies_full: [f64; 2],
    pub app_copies_leaf: [f64; 2],
    pub critical_copies_leaf: [f64; 2],
    /// Gossip payload arrivals and first arrivals over all topics.
    pub gossip_copies_leaf: [f64; 2],
    pub gossip_copies_full: [f64; 2],
    pub push_first: f64,
    pub push_deduped: f64,
    pub ihave_signed_bytes: f64,
    pub ihave_bytes: f64,
    pub graft_armed: f64,
    pub graft_primary: f64,
    pub graft_fallback: f64,
    /// Forwards that Leaves turned into announcements under their upload cap.
    pub degraded: f64,
    pub digest_pulls: f64,
    pub single_sig_unservable: u64,
    /// Revocation snapshot rounds that passed the cooldown and token bucket.
    pub snapshot_rounds: f64,
    pub redial_attempts: f64,
    pub redial_ok: f64,
    pub plane_a_full: Gauge,
    pub plane_a_leaf: Gauge,
    pub plane_b_full: Gauge,
    pub plane_b_leaf: Gauge,
    pub plane_b_evictions: u64,
    pub plane_c: Gauge,
    pub plane_d: Gauge,
    pub seed_inbound: Gauge,
    /// Outside the 60 s after the mass crash.
    pub partitions: Gauge,
    pub orphan_leaves: Gauge,
    pub heal_us: Option<u64>,
    pub shocked: bool,
    pub dht_clean: Ratio,
    pub dht_sybil: Ratio,
    pub dht_targeted: Ratio,
    pub dht_healing: Ratio,
    pub dht_anchor_revocations: Ratio,
    pub dht_fallback_clean: Ratio,
    pub dht_fallback_sybil: Ratio,
    pub dht_fallback_targeted: Ratio,
    pub dht_latency: Hist,
    pub dht_lookup_bytes: Gauge,
    pub floods_sampled: u64,
    pub floods_represented: f64,
}
