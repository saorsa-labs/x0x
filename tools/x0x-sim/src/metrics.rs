//! Counters and histograms.

/// Traffic classes. The first six are the SIM-PLAN control classes that the idle gates use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Class {
    Identity,
    Capabilities,
    Revocation,
    Dht,
    Overlay,
    Lease,
    Cards,
    Group,
    Refused,
    App,
    Dm,
    Relay,
}

pub const CLASSES: usize = 12;
pub const PLAN_CLASSES: usize = 6;
/// Everything before `App` is idle traffic.
pub const IDLE_CLASSES: usize = 9;
pub const CLASS_NAMES: [&str; CLASSES] = [
    "identity",
    "capabilities",
    "revocation",
    "dht",
    "overlay",
    "lease",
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

#[derive(Clone, Copy, Default)]
pub struct Account {
    pub tx: [[f64; 3]; CLASSES],
    pub rx: [[f64; 3]; CLASSES],
    /// Plan-class bytes, both directions, that a Full moves for attached Leaves.
    pub leaf_service: f64,
    pub cpu_us: f64,
    /// Gossip payload bytes sent for this node's own publishes.
    pub own_publish: f64,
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
    pub dm_latency: Hist,
    pub rev_online: Hist,
    pub rev_waking: Hist,
    /// Nodes awake for 60 s that still missed a revocation when the run ended.
    pub rev_waking_open: u64,
    pub app_delivery: Ratio,
    pub shock_delivery: Ratio,
    pub rev_delivery: Ratio,
    pub dm_delivery: Ratio,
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
    pub digest_pulls: u64,
    pub single_sig_unservable: u64,
    /// Revocation snapshot rounds that passed the cooldown and token bucket.
    pub snapshot_rounds: f64,
    pub redial_attempts: f64,
    pub redial_ok: f64,
    pub plane_a_full: Gauge,
    pub plane_a_leaf: Gauge,
    pub plane_b_full: Gauge,
    pub plane_b_leaf: Gauge,
    pub plane_c: Gauge,
    pub plane_d: Gauge,
    pub seed_inbound: Gauge,
    pub partitions: Gauge,
    pub orphan_leaves: Gauge,
    pub heal_us: Option<u64>,
    pub shocked: bool,
    pub dht_clean: Ratio,
    pub dht_sybil: Ratio,
    pub dht_targeted: Ratio,
    pub dht_fallback_clean: Ratio,
    pub dht_fallback_sybil: Ratio,
    pub dht_fallback_targeted: Ratio,
    pub dht_latency: Hist,
    pub dht_lookup_bytes: Gauge,
    pub floods_sampled: u64,
    pub floods_represented: f64,
}
