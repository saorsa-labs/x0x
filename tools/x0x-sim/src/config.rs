//! Scenario, fault and workload configuration.

use crate::frames::{
    CAPS, CAPS_DIGEST, CAPS_REQ, COALESCE_NORMAL, IDENT, LEAF_CAP_BYTES_PER_S, MACHINE, REV1, REV3,
    SEC, TOPICS, TOPIC_FRAME, UPLINK_BYTES_PER_S,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scenario {
    Baseline,
    P0p1,
    Step1,
    Step2,
    Step3,
    Step4,
}

impl Scenario {
    pub const ALL: [Self; 6] = [
        Self::Baseline,
        Self::P0p1,
        Self::Step1,
        Self::Step2,
        Self::Step3,
        Self::Step4,
    ];

    pub fn name(self) -> &'static str {
        ["baseline", "p0p1", "step1", "step2", "step3", "step4"][self as usize]
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|x| x.name() == s)
            .ok_or_else(|| format!("unknown scenario {s}"))
    }
}

/// `saorsa-gossip#165` stages. `Accept` changes no bytes on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SingleSig {
    Off,
    Accept,
    Send,
}

impl SingleSig {
    pub fn name(self) -> &'static str {
        ["off", "accept", "send"][self as usize]
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        [Self::Off, Self::Accept, Self::Send]
            .into_iter()
            .find(|x| x.name() == s)
            .ok_or_else(|| format!("unknown single-sig mode {s}"))
    }
}

/// `Shock` is `Churn` plus a 30% Full crash at 75% of the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Faults {
    Clean,
    Churn,
    Shock,
}

impl Faults {
    pub fn name(self) -> &'static str {
        ["clean", "churn", "shock"][self as usize]
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        [Self::Clean, Self::Churn, Self::Shock]
            .into_iter()
            .find(|x| x.name() == s)
            .ok_or_else(|| format!("unknown fault profile {s}"))
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub scenario: Scenario,
    pub single_sig: SingleSig,
    pub faults: Faults,
    pub n: usize,
    pub seed: u64,
    pub loss: f64,
    pub full_fraction: f64,
    /// Fraction of nodes that stay on today's behaviour in a mixed fleet.
    pub legacy_fraction: f64,
    pub minutes: u64,
    pub warmup_minutes: u64,
    /// Approximate event budget for background floods; see `Sim::plan_sampling`.
    pub event_budget: f64,
    pub rtt_median_ms: f64,
    pub rtt_p95_ms: f64,
    pub leaf_inbound_max: usize,
    pub uplink_bytes_per_s: f64,
    /// Upload cap of every Leaf; 0 switches it off. Fulls have none.
    pub leaf_cap_bytes_per_s: f64,
    /// Flush interval of a Normal `IHAVE` on Wave 2 sessions, in microseconds.
    pub ihave_flush: u64,
    /// One host or LAN: every pair has the median RTT and connects directly.
    pub lan: bool,
    /// Every node starts within this many seconds, so all heartbeats stay in step.
    pub lockstep_s: Option<f64>,
    /// Measured window in seconds, instead of warmup to `minutes`.
    pub window_s: Option<(u64, u64)>,
    /// Bytes of one eager frame per topic, outer signature included.
    pub topic_frame: [u64; TOPICS],
    /// Tests only: simulate this fraction of background floods, whatever the budget.
    pub sample_fraction: Option<f64>,
    /// Live-network profile: measured link breaks, group and DM workload, no probes.
    pub calibration: bool,
    /// What-if outside the approved design: Leaves publish DHT records through a relay.
    pub dht_via_relay: bool,
    /// What-if outside the approved design: also retire `x0x.discovery.groups`.
    pub retire_cards: bool,
    /// Sensitivity: agent and machine records are different DHT subjects, so they live
    /// on two holder sets. Section 3.1 of the lookup design puts both under one key.
    pub split_subjects: bool,
    pub work: Workload,
}

/// Rates per hour. See README "Workload inputs" for the derivation of each one.
#[derive(Clone, Debug)]
pub struct Workload {
    pub caps_request_per_node: f64,
    pub machine_extra_per_node: f64,
    pub cards_per_node: f64,
    pub group_network: f64,
    pub dm_bus_network: f64,
    pub link_breaks: f64,
    pub absent_peers: f64,
    /// Fraction of sessions that never negotiate Wave 2 control frames.
    pub unnegotiated: f64,
    pub refused_rx_per_s: f64,
    pub revocations: usize,
    /// Every node starts with one revocation, as on a network that has issued some.
    pub revoked_before: bool,
    pub app_messages: usize,
    pub direct_messages: usize,
    pub dht_probes: usize,
}

impl Config {
    pub fn new(scenario: Scenario, n: usize) -> Self {
        Self {
            scenario,
            single_sig: SingleSig::Off,
            faults: Faults::Churn,
            n,
            seed: 1,
            loss: 0.02,
            full_fraction: 0.2,
            legacy_fraction: 0.0,
            minutes: 60,
            warmup_minutes: 5,
            event_budget: 60e6,
            rtt_median_ms: 55.0,
            rtt_p95_ms: 180.0,
            leaf_inbound_max: 512,
            uplink_bytes_per_s: UPLINK_BYTES_PER_S,
            leaf_cap_bytes_per_s: LEAF_CAP_BYTES_PER_S,
            ihave_flush: COALESCE_NORMAL,
            lan: false,
            lockstep_s: None,
            window_s: None,
            topic_frame: TOPIC_FRAME,
            sample_fraction: None,
            calibration: false,
            dht_via_relay: false,
            retire_cards: false,
            split_subjects: false,
            work: Workload {
                caps_request_per_node: 17.7,
                machine_extra_per_node: 4.3,
                cards_per_node: 2.3,
                group_network: 144.0,
                dm_bus_network: 0.0,
                link_breaks: 1.25,
                absent_peers: 4.0,
                unnegotiated: 0.08,
                refused_rx_per_s: 3_570.0,
                revocations: 12,
                revoked_before: false,
                // The same at every N: eager sets refill every 30 s, so copies per message
                // depend on the message rate.
                app_messages: 120,
                direct_messages: (n * 4).clamp(400, 20_000),
                dht_probes: 2_000,
            },
        }
    }

    /// The live N = 45 network: 16 seed Fulls, 29 Leaves, M5-side path loss and RTT.
    pub fn calibration() -> Self {
        let mut c = Self::new(Scenario::Baseline, 45);
        c.calibration = true;
        // The live pool held 44-45 of 45 peers, so no node sleeps. Links still break.
        c.faults = Faults::Clean;
        c.full_fraction = 16.0 / 45.0;
        c.loss = 0.0257;
        c.rtt_median_ms = 130.0;
        c.rtt_p95_ms = 310.0;
        c.minutes = 240;
        c.warmup_minutes = 30;
        // `[M]` The cap that M5 reported.
        c.leaf_cap_bytes_per_s = 250_000.0;
        c.work.link_breaks = 2.1;
        c.work.revoked_before = true;
        c.work.dm_bus_network = 114.0;
        c.work.revocations = 0;
        c.work.app_messages = 0;
        c.work.direct_messages = 0;
        c.work.dht_probes = 0;
        c
    }

    /// The T1 soak: 2 seed Fulls and 43 Leaves on one host, started together, with a
    /// 1 Mbps cap per Leaf. `netem` adds 20 ms of RTT and 2% loss.
    pub fn t1(netem: bool) -> Self {
        let mut c = Self::new(Scenario::Baseline, 45);
        c.use_soak_workload();
        c.faults = Faults::Clean;
        c.full_fraction = 2.0 / 45.0;
        c.lan = true;
        // Loopback has no 20 Mbit/s uplink.
        c.uplink_bytes_per_s = 1.25e9;
        let (rtt, loss, start, window) = if netem {
            (20.0, 0.02, 10.0, (300, 1_408))
        } else {
            (0.1, 0.0, 2.0, (300, 1_213))
        };
        (c.rtt_median_ms, c.rtt_p95_ms, c.loss) = (rtt, rtt, loss);
        (c.lockstep_s, c.window_s) = (Some(start), Some(window));
        c.minutes = window.1.div_ceil(60);
        // `[M]` Mean eager frames of the base45 Leaves. A caps answer to a request is
        // smaller than a full advert, so the live mean does not apply here.
        c.topic_frame[MACHINE] = 19_901;
        c.topic_frame[CAPS] = 17_845;
        c.topic_frame[CAPS_DIGEST] = 13_362;
        c.work.app_messages = 0;
        c.work.direct_messages = 0;
        c.work.dht_probes = 0;
        c
    }

    /// The traffic of a fresh test fleet: heartbeats, re-announces and snapshots. Without
    /// the requests, cards, groups and absent peers that only the live network has.
    pub fn use_soak_workload(&mut self) {
        let w = &mut self.work;
        w.caps_request_per_node = 0.0;
        w.machine_extra_per_node = 0.0;
        w.cards_per_node = 0.0;
        w.group_network = 0.0;
        w.absent_peers = 0.0;
        w.refused_rx_per_s = 0.0;
        w.unnegotiated = 0.0;
        w.revocations = 0;
    }

    /// Start and end of the measured window in microseconds.
    pub fn window_us(&self) -> (u64, u64) {
        let (from, to) = self
            .window_s
            .unwrap_or((self.warmup_minutes * 60, self.minutes * 60));
        (from * SEC, to * SEC)
    }

    pub fn fulls(&self) -> usize {
        ((self.n as f64 * self.full_fraction).round() as usize).clamp(1, self.n)
    }

    pub fn policy(&self) -> Policy {
        let s = self.scenario;
        Policy {
            fixed: s >= Scenario::P0p1,
            suppress_app: s >= Scenario::Step1,
            bounded: s >= Scenario::Step2,
            suppress_discovery: s >= Scenario::Step3,
            dht: s >= Scenario::Step3,
            // Fleet version floor: a mixed fleet must stay in `dual` mode.
            lookup: s >= Scenario::Step4 && self.legacy_fraction == 0.0,
        }
    }
}

/// Behaviour switches derived from the scenario.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// P0/P1 internal fixes.
    pub fixed: bool,
    pub suppress_app: bool,
    pub bounded: bool,
    pub suppress_discovery: bool,
    pub dht: bool,
    pub lookup: bool,
}

pub fn is_revocation(topic: usize) -> bool {
    (REV1..=REV3).contains(&topic)
}

/// `[C]` `src/gossip/pubsub.rs`: topics that x0x registers as `TopicPriority::Critical`.
pub fn is_critical(topic: usize) -> bool {
    topic == IDENT || is_revocation(topic)
}

/// Global control topics that Change 1b suppresses and Change 3B retires.
pub fn is_discovery(topic: usize) -> bool {
    matches!(topic, IDENT | MACHINE | CAPS | CAPS_REQ | CAPS_DIGEST) || is_revocation(topic)
}
