//! Scenario, fault and workload configuration.

use crate::frames::{CAPS, CAPS_DIGEST, CAPS_REQ, IDENT, MACHINE, REV1, REV3};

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
    /// Live-network profile: measured link breaks, group and DM workload, no probes.
    pub calibration: bool,
    /// What-if outside the approved design: Leaves publish DHT records through a relay.
    pub dht_via_relay: bool,
    /// What-if outside the approved design: also retire `x0x.discovery.groups`.
    pub retire_cards: bool,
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
    pub unnegotiated: f64,
    pub refused_rx_per_s: f64,
    pub revocations: usize,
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
            calibration: false,
            dht_via_relay: false,
            retire_cards: false,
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
                app_messages: (30_000 / n.max(1)).clamp(10, 300),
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
        c.work.link_breaks = 2.1;
        c.work.dm_bus_network = 114.0;
        c.work.revocations = 0;
        c.work.app_messages = 0;
        c.work.direct_messages = 0;
        c.work.dht_probes = 0;
        c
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

/// Global control topics that Change 1b suppresses and Change 3B retires.
pub fn is_discovery(topic: usize) -> bool {
    matches!(topic, IDENT | MACHINE | CAPS | CAPS_REQ | CAPS_DIGEST) || is_revocation(topic)
}
