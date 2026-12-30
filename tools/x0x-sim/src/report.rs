//! Turns a finished simulation into named values, `metrics.json` and gate rows.

use crate::config::{Config, Faults, Scenario};
use crate::frames::{SEC, TOPIC_NAMES, VERIFY_WORKERS};
use crate::json::{obj, Json};
use crate::metrics::*;
use crate::sim::Sim;

#[derive(Clone, Debug)]
pub struct Report {
    pub cfg: Config,
    pub trace_hash: u64,
    pub events: u64,
    pub shocked: bool,
    values: Vec<(String, f64)>,
}

/// Node groups that bandwidth is reported for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    Leaf,
    ChurnedLeaf,
    Full,
    RelayFull,
    /// Every Full that stayed online, whatever its number of Leaves.
    AllFull,
    LegacyLeaf,
    LegacyFull,
}

/// Peak 60 s load per role, as a share of capacity.
pub const PEAK_LOADS: [&str; 4] = [
    "peak.full.uplink_load",
    "peak.leaf.uplink_load",
    "peak.full.verify_load",
    "peak.leaf.verify_load",
];

/// A Full that serves more than this many Leaves reports as a relay Full.
const RELAY_LEAVES: f64 = 16.0;

impl Report {
    pub fn get(&self, name: &str) -> Option<f64> {
        self.values.iter().find(|v| v.0 == name).map(|v| v.1)
    }

    /// A value for Fulls, taken from relay Fulls when every Full serves over 16 Leaves.
    pub fn full_or_relay(&self, key: &str) -> Option<f64> {
        self.get(key).or_else(|| self.get(&format!("relay_{key}")))
    }

    fn put(&mut self, name: impl Into<String>, v: Option<f64>) {
        if let Some(v) = v {
            self.values.push((name.into(), v));
        }
    }

    pub fn from_sim(sim: &Sim) -> Self {
        let mut r = Self {
            cfg: sim.cfg.clone(),
            trace_hash: sim.engine.hash,
            events: sim.engine.events,
            shocked: sim.metrics.shocked,
            values: Vec::new(),
        };
        let secs = (sim.end - sim.warm) as f64 / SEC as f64;
        for (group, name) in [
            (Group::Leaf, "leaf"),
            (Group::ChurnedLeaf, "leaf_churned"),
            (Group::Full, "full"),
            (Group::RelayFull, "relay_full"),
            (Group::AllFull, "all_full"),
            (Group::LegacyLeaf, "legacy_leaf"),
            (Group::LegacyFull, "legacy_full"),
        ] {
            r.bandwidth(sim, group, name, secs);
        }
        r.per_leaf_cost(sim);
        r.peaks(sim);
        r.fleet(sim, secs);
        r
    }

    fn bandwidth(&mut self, sim: &Sim, group: Group, name: &str, secs: f64) {
        let mut sum = Account::default();
        let mut count = 0.0;
        let mut busiest: f64 = 0.0;
        for (node, acc) in sim.nodes.iter().zip(&sim.accounts) {
            let served = acc.lease_minutes / acc.minutes.max(1.0);
            let kind = match (node.full, node.churned) {
                (true, true) => continue,
                (false, _) if node.old => Group::LegacyLeaf,
                (true, _) if node.old => Group::LegacyFull,
                (false, false) => Group::Leaf,
                (false, true) => Group::ChurnedLeaf,
                (true, false) if served > RELAY_LEAVES => Group::RelayFull,
                (true, false) => Group::Full,
            };
            let all = group == Group::AllFull && matches!(kind, Group::Full | Group::RelayFull);
            if kind != group && !all {
                continue;
            }
            let sent = class_sum(&acc.tx, 0..CLASSES) / secs / sim.cfg.uplink_bytes_per_s;
            busiest = busiest.max(sent);
            sum.injected += acc.injected;
            count += 1.0;
            sum.own_publish += acc.own_publish;
            for c in 0..CLASSES {
                for p in 0..3 {
                    sum.tx[c][p] += acc.tx[c][p];
                    sum.rx[c][p] += acc.rx[c][p];
                    sum.app_tx[c][p] += acc.app_tx[c][p];
                    sum.app_rx[c][p] += acc.app_rx[c][p];
                }
            }
            for (to, from) in sum.frames.iter_mut().zip(&acc.frames) {
                for (to, from) in to.iter_mut().zip(from) {
                    *to += from;
                }
            }
            for (to, from) in sum.eager_frames.iter_mut().zip(&acc.eager_frames) {
                *to += from;
            }
            sum.leaf_service += acc.leaf_service;
            sum.cpu_us += acc.cpu_us;
        }
        self.put(format!("{name}.count"), Some(count));
        if count == 0.0 {
            return;
        }
        let k = count * secs;
        self.gossip_frames(name, &sum, count, k);
        for (dir, table) in [
            ("tx", &sum.tx),
            ("rx", &sum.rx),
            ("app_tx", &sum.app_tx),
            ("app_rx", &sum.app_rx),
        ] {
            for (c, class) in CLASS_NAMES.iter().enumerate() {
                self.put(
                    format!("{name}.{dir}.{class}"),
                    Some(table[c].iter().sum::<f64>() / k),
                );
                self.put(
                    format!("{name}.{dir}.{class}.repair"),
                    Some(table[c][Purpose::Repair as usize] / k),
                );
            }
            let purpose = |p: usize| table[..PLAN_CLASSES].iter().map(|c| c[p]).sum::<f64>() / k;
            self.put(
                format!("{name}.{dir}.gossip_repair"),
                Some(purpose(Purpose::Repair as usize)),
            );
            self.put(
                format!("{name}.{dir}.leaf_push"),
                Some(purpose(Purpose::Push as usize)),
            );
            let sums = [
                ("idle_plan", 0..PLAN_CLASSES),
                ("idle_all", 0..IDLE_CLASSES),
            ];
            for (label, range) in sums {
                self.put(
                    format!("{name}.{dir}.{label}"),
                    Some(class_sum(table, range) / k),
                );
            }
            self.put(
                format!("{name}.{dir}.total"),
                Some(class_sum(table, 0..CLASSES) / k),
            );
        }
        for label in ["idle_plan", "idle_all"] {
            let both = ["tx", "rx"]
                .iter()
                .filter_map(|d| self.get(&format!("{name}.{d}.{label}")))
                .sum::<f64>();
            self.put(format!("{name}.{label}"), Some(both));
        }
        let service = sum.leaf_service / k;
        let idle = self.get(&format!("{name}.idle_plan")).unwrap_or(0.0);
        self.put(format!("{name}.leaf_service"), Some(service));
        self.put(format!("{name}.idle_excl_service"), Some(idle - service));
        self.put(format!("{name}.injected"), Some(sum.injected / k));
        self.put(
            format!("{name}.idle_excl_injected"),
            Some(idle - sum.injected / k),
        );
        let sent = class_sum(&sum.tx, 0..CLASSES) / k;
        let direct: f64 = [Class::Dm, Class::Dht, Class::Relay]
            .iter()
            .flat_map(|c| sum.app_tx[*c as usize])
            .sum();
        let gossip = class_sum(&sum.app_tx, 0..CLASSES) - direct;
        self.put(format!("{name}.gossip_tx"), Some(gossip / k));
        self.put(
            format!("{name}.uplink_load"),
            Some(sent / sim.cfg.uplink_bytes_per_s),
        );
        self.put(format!("{name}.uplink_load_max"), Some(busiest));
        self.put(
            format!("{name}.verify_load"),
            Some(sum.cpu_us / 1e6 / VERIFY_WORKERS as f64 / k),
        );
        let gossip: f64 = [
            Class::Identity,
            Class::Capabilities,
            Class::Revocation,
            Class::Cards,
            Class::Group,
            Class::Dm,
        ]
        .iter()
        .map(|c| sum.app_tx[*c as usize][0] + sum.app_tx[*c as usize][1])
        .sum();
        self.put(
            format!("{name}.forward_share"),
            (gossip > 0.0).then(|| 1.0 - sum.own_publish / gossip),
        );
    }

    /// Application bytes per topic and frame kind, in B/s per node, and eager frames per
    /// node over the window. A topic's total leaves out `key_cache_control`, which a live
    /// node does not meter by topic.
    fn gossip_frames(&mut self, name: &str, sum: &Account, count: f64, k: f64) {
        let key_cache = Frame::KeyCache as usize;
        for (topic, label) in TOPIC_NAMES.iter().enumerate() {
            let row = &sum.frames[topic];
            let eager = row[Frame::Eager as usize];
            let total: f64 = row.iter().sum::<f64>() - row[key_cache];
            self.put(format!("{name}.topic.{label}.eager"), Some(eager / k));
            self.put(format!("{name}.topic.{label}.total"), Some(total / k));
        }
        for (kind, label) in FRAME_NAMES.iter().enumerate() {
            let bytes: f64 = sum.frames.iter().map(|row| row[kind]).sum();
            self.put(format!("{name}.frame.{label}"), Some(bytes / k));
        }
        let frames: f64 = sum.eager_frames.iter().sum();
        self.put(format!("{name}.eager_frames"), Some(frames / count));
    }

    /// Highest load of any node over one minute and its longest backlog, per role.
    fn peaks(&mut self, sim: &Sim) {
        for (full, name) in [(true, "full"), (false, "leaf")] {
            let (mut uplink, mut verify) = (Peak::default(), Peak::default());
            for (node, acc) in sim.nodes.iter().zip(&sim.accounts) {
                if node.full == full {
                    uplink.add(acc.uplink.load, acc.uplink.backlog);
                    verify.add(acc.verify.load, acc.verify.backlog);
                }
            }
            for (peak, what) in [(uplink, "uplink"), (verify, "verify")] {
                self.put(format!("peak.{name}.{what}_load"), Some(peak.load));
                let ms = peak.backlog / 1_000.0;
                self.put(format!("peak.{name}.{what}_backlog_ms"), Some(ms));
            }
        }
    }

    /// Whether some node was offered more work in a minute than it can do.
    pub fn saturated(&self) -> bool {
        PEAK_LOADS
            .iter()
            .any(|k| self.get(k).is_some_and(|v| v > 1.0))
    }

    fn per_leaf_cost(&mut self, sim: &Sim) {
        // Leases move after a crash, so the divisor is the time each one was held.
        let (mut bytes, mut leases, mut active) = (0.0, 0.0, 0.0);
        for (node, acc) in sim.nodes.iter().zip(&sim.accounts) {
            if node.full && !node.churned && !node.old {
                bytes += acc.leaf_service;
                leases += acc.lease_minutes * 60.0;
                active += acc.active_lease_minutes * 60.0;
            }
        }
        self.put("full.cost_per_leaf", (leases > 0.0).then(|| bytes / leases));
        self.put(
            "full.cost_per_active_lease",
            (active > 0.0).then(|| bytes / active),
        );
    }

    fn fleet(&mut self, sim: &Sim, secs: f64) {
        let m = &sim.metrics;
        let ratio = |c: [f64; 2]| (c[1] > 0.0).then(|| c[0] / c[1]);
        self.put("app.delivery", m.app_delivery.value());
        self.put("app.samples", Some(m.app_delivery.all as f64));
        self.put("app.delivery_healing", m.app_delivery_healing.value());
        self.put("app.delivery_after_healing", m.app_delivery_after.value());
        self.put("app.delivery_legacy", m.app_delivery_legacy.value());
        self.put("revocation.delivery", m.rev_delivery.value());
        self.put(
            "revocation.delivery_healing",
            m.rev_delivery_healing.value(),
        );
        self.put(
            "revocation.delivery_after_healing",
            m.rev_delivery_after.value(),
        );
        self.put("dm.delivery", m.dm_delivery.value());
        self.put("dm.samples", Some(m.dm_delivery.all as f64));
        self.put("dm.delivery_before", m.dm_delivery_before.value());
        self.put("dm.delivery_healing", m.dm_delivery_healing.value());
        self.put("dm.delivery_after_healing", m.dm_delivery_after.value());
        for (name, h) in [
            ("app.latency_full", &m.app_latency_full),
            ("app.latency_leaf", &m.app_latency_leaf),
            ("app.latency_healing", &m.app_latency_healing),
            ("dm.latency", &m.dm_latency),
            ("revocation.online", &m.rev_online),
            ("revocation.waking", &m.rev_waking),
            ("dht.latency", &m.dht_latency),
        ] {
            for (label, q) in [("p50", 0.5), ("p95", 0.95), ("p99", 0.99)] {
                self.put(format!("{name}_{label}_ms"), h.q(q));
            }
            self.put(format!("{name}_max_ms"), h.max_ms());
        }
        self.put("revocation.waking_samples", Some(m.rev_waking.count as f64));
        self.put(
            "revocation.waking_ended_before_60s",
            Some(m.rev_waking_short as f64),
        );
        self.put(
            "revocation.waking_unresolved_60s",
            Some(m.rev_waking_open as f64),
        );
        self.put("copies.app_full", ratio(m.app_copies_full));
        self.put("copies.app_leaf", ratio(m.app_copies_leaf));
        self.put("copies.critical_leaf", ratio(m.critical_copies_leaf));
        self.put("copies.gossip_leaf", ratio(m.gossip_copies_leaf));
        self.put("copies.gossip_full", ratio(m.gossip_copies_full));
        for (name, c) in [
            ("leaf", m.gossip_copies_leaf),
            ("full", m.gossip_copies_full),
        ] {
            let of = sim.nodes.iter().filter(|n| n.full == (name == "full"));
            let nodes = of.count().max(1) as f64;
            self.put(format!("{name}.unique_messages"), Some(c[1] / nodes));
            self.put(format!("{name}.dups_per_unique"), ratio(c).map(|v| v - 1.0));
        }
        let leaves = sim.nodes.iter().filter(|n| !n.full).count().max(1) as f64;
        self.put("leaf.degraded_forwards", Some(m.degraded / leaves));
        let per_hour = 3_600.0 / secs;
        self.put(
            "leaf.unique_messages_per_hour",
            Some(m.gossip_copies_leaf[1] / leaves * per_hour),
        );
        self.put(
            "leaf.push_deduped_ratio",
            (m.push_first > 0.0).then(|| m.push_deduped / m.push_first),
        );
        self.put(
            "ihave.signed_byte_share",
            (m.ihave_bytes > 0.0).then(|| m.ihave_signed_bytes / m.ihave_bytes),
        );
        for (name, v) in [
            ("graft.armed_per_leaf_hour", m.graft_armed),
            ("graft.primary_per_leaf_hour", m.graft_primary),
            ("graft.fallback_per_leaf_hour", m.graft_fallback),
        ] {
            self.put(name, Some(v / leaves * per_hour));
        }
        self.put("leaf.digest_pulls", Some(m.digest_pulls));
        self.put(
            "single_sig_unservable",
            Some(m.single_sig_unservable as f64),
        );
        self.put(
            "snapshot.rounds_per_leaf_hour",
            Some(m.snapshot_rounds / leaves * per_hour),
        );
        self.put(
            "redial.attempts_per_leaf_minute",
            Some(m.redial_attempts / leaves / (secs / 60.0)),
        );
        self.put(
            "redial.success",
            (m.redial_attempts > 0.0).then(|| m.redial_ok / m.redial_attempts),
        );
        for (name, g) in [
            ("conn.a_full", m.plane_a_full),
            ("conn.a_leaf", m.plane_a_leaf),
            ("conn.b_full", m.plane_b_full),
            ("conn.b_leaf", m.plane_b_leaf),
            ("conn.c_full", m.plane_c),
            ("conn.d_full", m.plane_d),
            ("conn.seed_inbound", m.seed_inbound),
            ("topology.partitions", m.partitions),
            ("topology.orphan_leaves", m.orphan_leaves),
        ] {
            self.put(format!("{name}_mean"), g.mean());
            self.put(format!("{name}_max"), g.mean().map(|_| g.max));
        }
        self.put("conn.b_evictions", Some(m.plane_b_evictions as f64));
        self.put("topology.heal_s", m.heal_us.map(|t| t as f64 / 1e6));
        for (name, ok, fb) in [
            ("clean", m.dht_clean, m.dht_fallback_clean),
            ("sybil", m.dht_sybil, m.dht_fallback_sybil),
            ("targeted", m.dht_targeted, m.dht_fallback_targeted),
        ] {
            self.put(format!("dht.success_{name}"), ok.value());
            self.put(format!("dht.anchor_fallback_{name}"), fb.value());
        }
        self.put("dht.success_healing", m.dht_healing.value());
        self.put("dht.anchor_revocations", m.dht_anchor_revocations.value());
        self.put("dht.lookup_bytes_mean", m.dht_lookup_bytes.mean());
        self.put("sampling.floods_simulated", Some(m.floods_sampled as f64));
        self.put("sampling.floods_represented", Some(m.floods_represented));
        self.put("sampling.max_gap_s", Some(sim.sample_gap_max / SEC as f64));
    }

    pub fn json(&self) -> Json {
        let c = &self.cfg;
        obj(vec![
            ("scenario", c.scenario.name().into()),
            ("faults", c.faults.name().into()),
            ("single_sig", c.single_sig.name().into()),
            ("n", (c.n as u64).into()),
            ("fulls", (c.fulls() as u64).into()),
            ("legacy_fraction", c.legacy_fraction.into()),
            ("loss", c.loss.into()),
            ("seed", c.seed.into()),
            ("minutes", c.minutes.into()),
            ("warmup_minutes", c.warmup_minutes.into()),
            ("dht_via_relay", c.dht_via_relay.into()),
            ("retire_cards", c.retire_cards.into()),
            ("split_subjects", c.split_subjects.into()),
            ("app_messages", (c.work.app_messages as u64).into()),
            ("event_budget", c.event_budget.into()),
            ("leaf_cap_bytes_per_s", c.leaf_cap_bytes_per_s.into()),
            ("ihave_flush_ms", (c.ihave_flush / 1_000).into()),
            ("saturated", Json::Bool(self.saturated())),
            ("trace_hash", Json::Str(format!("{:016x}", self.trace_hash))),
            ("events", self.events.into()),
            (
                "values",
                Json::Obj(
                    self.values
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::Num(*v)))
                        .collect(),
                ),
            ),
        ])
    }

    /// Whether the run can answer the SIM-PLAN churn gates.
    pub fn churned(&self) -> bool {
        self.cfg.faults != Faults::Clean
    }

    pub fn step(&self) -> Scenario {
        self.cfg.scenario
    }

    #[cfg(test)]
    pub fn for_test(cfg: Config, values: &[(&str, f64)]) -> Self {
        Self {
            shocked: cfg.faults == Faults::Shock,
            cfg,
            trace_hash: 0,
            events: 0,
            values: values.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        }
    }
}
