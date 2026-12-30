//! Turns a finished simulation into named values, `metrics.json` and gate rows.

use crate::config::{Config, Faults, Scenario};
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
}

/// A Full that serves more than this many Leaves reports as a relay Full.
const RELAY_LEAVES: usize = 16;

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
        let secs = ((sim.cfg.minutes - sim.cfg.warmup_minutes) * 60) as f64;
        for (group, name) in [
            (Group::Leaf, "leaf"),
            (Group::ChurnedLeaf, "leaf_churned"),
            (Group::Full, "full"),
            (Group::RelayFull, "relay_full"),
        ] {
            r.bandwidth(sim, group, name, secs);
        }
        r.per_leaf_cost(sim, secs);
        r.fleet(sim, secs);
        r
    }

    fn bandwidth(&mut self, sim: &Sim, group: Group, name: &str, secs: f64) {
        let mut sum = Account::default();
        let mut count = 0.0;
        for (node, acc) in sim.nodes.iter().zip(&sim.accounts) {
            let kind = match (node.full, node.churned) {
                (false, false) => Group::Leaf,
                (false, true) => Group::ChurnedLeaf,
                (true, true) => continue,
                (true, false) if node.leaves.len() > RELAY_LEAVES => Group::RelayFull,
                (true, false) => Group::Full,
            };
            if kind != group {
                continue;
            }
            count += 1.0;
            sum.own_publish += acc.own_publish;
            for c in 0..CLASSES {
                for p in 0..3 {
                    sum.tx[c][p] += acc.tx[c][p];
                    sum.rx[c][p] += acc.rx[c][p];
                }
            }
            sum.leaf_service += acc.leaf_service;
            sum.cpu_us += acc.cpu_us;
        }
        self.put(format!("{name}.count"), Some(count));
        if count == 0.0 {
            return;
        }
        let k = count * secs;
        for (dir, table) in [("tx", &sum.tx), ("rx", &sum.rx)] {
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
        self.put(format!("{name}.cpu_fraction"), Some(sum.cpu_us / 1e6 / k));
        let gossip: f64 = [
            Class::Identity,
            Class::Capabilities,
            Class::Revocation,
            Class::Cards,
            Class::Group,
            Class::Dm,
        ]
        .iter()
        .map(|c| sum.tx[*c as usize][0] + sum.tx[*c as usize][1])
        .sum();
        self.put(
            format!("{name}.forward_share"),
            (gossip > 0.0).then(|| 1.0 - sum.own_publish / gossip),
        );
    }

    fn per_leaf_cost(&mut self, sim: &Sim, secs: f64) {
        let (mut bytes, mut leases) = (0.0, 0.0);
        for (node, acc) in sim.nodes.iter().zip(&sim.accounts) {
            if node.full && !node.churned {
                bytes += acc.leaf_service;
                leases += node.leaves.len() as f64;
            }
        }
        self.put(
            "full.cost_per_leaf",
            (leases > 0.0).then(|| bytes / secs / leases),
        );
    }

    fn fleet(&mut self, sim: &Sim, secs: f64) {
        let m = &sim.metrics;
        let ratio = |c: [f64; 2]| (c[1] > 0.0).then(|| c[0] / c[1]);
        let nodes = sim.cfg.n as f64;
        self.put("app.delivery", m.app_delivery.value());
        self.put("app.samples", Some(m.app_delivery.all as f64));
        self.put("app.delivery_after_shock", m.shock_delivery.value());
        self.put("revocation.delivery", m.rev_delivery.value());
        self.put("dm.delivery", m.dm_delivery.value());
        self.put("dm.samples", Some(m.dm_delivery.all as f64));
        for (name, h) in [
            ("app.latency_full", &m.app_latency_full),
            ("app.latency_leaf", &m.app_latency_leaf),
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
        self.put(
            "revocation.waking_samples",
            Some(m.rev_waking.count as f64 + m.rev_waking_open as f64),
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
        let leaves = sim.nodes.iter().filter(|n| !n.full).count().max(1) as f64;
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
            ("graft.armed_per_node_hour", m.graft_armed),
            ("graft.primary_per_node_hour", m.graft_primary),
            ("graft.fallback_per_node_hour", m.graft_fallback),
        ] {
            self.put(name, Some(v / nodes * per_hour));
        }
        self.put("leaf.digest_pulls", Some(m.digest_pulls as f64));
        self.put(
            "single_sig_unservable",
            Some(m.single_sig_unservable as f64),
        );
        self.put(
            "snapshot.rounds_per_node_hour",
            Some(m.snapshot_rounds / nodes * per_hour),
        );
        self.put(
            "redial.attempts_per_node_minute",
            Some(m.redial_attempts / nodes / (secs / 60.0)),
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
        self.put("topology.heal_s", m.heal_us.map(|t| t as f64 / 1e6));
        for (name, ok, fb) in [
            ("clean", m.dht_clean, m.dht_fallback_clean),
            ("sybil", m.dht_sybil, m.dht_fallback_sybil),
            ("targeted", m.dht_targeted, m.dht_fallback_targeted),
        ] {
            self.put(format!("dht.success_{name}"), ok.value());
            self.put(format!("dht.anchor_fallback_{name}"), fb.value());
        }
        self.put("dht.lookup_bytes_mean", m.dht_lookup_bytes.mean());
        self.put("sampling.floods_simulated", Some(m.floods_sampled as f64));
        self.put("sampling.floods_represented", Some(m.floods_represented));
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
