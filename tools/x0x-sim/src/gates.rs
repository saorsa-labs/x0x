//! SIM-PLAN section 4 gates with the staging rule.

use crate::config::Scenario;
use crate::json::{obj, Json};
use crate::report::Report;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    /// The gate starts at a later step, or this run does not exercise it.
    NotApplicable,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotApplicable => "n/a",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Row {
    pub gate: &'static str,
    pub value: Option<f64>,
    pub limit: f64,
    pub at_most: bool,
    pub verdict: Verdict,
}

/// Sampling noise allowed before a step counts as a bandwidth regression.
const REGRESSION_SLACK: f64 = 1.02;

struct Table<'a> {
    r: &'a Report,
    rows: Vec<Row>,
}

impl Table<'_> {
    fn row(&mut self, gate: &'static str, value: Option<f64>, limit: f64, at_most: bool, on: bool) {
        let verdict = match value {
            _ if !on => Verdict::NotApplicable,
            None => Verdict::Fail,
            Some(v) if (at_most && v <= limit) || (!at_most && v >= limit) => Verdict::Pass,
            Some(_) => Verdict::Fail,
        };
        self.rows.push(Row {
            gate,
            value,
            limit,
            at_most,
            verdict,
        });
    }

    fn max(&mut self, gate: &'static str, key: &str, limit: f64, on: bool) {
        self.row(gate, self.r.get(key), limit, true, on);
    }

    fn min(&mut self, gate: &'static str, key: &str, limit: f64, on: bool) {
        self.row(gate, self.r.get(key), limit, false, on);
    }
}

fn full_ceiling(n: usize) -> f64 {
    match n {
        0..=100 => 2_000.0,
        101..=1_000 => 3_000.0,
        1_001..=10_000 => 4_000.0,
        _ => 5_000.0,
    }
}

/// `previous` is the prior rollout step at the same N, loss and seed; `at_1k` is the
/// same step at N = 1k. Gates that need them are n/a without them.
pub fn evaluate(r: &Report, previous: Option<&Report>, at_1k: Option<&Report>) -> Vec<Row> {
    let step = r.step();
    let churn = r.churned();
    let clean = !churn;
    let (s1, s2, s3, s4) = (
        step >= Scenario::Step1,
        step >= Scenario::Step2,
        step >= Scenario::Step3,
        step >= Scenario::Step4,
    );
    let mut t = Table {
        r,
        rows: Vec::new(),
    };
    t.max(
        "Leaf idle, plan classes, TX+RX (B/s)",
        "leaf.idle_plan",
        150.0,
        s4,
    );
    let full = r.full_or_relay("full.idle_excl_service");
    t.row(
        "Full idle excl. leaf service, TX+RX (B/s)",
        full,
        full_ceiling(r.cfg.n),
        true,
        s4,
    );
    t.max(
        "Full cost per attached Leaf (B/s)",
        "full.cost_per_leaf",
        60.0,
        s4,
    );
    t.min("App delivery, clean", "app.delivery", 1.0, clean);
    t.min("DM delivery, clean", "dm.delivery", 1.0, clean);
    t.min("App delivery <= 30 s, churn", "app.delivery", 0.9999, churn);
    t.min("DM delivery <= 30 s, churn", "dm.delivery", 0.9999, churn);
    t.min(
        "Revocation delivery <= 30 s",
        "revocation.delivery",
        0.9999,
        true,
    );
    t.max(
        "App latency p95, Full (ms)",
        "app.latency_full_p95_ms",
        500.0,
        true,
    );
    t.max(
        "App latency p95, Leaf (ms)",
        "app.latency_leaf_p95_ms",
        800.0,
        true,
    );
    t.max(
        "App latency p99, Full (ms)",
        "app.latency_full_p99_ms",
        2_000.0,
        true,
    );
    t.max(
        "App latency p99, Leaf (ms)",
        "app.latency_leaf_p99_ms",
        2_000.0,
        true,
    );
    let copies = if churn { 2.0 } else { 1.5 };
    t.max(
        "True copies per message, Full",
        "copies.app_full",
        copies,
        s2,
    );
    t.max(
        "True copies per message, Leaf Normal",
        "copies.app_leaf",
        1.1,
        s1,
    );
    t.max(
        "True copies per message, Leaf Critical",
        "copies.critical_leaf",
        2.0,
        s3,
    );
    t.max(
        "Revocation online p99 (ms)",
        "revocation.online_p99_ms",
        5_000.0,
        true,
    );
    t.max(
        "Revocation online max (ms)",
        "revocation.online_max_ms",
        30_000.0,
        true,
    );
    t.max(
        "Revocation waking p99 (ms)",
        "revocation.waking_p99_ms",
        10_000.0,
        churn,
    );
    t.max(
        "Waking nodes stale after 60 s",
        "revocation.waking_unresolved_60s",
        0.0,
        churn,
    );
    t.max(
        "Waking max (ms)",
        "revocation.waking_max_ms",
        60_000.0,
        churn,
    );
    t.max(
        "Plane A connections, Full (max)",
        "conn.a_full_max",
        12.0,
        s2,
    );
    t.max(
        "Plane B connections, Full (max)",
        "conn.b_full_max",
        32.0,
        s2,
    );
    t.max(
        "Plane C connections, Full (max)",
        "conn.c_full_max",
        2.0,
        s2,
    );
    t.max(
        "Idle Leaf relay connections (max)",
        "conn.a_leaf_max",
        3.0,
        s2,
    );
    t.max(
        "Partitions before the shock (max)",
        "topology.partitions_max",
        0.0,
        true,
    );
    t.max(
        "Heal after 30% Full crash (s)",
        "topology.heal_s",
        60.0,
        r.shocked,
    );
    t.min("DHT lookup success, clean", "dht.success_clean", 0.999, s3);
    t.min(
        "DHT lookup success, 20% Sybil",
        "dht.success_sybil",
        0.99,
        s3,
    );
    t.min(
        "DHT lookup success, targeted eclipse",
        "dht.success_targeted",
        0.99,
        s3,
    );
    let staged = s1 && !s4;
    for (gate, key) in [
        ("Leaf idle vs previous step (ratio)", "leaf.idle_all"),
        ("Full idle vs previous step (ratio)", "full.idle_all"),
    ] {
        let ratio = previous.and_then(|p| Some(r.get(key)? / p.get(key)?));
        t.row(
            gate,
            ratio,
            REGRESSION_SLACK,
            true,
            staged && ratio.is_some(),
        );
    }
    let ratio = |key: &str| at_1k.and_then(|b| Some(r.get(key)? / b.get(key)?));
    let big = s4 && r.cfg.n >= 100_000;
    let leaf = ratio("leaf.idle_plan").map(|v| (v - 1.0).abs());
    t.row(
        "Leaf idle, deviation from N=1k",
        leaf,
        0.10,
        true,
        big && leaf.is_some(),
    );
    let full = ratio("full.idle_excl_service");
    t.row(
        "Full idle vs N=1k (ratio)",
        full,
        2.0,
        true,
        big && full.is_some(),
    );
    t.rows
}

pub fn format_value(v: Option<f64>) -> String {
    match v {
        None => "-".into(),
        Some(v) if v.fract() == 0.0 => format!("{v}"),
        Some(v) if v.abs() >= 100.0 => format!("{v:.0}"),
        Some(v) if v.abs() >= 10.0 => format!("{v:.1}"),
        // Delivery ratios need enough digits to show a 99.99% miss.
        Some(v) => format!("{v:.5}"),
    }
}

pub fn markdown(r: &Report, rows: &[Row]) -> String {
    let c = &r.cfg;
    let mut s = format!(
        "# {} N={} loss={}% faults={} seed={}\n\nTrace hash `{:016x}`, {} events.\n\n",
        c.scenario.name(),
        c.n,
        c.loss * 100.0,
        c.faults.name(),
        c.seed,
        r.trace_hash,
        r.events
    );
    s.push_str("| Gate | Value | Limit | Result |\n|---|---|---|---|\n");
    for row in rows {
        let _ = writeln!(
            s,
            "| {} | {} | {} {} | {} |",
            row.gate,
            format_value(row.value),
            if row.at_most { "<=" } else { ">=" },
            row.limit,
            row.verdict.name()
        );
    }
    s
}

pub fn json(rows: &[Row]) -> Json {
    Json::Arr(
        rows.iter()
            .map(|r| {
                obj(vec![
                    ("gate", r.gate.into()),
                    ("value", r.value.into()),
                    ("op", if r.at_most { "<=" } else { ">=" }.into()),
                    ("limit", r.limit.into()),
                    ("verdict", r.verdict.name().into()),
                ])
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Faults};

    fn verdict(rows: &[Row], gate: &str) -> Verdict {
        rows.iter()
            .find(|r| r.gate == gate)
            .map(|r| r.verdict)
            .expect("gate exists")
    }

    fn report(step: Scenario, n: usize, faults: Faults, values: &[(&str, f64)]) -> Report {
        let mut cfg = Config::new(step, n);
        cfg.faults = faults;
        Report::for_test(cfg, values)
    }

    #[test]
    fn idle_ceiling_applies_only_at_step4() {
        let gate = "Leaf idle, plan classes, TX+RX (B/s)";
        let v = [("leaf.idle_plan", 151.0)];
        let s3 = evaluate(
            &report(Scenario::Step3, 1_000, Faults::Churn, &v),
            None,
            None,
        );
        let s4 = evaluate(
            &report(Scenario::Step4, 1_000, Faults::Churn, &v),
            None,
            None,
        );
        assert_eq!(verdict(&s3, gate), Verdict::NotApplicable);
        assert_eq!(verdict(&s4, gate), Verdict::Fail);
    }

    #[test]
    fn full_ceiling_follows_n() {
        let gate = "Full idle excl. leaf service, TX+RX (B/s)";
        let v = [("full.idle_excl_service", 3_500.0)];
        let at = |n| {
            let r = report(Scenario::Step4, n, Faults::Churn, &v);
            verdict(&evaluate(&r, None, None), gate)
        };
        assert_eq!(at(1_000), Verdict::Fail);
        assert_eq!(at(10_000), Verdict::Pass);
    }

    #[test]
    fn delivery_gate_is_exact_when_clean_and_9999_under_churn() {
        let v = [("app.delivery", 0.99995)];
        let clean = report(Scenario::Step1, 100, Faults::Clean, &v);
        let churn = report(Scenario::Step1, 100, Faults::Churn, &v);
        let (c, h) = (evaluate(&clean, None, None), evaluate(&churn, None, None));
        assert_eq!(verdict(&c, "App delivery, clean"), Verdict::Fail);
        assert_eq!(verdict(&h, "App delivery <= 30 s, churn"), Verdict::Pass);
        assert_eq!(verdict(&h, "App delivery, clean"), Verdict::NotApplicable);
    }

    #[test]
    fn connection_and_dht_gates_are_staged() {
        let v = [("conn.a_full_max", 13.0), ("dht.success_clean", 0.5)];
        let at = |s| evaluate(&report(s, 100, Faults::Churn, &v), None, None);
        let (a, d) = (
            "Plane A connections, Full (max)",
            "DHT lookup success, clean",
        );
        assert_eq!(verdict(&at(Scenario::Step1), a), Verdict::NotApplicable);
        assert_eq!(verdict(&at(Scenario::Step2), a), Verdict::Fail);
        assert_eq!(verdict(&at(Scenario::Step2), d), Verdict::NotApplicable);
        assert_eq!(verdict(&at(Scenario::Step3), d), Verdict::Fail);
    }

    #[test]
    fn regression_gate_compares_with_the_previous_step() {
        let gate = "Leaf idle vs previous step (ratio)";
        let prev = report(
            Scenario::P0p1,
            100,
            Faults::Churn,
            &[("leaf.idle_all", 100.0)],
        );
        let worse = report(
            Scenario::Step1,
            100,
            Faults::Churn,
            &[("leaf.idle_all", 110.0)],
        );
        let same = report(
            Scenario::Step1,
            100,
            Faults::Churn,
            &[("leaf.idle_all", 100.0)],
        );
        assert_eq!(
            verdict(&evaluate(&worse, Some(&prev), None), gate),
            Verdict::Fail
        );
        assert_eq!(
            verdict(&evaluate(&same, Some(&prev), None), gate),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&evaluate(&same, None, None), gate),
            Verdict::NotApplicable
        );
    }

    #[test]
    fn a_missing_value_fails_an_active_gate() {
        let r = report(Scenario::Step4, 100, Faults::Shock, &[]);
        let rows = evaluate(&r, None, None);
        assert_eq!(
            verdict(&rows, "Heal after 30% Full crash (s)"),
            Verdict::Fail
        );
    }
}
