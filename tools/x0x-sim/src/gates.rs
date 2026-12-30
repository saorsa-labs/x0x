//! SIM-PLAN section 4 gates with the staging rule.

use crate::config::Scenario;
use crate::json::{obj, Json};
use crate::report::{Report, PEAK_LOADS};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    /// The gate starts at a later step, or this run does not exercise it.
    NotApplicable,
    /// The gate applies, but the run it compares with, or every sample, is missing.
    NotRun,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::NotApplicable => "n/a",
            Self::NotRun => "not run",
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

    /// A row against another run. Without that run the gate is open, not passed.
    fn compare(&mut self, gate: &'static str, value: Option<f64>, limit: f64, on: bool) {
        self.row(gate, value, limit, true, on);
        if let (true, None, Some(row)) = (on, value, self.rows.last_mut()) {
            row.verdict = Verdict::NotRun;
        }
    }

    /// Delivery after the healing window. A fleet that did not heal in time fails it.
    fn healed(&mut self, gate: &'static str, key: &str) {
        let on = self.r.shocked;
        self.row(gate, self.r.get(key), 0.9999, false, on);
        let late = self.r.get("topology.heal_s").is_none_or(|s| s > 60.0);
        if let (true, Some(row)) = (on, self.rows.last_mut()) {
            if late {
                row.verdict = Verdict::Fail;
            } else if row.value.is_none() {
                row.verdict = Verdict::NotRun;
            }
        }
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
/// same step at N = 1k. Gates that need them show `not run` without them.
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
    t.healed(
        "App delivery after the healing window",
        "app.delivery_after_healing",
    );
    t.min(
        "App delivery <= 30 s, legacy nodes",
        "app.delivery_legacy",
        0.9999,
        r.cfg.legacy_fraction > 0.0,
    );
    t.min(
        "Revocation delivery, clean",
        "revocation.delivery",
        1.0,
        clean,
    );
    t.min(
        "Revocation delivery <= 30 s, churn",
        "revocation.delivery",
        0.9999,
        churn,
    );
    t.healed(
        "Revocation delivery after the healing window",
        "revocation.delivery_after_healing",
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
    // Only the N = 100k column of SIM-PLAN relaxes this limit, and only under churn.
    let copies = if churn && r.cfg.n >= 100_000 {
        2.0
    } else {
        1.5
    };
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
    for (gate, key) in [
        "Peak 60 s uplink load, Full",
        "Peak 60 s uplink load, Leaf",
        "Peak 60 s verify load, Full",
        "Peak 60 s verify load, Leaf",
    ]
    .into_iter()
    .zip(PEAK_LOADS)
    {
        t.max(gate, key, 1.0, true);
    }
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
        "Partitions outside the healing window (max)",
        "topology.partitions_max",
        0.0,
        true,
    );
    t.max(
        "Leaves without a live relay outside the healing window (max)",
        "topology.orphan_leaves_max",
        0.0,
        s2,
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
    t.min(
        "Revocations held by a live anchor",
        "dht.anchor_revocations",
        1.0,
        s3 && r.cfg.n >= 100_000,
    );
    let staged = s1 && !s4;
    for (gate, key) in [
        ("Leaf idle vs previous step (ratio)", "leaf.idle_all"),
        ("Full idle vs previous step (ratio)", "all_full.idle_all"),
    ] {
        let ratio = previous.and_then(|p| Some(r.get(key)? / p.get(key)?));
        t.compare(gate, ratio, 1.0, staged);
    }
    let ratio = |key: &str| at_1k.and_then(|b| Some(r.get(key)? / b.get(key)?));
    let big = s4 && r.cfg.n >= 100_000;
    let leaf = ratio("leaf.idle_plan").map(|v| (v - 1.0).abs());
    t.compare("Leaf idle, deviation from N=1k", leaf, 0.10, big);
    let full = ratio("all_full.idle_excl_service");
    t.compare("Full idle vs N=1k (ratio)", full, 2.0, big);
    t.rows
}

/// Goes next to every table of idle figures.
pub const IDLE_NOTE: &str = "`idle, plan` is what the SIM-PLAN gates measure. It leaves out \
space cards, group sync and refused traffic. `idle, all` includes them and has no ceiling; it \
is what an idle node moves.";

/// Idle bytes with and without the classes that the gates leave out.
fn idle_table(r: &Report) -> String {
    let mut s = format!("\n## Idle traffic (B/s, TX+RX)\n\n{IDLE_NOTE}\n\n");
    s.push_str("| Node | idle, plan | space cards | group sync | refused | idle, all |\n");
    s.push_str("|---|---|---|---|---|---|\n");
    for (name, node) in [("Leaf", "leaf"), ("Full", "full")] {
        let class = |c: &str| {
            let of = |d: &str| r.full_or_relay(&format!("{node}.{d}.{c}"));
            Some(of("tx")? + of("rx")?)
        };
        let cells = [
            r.full_or_relay(&format!("{node}.idle_plan")),
            class("space_cards"),
            class("group_sync"),
            class("refused"),
            r.full_or_relay(&format!("{node}.idle_all")),
        ]
        .map(format_value);
        let _ = writeln!(s, "| {name} | {} |", cells.join(" | "));
    }
    s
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
    if r.saturated() {
        s.push_str("**Saturated:** a node was offered more work in a minute than it can do.\n\n");
    }
    let warm = c.window_us().0 as f64 / 1e6;
    if let Some(gap) = r.get("sampling.max_gap_s").filter(|g| *g >= warm) {
        let _ = writeln!(
            s,
            "**Sparse sampling:** {gap:.0} s between samples of a topic; warmup is {warm} s.\n"
        );
    }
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
    s.push_str(&idle_table(r));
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
        assert_eq!(verdict(&evaluate(&same, None, None), gate), Verdict::NotRun);
    }

    #[test]
    fn full_regression_gate_covers_fleets_of_relay_fulls_only() {
        let at = |step, idle| {
            let v = [("relay_full.idle_all", idle), ("all_full.idle_all", idle)];
            report(step, 1_000, Faults::Churn, &v)
        };
        let (prev, now) = (at(Scenario::Step1, 100.0), at(Scenario::Step2, 101.0));
        assert_eq!(
            verdict(
                &evaluate(&now, Some(&prev), None),
                "Full idle vs previous step (ratio)"
            ),
            Verdict::Fail
        );
    }

    #[test]
    fn full_copies_limit_relaxes_only_at_100k_under_churn() {
        let gate = "True copies per message, Full";
        let at = |n, faults| {
            let r = report(Scenario::Step2, n, faults, &[("copies.app_full", 1.8)]);
            verdict(&evaluate(&r, None, None), gate)
        };
        assert_eq!(at(10_000, Faults::Churn), Verdict::Fail);
        assert_eq!(at(100_000, Faults::Churn), Verdict::Pass);
        assert_eq!(at(100_000, Faults::Clean), Verdict::Fail);
    }

    #[test]
    fn clean_revocation_delivery_must_be_complete() {
        let v = [("revocation.delivery", 0.99995)];
        let at = |f| evaluate(&report(Scenario::Step2, 100, f, &v), None, None);
        assert_eq!(
            verdict(&at(Faults::Clean), "Revocation delivery, clean"),
            Verdict::Fail
        );
        assert_eq!(
            verdict(&at(Faults::Churn), "Revocation delivery <= 30 s, churn"),
            Verdict::Pass
        );
    }

    #[test]
    fn the_report_shows_idle_traffic_with_and_without_the_ungated_classes() {
        let v = [
            ("leaf.idle_plan", 140.0),
            ("leaf.idle_all", 2_140.0),
            ("leaf.tx.space_cards", 500.0),
            ("leaf.rx.space_cards", 1_500.0),
            ("relay_full.idle_all", 9_000.0),
        ];
        let r = report(Scenario::Step4, 100, Faults::Churn, &v);
        let text = markdown(&r, &evaluate(&r, None, None));
        assert!(
            text.contains("| Leaf | 140 | 2000 | - | - | 2140 |"),
            "{text}"
        );
        assert!(text.contains("| Full | - | - | - | - | 9000 |"), "{text}");
        assert!(text.contains(IDLE_NOTE));
    }

    #[test]
    fn overload_fails_whatever_the_delivery() {
        let gate = "Peak 60 s uplink load, Full";
        let at = |load| {
            let v = [("peak.full.uplink_load", load), ("app.delivery", 1.0)];
            let r = report(Scenario::Step2, 1_000, Faults::Churn, &v);
            let rows = evaluate(&r, None, None);
            assert_eq!(markdown(&r, &rows).contains("Saturated"), load > 1.0);
            verdict(&rows, gate)
        };
        assert_eq!(at(0.99), Verdict::Pass);
        assert_eq!(at(1.01), Verdict::Fail);
    }

    #[test]
    fn delivery_after_healing_needs_samples_and_a_healed_overlay() {
        let gate = "App delivery after the healing window";
        let at = |heal, delivery: Option<f64>| {
            let mut v = vec![("topology.heal_s", heal)];
            v.extend(delivery.map(|d| ("app.delivery_after_healing", d)));
            let r = report(Scenario::Step2, 100, Faults::Shock, &v);
            verdict(&evaluate(&r, None, None), gate)
        };
        assert_eq!(at(20.0, Some(1.0)), Verdict::Pass);
        assert_eq!(at(20.0, Some(0.99)), Verdict::Fail);
        assert_eq!(at(20.0, None), Verdict::NotRun);
        assert_eq!(at(61.0, Some(1.0)), Verdict::Fail);
        let unhealed = report(Scenario::Step2, 100, Faults::Shock, &[]);
        let rows = evaluate(&unhealed, None, None);
        assert_eq!(verdict(&rows, gate), Verdict::Fail);
    }

    #[test]
    fn legacy_delivery_is_gated_only_in_a_mixed_fleet() {
        let gate = "App delivery <= 30 s, legacy nodes";
        let v = [("app.delivery_legacy", 0.9)];
        let mut r = report(Scenario::Step2, 100, Faults::Churn, &v);
        let rows = evaluate(&r, None, None);
        assert_eq!(verdict(&rows, gate), Verdict::NotApplicable);
        r.cfg.legacy_fraction = 0.3;
        assert_eq!(verdict(&evaluate(&r, None, None), gate), Verdict::Fail);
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
