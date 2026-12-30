//! Behaviour checks on small networks.

use x0x_sim::config::{Config, Faults, Scenario, SingleSig};
use x0x_sim::dht::Ring;
use x0x_sim::frames::*;
use x0x_sim::report::Report;
use x0x_sim::rng::{mix, Rng};
use x0x_sim::simulate;

fn quick(s: Scenario, n: usize) -> Config {
    let mut c = Config::new(s, n);
    c.minutes = 20;
    c.event_budget = 2e6;
    c.work.app_messages = 30;
    c.work.direct_messages = 100;
    c.work.dht_probes = 100;
    c.work.revocations = 4;
    c
}

fn get(r: &Report, key: &str) -> f64 {
    r.get(key).unwrap_or_else(|| panic!("missing {key}"))
}

#[test]
fn same_seed_gives_the_same_trace_and_metrics() {
    for s in [Scenario::Baseline, Scenario::Step2, Scenario::Step4] {
        let (a, b) = (simulate(quick(s, 60)), simulate(quick(s, 60)));
        assert_eq!(a.trace_hash, b.trace_hash, "{}", s.name());
        assert_eq!(a.json(), b.json(), "{}", s.name());
        let mut other = quick(s, 60);
        other.seed = 2;
        assert_ne!(a.trace_hash, simulate(other).trace_hash, "{}", s.name());
    }
}

#[test]
fn frame_sizes_match_the_design_notes() {
    assert_eq!(OUTER_SIG, 5_261);
    assert_eq!(IDENTITY_SUMMARY, 6_700);
    // topic_handle, push_seq, msg_digest, payload_len.
    assert_eq!(PUSH_DIGEST, 4 + 8 + 32 + 4);
    // key, subkey, seq, hash, header.
    assert_eq!(RECORD_HAVE, 32 + 1 + 8 + 32 + 3);
    assert_eq!(CARRIER_CAP, 49_152);
    assert_eq!(SGPX_HINT, 32 + 1 + 2 + 1 + 4 * 19);
    for size in TOPIC_FRAME {
        assert!(size > OUTER_SIG && size < CARRIER_CAP);
    }
}

#[test]
fn baseline_connections_grow_with_n_up_to_fifty() {
    let held = |n| {
        let mut c = quick(Scenario::Baseline, n);
        c.faults = Faults::Clean;
        get(&simulate(c), "conn.a_leaf_mean")
    };
    assert_eq!(held(20), 19.0);
    assert_eq!(held(40), 39.0);
    let big = held(120);
    assert!((45.0..=50.0).contains(&big), "{big}");
}

#[test]
fn bounded_view_stays_within_twelve_and_leaves_hold_three() {
    let mut c = quick(Scenario::Step2, 300);
    c.faults = Faults::Shock;
    let r = simulate(c);
    assert!(get(&r, "conn.a_full_max") <= 12.0);
    assert!(get(&r, "conn.a_leaf_max") <= 3.0);
}

#[test]
fn clean_runs_deliver_everything() {
    for s in Scenario::ALL {
        let mut c = quick(s, 80);
        c.faults = Faults::Clean;
        c.loss = 0.0;
        let r = simulate(c);
        for key in ["app.delivery", "dm.delivery", "revocation.delivery"] {
            assert_eq!(get(&r, key), 1.0, "{} {key}", s.name());
        }
        assert_eq!(get(&r, "topology.partitions_max"), 0.0, "{}", s.name());
    }
}

#[test]
fn p0p1_fixes_reduce_leaf_traffic() {
    let leaf = |s| get(&simulate(quick(s, 60)), "leaf.idle_all");
    assert!(leaf(Scenario::P0p1) < 0.8 * leaf(Scenario::Baseline));
}

#[test]
fn step1_removes_most_duplicate_application_copies_at_leaves() {
    let copies = |s| get(&simulate(quick(s, 80)), "copies.app_leaf");
    let extra = |s| copies(s) - 1.0;
    assert!(extra(Scenario::Step1) < 0.5 * extra(Scenario::P0p1));
}

#[test]
fn sampled_floods_keep_byte_totals_close_to_a_full_run() {
    let leaf = |budget| {
        let mut c = quick(Scenario::Baseline, 100);
        c.faults = Faults::Clean;
        c.event_budget = budget;
        // Revocation floods are never sampled and would hide the reduction.
        c.work.revocations = 0;
        let r = simulate(c);
        (
            get(&r, "leaf.tx.identity"),
            get(&r, "sampling.floods_simulated"),
        )
    };
    let (exact, all) = leaf(1e9);
    let (estimate, few) = leaf(6e5);
    assert!(few < all / 2.0);
    assert!(
        (estimate / exact - 1.0).abs() < 0.15,
        "{estimate} vs {exact}"
    );
}

#[test]
fn accept_changes_nothing_and_send_shrinks_frames() {
    // P0/P1 has no relay push that already omits the outer signature.
    let run = |mode| {
        let mut c = quick(Scenario::P0p1, 80);
        c.single_sig = mode;
        simulate(c)
    };
    let (off, accept, send) = (
        run(SingleSig::Off),
        run(SingleSig::Accept),
        run(SingleSig::Send),
    );
    assert_eq!(off.trace_hash, accept.trace_hash);
    assert!(get(&send, "leaf.tx.identity") < 0.9 * get(&off, "leaf.tx.identity"));
    assert_eq!(get(&send, "single_sig_unservable"), 0.0);
}

#[test]
fn single_sig_send_starves_legacy_nodes_in_a_mixed_fleet() {
    let run = |mode| {
        let mut c = quick(Scenario::Step2, 100);
        c.single_sig = mode;
        c.legacy_fraction = 0.3;
        simulate(c)
    };
    let (off, send) = (run(SingleSig::Off), run(SingleSig::Send));
    assert_eq!(get(&off, "single_sig_unservable"), 0.0);
    assert!(get(&send, "single_sig_unservable") > 0.0);
    // The legacy nodes never strip a frame themselves, so signed copies still travel.
    assert!(get(&send, "app.delivery_legacy") > 0.5);
}

#[test]
fn legacy_leaves_keep_their_links_and_floods_in_a_bounded_fleet() {
    let mut c = quick(Scenario::Step2, 200);
    c.faults = Faults::Clean;
    c.loss = 0.0;
    c.legacy_fraction = 0.4;
    let r = simulate(c);
    let (old, new) = (
        get(&r, "legacy_leaf.tx.identity"),
        get(&r, "leaf.tx.identity"),
    );
    assert!(old > 2.0 * new, "{old} vs {new}");
    assert_eq!(get(&r, "app.delivery"), 1.0);
    assert!(get(&r, "conn.a_full_max") <= 12.0);
}

/// Runs one configuration per seed at each sampled fraction of background floods.
fn at_fractions(base: &Config, seeds: u64, fractions: &[f64]) -> Vec<Vec<Report>> {
    std::thread::scope(|scope| {
        let jobs: Vec<Vec<_>> = fractions
            .iter()
            .map(|&p| {
                (1..=seeds)
                    .map(|seed| {
                        let mut c = base.clone();
                        c.seed = seed;
                        c.sample_fraction = Some(p);
                        scope.spawn(move || simulate(c))
                    })
                    .collect()
            })
            .collect();
        jobs.into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|j| j.join().expect("simulated"))
                    .collect()
            })
            .collect()
    })
}

fn mean(runs: &[Report], key: &str) -> f64 {
    runs.iter().map(|r| get(r, key)).sum::<f64>() / runs.len() as f64
}

/// Waking results with the same seeds must agree whatever part of the background floods
/// is simulated: revocation topics and lifecycle draws never depend on it.
fn assert_waking_invariant(base: &Config, seeds: u64) {
    let runs = at_fractions(base, seeds, &[1.0, 0.1, 0.01]);
    let name = base.scenario.name();
    for sampled in &runs[1..] {
        for (a, b) in runs[0].iter().zip(sampled) {
            // The lifecycle is the same event for event.
            for key in ["conn.d_full_mean", "conn.a_full_mean"] {
                assert_eq!(a.get(key), b.get(key), "{name} {key}");
            }
            let wakes = |r: &Report| {
                get(r, "revocation.waking_samples") + get(r, "revocation.waking_ended_before_60s")
            };
            let (x, y) = (wakes(a), wakes(b));
            assert!((x - y).abs() <= 0.02 * x + 3.0, "{name} wakes {x} {y}");
        }
        for (key, slack_ms) in [
            ("revocation.waking_p50_ms", 500.0),
            ("revocation.waking_p95_ms", 4_000.0),
            ("revocation.waking_p99_ms", 8_000.0),
        ] {
            let (a, b) = (mean(&runs[0], key), mean(sampled, key));
            println!("{name} N={} {key}: exact {a:.0} sampled {b:.0}", base.n);
            assert!((a - b).abs() <= 0.25 * a + slack_ms, "{name} {key} {a} {b}");
        }
    }
}

#[test]
fn waking_revocation_does_not_depend_on_flood_sampling() {
    for s in [Scenario::P0p1, Scenario::Step2] {
        let mut c = quick(s, 1_000);
        c.faults = Faults::Churn;
        c.work.revocations = 12;
        assert_waking_invariant(&c, 2);
    }
}

#[test]
fn waking_revocation_in_a_mixed_fleet_does_not_depend_on_flood_sampling() {
    let mut c = quick(Scenario::Step2, 300);
    c.faults = Faults::Churn;
    c.legacy_fraction = 0.3;
    c.work.revocations = 12;
    assert_waking_invariant(&c, 4);
}

#[test]
fn sampled_floods_keep_the_latency_of_a_full_run() {
    let mut c = quick(Scenario::Baseline, 150);
    c.minutes = 40;
    let runs = at_fractions(&c, 6, &[1.0, 0.1]);
    for key in ["app.latency_leaf_p95_ms", "app.latency_full_p95_ms"] {
        let (a, b) = (mean(&runs[0], key), mean(&runs[1], key));
        println!("{key}: exact {a} sampled {b}");
        assert!((b / a - 1.0).abs() < 0.20, "{key} {a} {b}");
    }
}

#[test]
fn sampled_overload_still_breaks_delivery() {
    let mut c = quick(Scenario::Step2, 200);
    c.event_budget = 1e6;
    c.work.caps_request_per_node = 20_000.0;
    let r = simulate(c);
    assert!(get(&r, "all_full.uplink_load") > 1.0);
    assert!(get(&r, "peak.full.uplink_load") > 1.0);
    assert!(r.saturated());
    assert!(get(&r, "app.delivery") < 0.9);
}

#[test]
fn delivery_after_the_healing_window_is_reported() {
    let mut c = quick(Scenario::Step2, 200);
    c.minutes = 40;
    c.work.app_messages = 120;
    c.faults = Faults::Shock;
    let r = simulate(c.clone());
    for key in [
        "app.delivery_healing",
        "app.delivery_after_healing",
        "dm.delivery_before",
        "dm.delivery_healing",
        "dm.delivery_after_healing",
        "app.latency_healing_p95_ms",
    ] {
        assert!(get(&r, key) > 0.5, "{key}");
    }
    c.faults = Faults::Churn;
    assert!(simulate(c).get("app.delivery_after_healing").is_none());
}

#[test]
fn cost_per_leaf_does_not_drop_because_leases_move_in_a_crash() {
    let cost = |faults| {
        let mut c = quick(Scenario::Step4, 300);
        c.minutes = 40;
        c.faults = faults;
        get(&simulate(c), "full.cost_per_leaf")
    };
    let ratio = cost(Faults::Shock) / cost(Faults::Churn);
    assert!((0.9..1.25).contains(&ratio), "{ratio}");
}

#[test]
fn one_dht_key_per_subject_halves_the_refresh_cost() {
    let dht = |split| {
        let mut c = quick(Scenario::Step4, 200);
        c.faults = Faults::Clean;
        c.split_subjects = split;
        get(&simulate(c), "leaf.tx.dht")
    };
    let ratio = dht(true) / dht(false);
    assert!((1.7..2.1).contains(&ratio), "{ratio}");
}

#[test]
fn a_mixed_fleet_keeps_broadcasting_at_step4() {
    let mut c = quick(Scenario::Step4, 80);
    assert!(c.policy().lookup);
    c.legacy_fraction = 0.1;
    assert!(!c.policy().lookup);
    assert!(get(&simulate(c), "full.tx.identity") > 0.0);
}

#[test]
fn ring_closest_matches_a_full_sort() {
    let ids: Vec<(u64, u32)> = (0..500u32).map(|i| (mix(u64::from(i)), i)).collect();
    let ring = Ring::new(ids.clone());
    let mut rng = Rng::new(7);
    for _ in 0..50 {
        let key = rng.next_u64();
        let mut all: Vec<(u64, u32)> = ids.iter().map(|&(id, n)| (id ^ key, n)).collect();
        all.sort_unstable();
        let want: Vec<u32> = all.iter().take(20).map(|x| x.1).collect();
        assert_eq!(ring.closest(key, 20), want);
    }
}

#[test]
fn t1_leaves_degrade_in_lockstep_rounds_and_never_without_a_cap() {
    let mut c = Config::t1(false);
    let capped = simulate(c.clone());
    c.leaf_cap_bytes_per_s = 0.0;
    let open = simulate(c);
    assert_eq!(get(&open, "leaf.degraded_forwards"), 0.0);
    assert!(get(&capped, "leaf.degraded_forwards") > 0.0);
    // Two 600 s rounds of four heartbeat topics from the 44 other nodes. IHAVEs go to a
    // sample of lazy peers and anti-entropy repairs nothing here, so a few can miss a Leaf.
    let unique = get(&capped, "leaf.unique_messages");
    assert!((351.8..=352.0).contains(&unique), "{unique}");
}

#[test]
fn an_empty_store_publishes_empty_snapshots() {
    let mut c = quick(Scenario::Baseline, 60);
    c.work.revocations = 0;
    assert!(get(&simulate(c), "leaf.app_tx.revocation") > 0.0);
    // T1 nodes start together, and their 2 h fallback timer lies outside the window.
    let t1 = simulate(Config::t1(true));
    assert_eq!(get(&t1, "leaf.app_tx.revocation"), 0.0);
}

#[test]
fn delay_without_loss_leaves_duplicates_near_the_base() {
    let base = simulate(Config::t1(false));
    let mut c = Config::t1(true);
    c.loss = 0.0;
    let delay = simulate(c);
    let dups = |r: &Report| get(r, "leaf.dups_per_unique");
    let (a, b) = (dups(&base), dups(&delay));
    assert!((a - b).abs() < 0.05, "{a} {b}");
}

#[test]
fn step4_retires_presence_beacons() {
    let presence = |s| get(&simulate(quick(s, 80)), "leaf.tx.presence");
    assert!(presence(Scenario::Step3) > 100.0);
    assert_eq!(presence(Scenario::Step4), 0.0);
}

#[test]
fn udp_bytes_exceed_application_bytes() {
    let r = simulate(quick(Scenario::Step2, 80));
    for node in ["leaf", "full"] {
        for dir in ["tx", "rx"] {
            let app = get(&r, &format!("{node}.app_{dir}.total"));
            let udp = get(&r, &format!("{node}.{dir}.total"));
            assert!(app > 0.0 && udp > 1.03 * app, "{node} {dir} {udp} {app}");
        }
    }
}
