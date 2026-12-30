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
        let r = simulate(c);
        (
            get(&r, "leaf.tx.identity"),
            get(&r, "sampling.floods_simulated"),
        )
    };
    let (exact, all) = leaf(1e9);
    let (estimate, few) = leaf(3e6);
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
    let mut c = quick(Scenario::Step2, 100);
    c.single_sig = SingleSig::Send;
    c.legacy_fraction = 0.3;
    assert!(get(&simulate(c), "single_sig_unservable") > 0.0);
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
