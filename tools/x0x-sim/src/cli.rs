//! Command line: `run`, `sweep`, `calibrate` and `partitions`.

use crate::config::{Config, Faults, Scenario, SingleSig};
use crate::frames::MS;
use crate::gates::{self, Verdict};
use crate::json::{obj, Json};
use crate::metrics::{CLASS_NAMES, IDLE_CLASSES};
use crate::report::Report;
use crate::{calibrate, simulate};
use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

const USAGE: &str = "\
x0x-sim <command> [options]

  run         one simulation; writes metrics.json and gates.md
  sweep       scenarios x N x loss x seeds; writes summary.md and summary.json
  calibrate   N=45 profiles against measured values: T1 clean, T1 netem, live network
  partitions  overlay connectivity and 30% crash healing across many seeds

Common options
  --scenario S     baseline|p0p1|step1|step2|step3|step4 (sweep: comma list)
  --n N            node count (sweep: comma list)
  --loss P         loss in percent (sweep: comma list)
  --faults F       clean|churn|shock (sweep: clean at 0% loss, else shock)
  --single-sig M   off|accept|send
  --full P         Full nodes in percent (default 20)
  --legacy P       percent of nodes on today's release
  --seed S         first seed; --seeds K runs K of them
  --minutes M      simulated minutes (default 60)
  --budget E       event budget for background floods (default 60e6)
  --jobs J         parallel simulations in sweep and partitions
  --out DIR        output directory
  --profile P      calibrate only t1-base45, t1-netem45 or xx315 (default all)
  --calibrate FILE other measured values for the chosen --profile (default xx315)
  --leaf-cap B     Leaf upload cap in B/s, 0 for none (default 125000; xx315 250000)
  --ihave-flush-ms M  IHAVE flush interval of Normal topics (default 300)
  --dht-via-relay  what-if: Leaves publish DHT records through their relay
  --split-subjects sensitivity: agent and machine records have separate DHT keys
  --app-messages K probes per run on the application topic (default 120)
  --soak           workload of a fresh test fleet, to compare with the T1 soak
  --retire-cards   what-if: Step 4 also retires x0x.discovery.groups
";

struct Args {
    scenarios: Option<Vec<Scenario>>,
    n: Option<Vec<usize>>,
    loss: Option<Vec<f64>>,
    faults: Option<Faults>,
    single_sig: SingleSig,
    full: Option<f64>,
    legacy: f64,
    seed: u64,
    seeds: Option<u64>,
    minutes: Option<u64>,
    budget: Option<f64>,
    jobs: usize,
    out: PathBuf,
    targets: Option<PathBuf>,
    dht_via_relay: bool,
    retire_cards: bool,
    split_subjects: bool,
    soak: bool,
    app_messages: Option<usize>,
    profile: Option<String>,
    leaf_cap: Option<f64>,
    ihave_flush_ms: Option<u64>,
}

fn list<T, E: ToString>(v: &str, f: impl Fn(&str) -> Result<T, E>) -> Result<Vec<T>, String> {
    v.split(',')
        .map(|x| f(x).map_err(|e| format!("{x}: {}", e.to_string())))
        .collect()
}

fn percent(v: &str) -> Result<f64, String> {
    let p: f64 = v.parse().map_err(|_| format!("bad percentage {v}"))?;
    if (0.0..=100.0).contains(&p) {
        Ok(p / 100.0)
    } else {
        Err(format!("percentage out of range: {v}"))
    }
}

fn default_out() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| PathBuf::from("target"), PathBuf::from)
        .join("x0x-sim")
}

impl Args {
    fn parse(argv: &[String]) -> Result<Self, String> {
        let mut a = Self {
            scenarios: None,
            n: None,
            loss: None,
            faults: None,
            single_sig: SingleSig::Off,
            full: None,
            legacy: 0.0,
            seed: 1,
            seeds: None,
            minutes: None,
            budget: None,
            jobs: 1,
            out: default_out(),
            targets: None,
            dht_via_relay: false,
            retire_cards: false,
            split_subjects: false,
            soak: false,
            app_messages: None,
            profile: None,
            leaf_cap: None,
            ihave_flush_ms: None,
        };
        let mut it = argv.iter();
        while let Some(key) = it.next() {
            match key.as_str() {
                "--dht-via-relay" => {
                    a.dht_via_relay = true;
                    continue;
                }
                "--soak" => {
                    a.soak = true;
                    continue;
                }
                "--split-subjects" => {
                    a.split_subjects = true;
                    continue;
                }
                "--retire-cards" => {
                    a.retire_cards = true;
                    continue;
                }
                _ => {}
            }
            let v = it.next().ok_or_else(|| format!("{key} needs a value"))?;
            let int = || v.parse::<u64>().map_err(|e| format!("{key}: {e}"));
            match key.as_str() {
                "--scenario" | "--scenarios" => a.scenarios = Some(list(v, Scenario::parse)?),
                "--n" => a.n = Some(list(v, str::parse)?),
                "--loss" => a.loss = Some(list(v, percent)?),
                "--faults" => a.faults = Some(Faults::parse(v)?),
                "--single-sig" => a.single_sig = SingleSig::parse(v)?,
                "--full" => a.full = Some(percent(v)?),
                "--legacy" => a.legacy = percent(v)?,
                "--seed" => a.seed = int()?,
                "--seeds" => a.seeds = Some(int()?.max(1)),
                "--minutes" => a.minutes = Some(int()?),
                "--budget" => a.budget = Some(v.parse().map_err(|_| "bad --budget")?),
                "--app-messages" => a.app_messages = Some(int()? as usize),
                "--profile" => a.profile = Some(v.clone()),
                "--leaf-cap" => a.leaf_cap = Some(v.parse().map_err(|_| "bad --leaf-cap")?),
                "--ihave-flush-ms" => a.ihave_flush_ms = Some(int()?.max(1)),
                "--jobs" => a.jobs = int()?.max(1) as usize,
                "--out" => a.out = PathBuf::from(v),
                "--calibrate" => a.targets = Some(PathBuf::from(v)),
                _ => return Err(format!("unknown option {key}")),
            }
        }
        if a.n.iter().flatten().any(|&n| n < 2) {
            return Err("--n must be at least 2".into());
        }
        Ok(a)
    }

    fn apply(&self, c: &mut Config) -> Result<(), String> {
        c.single_sig = self.single_sig;
        c.legacy_fraction = self.legacy;
        c.dht_via_relay = self.dht_via_relay;
        c.retire_cards = self.retire_cards;
        c.split_subjects = self.split_subjects;
        if self.soak {
            c.use_soak_workload();
        }
        if let Some(k) = self.app_messages {
            c.work.app_messages = k;
        }
        if let Some(b) = self.leaf_cap {
            c.leaf_cap_bytes_per_s = b;
        }
        if let Some(ms) = self.ihave_flush_ms {
            c.ihave_flush = ms * MS;
        }
        if let Some(f) = self.full {
            c.full_fraction = f;
        }
        if let Some(b) = self.budget {
            c.event_budget = b;
        }
        if let Some(m) = self.minutes {
            c.minutes = m;
        }
        if c.minutes < c.warmup_minutes + 5 {
            return Err(format!(
                "--minutes must be at least {}",
                c.warmup_minutes + 5
            ));
        }
        Ok(())
    }

    fn config(&self, s: Scenario, n: usize, loss: f64, seed: u64) -> Result<Config, String> {
        if s < Scenario::Step1 && n > 1_000 {
            return Err(format!(
                "{} runs only to N = 1,000 (SIM-PLAN section 1)",
                s.name()
            ));
        }
        let mut c = Config::new(s, n);
        c.loss = loss;
        c.seed = seed;
        c.faults = self.faults.unwrap_or(if loss == 0.0 {
            Faults::Clean
        } else {
            Faults::Shock
        });
        self.apply(&mut c)?;
        Ok(c)
    }
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn save(dir: &Path, r: &Report, rows: &[gates::Row]) -> Result<(), String> {
    let mut j = r.json();
    if let Json::Obj(f) = &mut j {
        f.push(("gates".into(), gates::json(rows)));
    }
    write(&dir.join("metrics.json"), &j.render())?;
    write(&dir.join("gates.md"), &gates::markdown(r, rows))
}

/// Runs independent simulations on `jobs` threads; each one stays single-threaded.
fn run_all(configs: Vec<Config>, jobs: usize) -> Vec<Report> {
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, Report)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..jobs.min(configs.len()) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(c) = configs.get(i) else { return };
                let start = Instant::now();
                let r = simulate(c.clone());
                println!(
                    "{:>3}/{} {} N={} loss={:.2}% seed={} hash={:016x} events={} wall={:.1}s",
                    i + 1,
                    configs.len(),
                    c.scenario.name(),
                    c.n,
                    c.loss * 100.0,
                    c.seed,
                    r.trace_hash,
                    r.events,
                    start.elapsed().as_secs_f64()
                );
                if let Ok(mut d) = done.lock() {
                    d.push((i, r));
                }
            });
        }
    });
    let mut out = done.into_inner().unwrap_or_default();
    out.sort_by_key(|x| x.0);
    out.into_iter().map(|x| x.1).collect()
}

fn run(a: &Args) -> Result<(), String> {
    let s = a.scenarios.as_ref().map_or(Scenario::Baseline, |s| s[0]);
    let n = a.n.as_ref().map_or(100, |n| n[0]);
    let loss = a.loss.as_ref().map_or(0.02, |l| l[0]);
    let r = simulate(a.config(s, n, loss, a.seed)?);
    let rows = gates::evaluate(&r, None, None);
    save(&a.out, &r, &rows)?;
    println!("{}", gates::markdown(&r, &rows));
    println!("Wrote {}", a.out.display());
    Ok(())
}

fn calibration(a: &Args) -> Result<(), String> {
    let wanted = match (&a.profile, &a.targets) {
        (Some(p), _) => Some(p.as_str()),
        (None, Some(_)) => Some("xx315"),
        (None, None) => None,
    };
    let mut profiles = calibrate::PROFILES.to_vec();
    profiles.retain(|p| wanted.is_none_or(|w| w == p.0));
    if profiles.is_empty() {
        return Err(format!("unknown profile {}", wanted.unwrap_or_default()));
    }
    for (name, config, text) in profiles {
        let text = match &a.targets {
            Some(p) => std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
            None => text.to_string(),
        };
        let targets = Json::parse(&text)?;
        let mut configs = Vec::new();
        for i in 0..a.seeds.unwrap_or(5) {
            let mut c = config();
            a.apply(&mut c)?;
            c.seed = a.seed + i;
            configs.push(c);
        }
        let reports = run_all(configs, a.jobs);
        let result = calibrate::compare(&reports, &targets)?;
        let table = calibrate::markdown(&result);
        write(&a.out.join(format!("calibration-{name}.md")), &table)?;
        let runs = Json::Arr(reports.iter().map(Report::json).collect());
        let j = obj(vec![("lines", calibrate::json(&result)), ("runs", runs)]);
        let file = a.out.join(format!("calibration-{name}.json"));
        write(&file, &j.render())?;
        println!("\n## {name}\n\n{table}");
        for (label, all) in [("emergent", false), ("all", true)] {
            let lines = result.lines.iter();
            let of: Vec<_> = lines.filter(|l| all || l.basis == "emergent").collect();
            let hit = of.iter().filter(|l| l.within() == Some(true)).count();
            println!("{name}: {hit} of {} {label} metrics within ±20%", of.len());
        }
    }
    Ok(())
}

fn sweep(a: &Args) -> Result<(), String> {
    let scenarios = a.scenarios.clone().unwrap_or(Scenario::ALL.to_vec());
    let sizes = a.n.clone().unwrap_or(vec![100, 1_000]);
    let losses = a.loss.clone().unwrap_or(vec![0.0, 0.02, 0.05]);
    let mut configs = Vec::new();
    for &n in &sizes {
        for &loss in &losses {
            for &s in &scenarios {
                if s < Scenario::Step1 && n > 1_000 {
                    println!("skip {} N={n}: today's overlay runs only to N=1k", s.name());
                    continue;
                }
                for i in 0..a.seeds.unwrap_or(3) {
                    configs.push(a.config(s, n, loss, a.seed + i)?);
                }
            }
        }
    }
    let reports = run_all(configs, a.jobs);
    let find = |r: &Report, s: Option<Scenario>, n: usize| {
        let s = s?;
        reports.iter().find(|p| {
            p.cfg.scenario == s
                && p.cfg.n == n
                && p.cfg.loss == r.cfg.loss
                && p.cfg.seed == r.cfg.seed
        })
    };
    let mut rows = Vec::new();
    for r in &reports {
        let step = r.cfg.scenario;
        let prev = (step as usize).checked_sub(1).map(|i| Scenario::ALL[i]);
        let table = gates::evaluate(r, find(r, prev, r.cfg.n), find(r, Some(step), 1_000));
        let c = &r.cfg;
        let dir = a.out.join(format!(
            "{}-n{}-loss{}-seed{}",
            step.name(),
            c.n,
            c.loss * 100.0,
            c.seed
        ));
        save(&dir, r, &table)?;
        rows.push(table);
    }
    let md = summary(&reports, &rows);
    write(&a.out.join("summary.md"), &md)?;
    let j = Json::Arr(
        reports
            .iter()
            .zip(&rows)
            .map(|(r, t)| obj(vec![("run", r.json()), ("gates", gates::json(t))]))
            .collect(),
    );
    write(&a.out.join("summary.json"), &j.render())?;
    println!("\n{md}");
    Ok(())
}

const COLUMNS: [(&str, &str); 31] = [
    ("Leaf idle, plan", "leaf.idle_plan"),
    ("Leaf idle, all", "leaf.idle_all"),
    ("Leaf idle TX", "leaf.tx.idle_plan"),
    ("Leaf idle RX", "leaf.rx.idle_plan"),
    ("Leaf injected rev", "leaf.injected"),
    ("Full idle, plan", "full.idle_plan"),
    ("Full idle, all", "full.idle_all"),
    ("Full idle excl. service", "full.idle_excl_service"),
    ("Full idle TX", "all_full.tx.idle_plan"),
    ("Full idle RX", "all_full.rx.idle_plan"),
    ("Full uplink load", "all_full.uplink_load"),
    ("Full verify load", "all_full.verify_load"),
    ("Full peak uplink", "peak.full.uplink_load"),
    ("Full peak verify", "peak.full.verify_load"),
    ("Full peak uplink backlog ms", "peak.full.uplink_backlog_ms"),
    ("Leaf peak uplink", "peak.leaf.uplink_load"),
    ("Leaf peak uplink backlog ms", "peak.leaf.uplink_backlog_ms"),
    ("Per leaf", "full.cost_per_leaf"),
    ("App delivery", "app.delivery"),
    ("App healing", "app.delivery_healing"),
    ("App after healing", "app.delivery_after_healing"),
    ("DM delivery", "dm.delivery"),
    ("Leaf p95 ms", "app.latency_leaf_p95_ms"),
    ("Copies Full", "copies.app_full"),
    ("Copies Leaf", "copies.app_leaf"),
    ("Rev p99 ms", "revocation.online_p99_ms"),
    ("Wake p99 ms", "revocation.waking_p99_ms"),
    ("Heal s", "topology.heal_s"),
    ("DHT clean", "dht.success_clean"),
    ("DHT targeted", "dht.success_targeted"),
    ("Targeted via anchor", "dht.anchor_fallback_targeted"),
];

fn summary(reports: &[Report], rows: &[Vec<gates::Row>]) -> String {
    let mut s = String::from("# x0x-sim sweep\n\nRates are B/s, TX+RX, mean over seeds.\n\n");
    let _ = writeln!(s, "{}\n", gates::IDLE_NOTE);
    s.push_str("| Scenario | N | Loss % |");
    for (name, _) in COLUMNS {
        let _ = write!(s, " {name} |");
    }
    s.push_str(" Saturated seeds | Gates failed / open |\n|---|---|---|");
    s.push_str(&"---|".repeat(COLUMNS.len() + 2));
    s.push('\n');
    let key = |r: &Report| (r.cfg.scenario, r.cfg.n, r.cfg.loss.to_bits());
    let mut groups: Vec<_> = reports.iter().map(key).collect();
    groups.dedup();
    let mut failures = String::new();
    for &g in &groups {
        let runs: Vec<usize> = (0..reports.len())
            .filter(|&i| key(&reports[i]) == g)
            .collect();
        let loss = f64::from_bits(g.2) * 100.0;
        let _ = write!(s, "| {} | {} | {loss} |", g.0.name(), g.1);
        for (_, k) in COLUMNS {
            let v: Vec<f64> = runs
                .iter()
                .filter_map(|&i| reports[i].full_or_relay(k))
                .collect();
            let mean = (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64);
            let _ = write!(s, " {} |", gates::format_value(mean));
        }
        let mut failed: Vec<(&str, usize)> = Vec::new();
        let mut open = 0;
        for &i in &runs {
            open += rows[i]
                .iter()
                .filter(|r| r.verdict == Verdict::NotRun)
                .count();
            for row in rows[i].iter().filter(|r| r.verdict == Verdict::Fail) {
                match failed.iter_mut().find(|f| f.0 == row.gate) {
                    Some(f) => f.1 += 1,
                    None => failed.push((row.gate, 1)),
                }
            }
        }
        let hot = runs.iter().filter(|&&i| reports[i].saturated()).count();
        let open = open / runs.len();
        let _ = writeln!(s, " {hot} of {} | {} / {open} |", runs.len(), failed.len());
        if !failed.is_empty() {
            let _ = writeln!(failures, "\n**{} N={} loss={loss}%**\n", g.0.name(), g.1);
            for (gate, k) in failed {
                let _ = writeln!(failures, "- {gate}: {k} of {} seeds", runs.len());
            }
        }
    }
    s.push_str("\n## Bytes by class (TX+RX, B/s)\n\n| Scenario | N | Loss % | Node |");
    for class in &CLASS_NAMES[..IDLE_CLASSES] {
        let _ = write!(s, " {class} |");
    }
    s.push_str("\n|---|---|---|---|");
    s.push_str(&"---|".repeat(IDLE_CLASSES));
    s.push('\n');
    for g in &groups {
        for node in ["leaf", "full"] {
            let _ = write!(
                s,
                "| {} | {} | {} | {node} |",
                g.0.name(),
                g.1,
                f64::from_bits(g.2) * 100.0
            );
            for class in &CLASS_NAMES[..IDLE_CLASSES] {
                let v: Vec<f64> = reports
                    .iter()
                    .filter(|r| key(r) == *g)
                    .filter_map(|r| {
                        let get = |d: &str| r.full_or_relay(&format!("{node}.{d}.{class}"));
                        Some(get("tx")? + get("rx")?)
                    })
                    .collect();
                let mean = (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64);
                let _ = write!(s, " {} |", gates::format_value(mean));
            }
            s.push('\n');
        }
    }
    if !failures.is_empty() {
        s.push_str("\n## Failed gates\n");
        s.push_str(&failures);
    }
    s
}

fn partitions(a: &Args) -> Result<(), String> {
    let s = a.scenarios.as_ref().map_or(Scenario::Step2, |s| s[0]);
    let mut configs = Vec::new();
    for &n in a.n.as_deref().unwrap_or(&[100]) {
        for i in 0..a.seeds.unwrap_or(100) {
            let mut c = a.config(s, n, a.loss.as_ref().map_or(0.05, |l| l[0]), a.seed + i)?;
            c.faults = Faults::Shock;
            c.minutes = a.minutes.unwrap_or(20);
            c.event_budget = a.budget.unwrap_or(1.0);
            c.work.app_messages = 0;
            c.work.direct_messages = 0;
            c.work.dht_probes = 0;
            c.work.revocations = 0;
            configs.push(c);
        }
    }
    let reports = run_all(configs, a.jobs);
    let mut md = String::from(
        "| N | Seeds | Seeds with a partition | Seeds with an orphan Leaf | Unhealed | Worst heal s |\n\
         |---|---|---|---|---|---|\n",
    );
    let mut sizes: Vec<usize> = reports.iter().map(|r| r.cfg.n).collect();
    sizes.dedup();
    for n in sizes {
        let of: Vec<&Report> = reports.iter().filter(|r| r.cfg.n == n).collect();
        let hit = |key: &str| {
            let seen = of.iter().filter(|r| r.get(key).unwrap_or(0.0) > 0.0);
            seen.count()
        };
        let split = hit("topology.partitions_max");
        let orphans = hit("topology.orphan_leaves_max");
        let heal: Vec<f64> = of.iter().filter_map(|r| r.get("topology.heal_s")).collect();
        let worst = heal.iter().copied().fold(0.0, f64::max);
        let _ = writeln!(
            md,
            "| {n} | {} | {split} | {orphans} | {} | {worst} |",
            of.len(),
            of.len() - heal.len()
        );
    }
    write(&a.out.join("partitions.md"), &md)?;
    println!("\n{md}");
    Ok(())
}

pub fn main(argv: Vec<String>) -> ExitCode {
    let Some((command, rest)) = argv.split_first() else {
        eprint!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let result = Args::parse(rest).and_then(|a| match command.as_str() {
        "run" if a.targets.is_some() => calibration(&a),
        "run" => run(&a),
        "sweep" => sweep(&a),
        "calibrate" => calibration(&a),
        "partitions" => partitions(&a),
        _ => Err(format!("unknown command {command}\n\n{USAGE}")),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("x0x-sim: {e}");
            ExitCode::FAILURE
        }
    }
}
