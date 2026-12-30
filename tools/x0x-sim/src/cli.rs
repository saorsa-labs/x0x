//! Command line: `run`, `sweep`, `calibrate` and `partitions`.

use crate::config::{Config, Faults, Scenario, SingleSig};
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
  calibrate   N=45 live-network profile against measured values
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
  --calibrate FILE measured values for `calibrate` (and for `run`)
  --dht-via-relay  what-if: Leaves publish DHT records through their relay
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
        };
        let mut it = argv.iter();
        while let Some(key) = it.next() {
            match key.as_str() {
                "--dht-via-relay" => {
                    a.dht_via_relay = true;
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
    let text = match &a.targets {
        Some(p) => std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
        None => include_str!("../calibration/xx315.json").to_string(),
    };
    let targets = Json::parse(&text)?;
    let mut configs = Vec::new();
    for i in 0..a.seeds.unwrap_or(5) {
        let mut c = Config::calibration();
        a.apply(&mut c)?;
        c.seed = a.seed + i;
        configs.push(c);
    }
    let reports = run_all(configs, a.jobs);
    let lines = calibrate::compare(&reports, &targets)?;
    let table = calibrate::markdown(&lines);
    write(&a.out.join("calibration.md"), &table)?;
    let runs = Json::Arr(reports.iter().map(Report::json).collect());
    let j = obj(vec![("lines", calibrate::json(&lines)), ("runs", runs)]);
    write(&a.out.join("calibration.json"), &j.render())?;
    println!("\n{table}");
    let missed = lines.iter().filter(|l| l.within() == Some(false)).count();
    println!(
        "{} of {} metrics within ±20%",
        lines.len() - missed,
        lines.len()
    );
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

const COLUMNS: [(&str, &str); 15] = [
    ("Leaf idle", "leaf.idle_plan"),
    ("Leaf idle + groups/cards", "leaf.idle_all"),
    ("Full idle excl.", "full.idle_excl_service"),
    ("Full idle + groups/cards", "full.idle_all"),
    ("Per leaf", "full.cost_per_leaf"),
    ("App delivery", "app.delivery"),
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
    s.push_str("| Scenario | N | Loss % |");
    for (name, _) in COLUMNS {
        let _ = write!(s, " {name} |");
    }
    s.push_str(" Gates failed |\n|---|---|---|");
    s.push_str(&"---|".repeat(COLUMNS.len() + 1));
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
        for &i in &runs {
            for row in rows[i].iter().filter(|r| r.verdict == Verdict::Fail) {
                match failed.iter_mut().find(|f| f.0 == row.gate) {
                    Some(f) => f.1 += 1,
                    None => failed.push((row.gate, 1)),
                }
            }
        }
        let _ = writeln!(s, " {} |", failed.len());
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
        "| N | Seeds | Seeds with a partition | Unhealed | Worst heal s |\n|---|---|---|---|---|\n",
    );
    let mut sizes: Vec<usize> = reports.iter().map(|r| r.cfg.n).collect();
    sizes.dedup();
    for n in sizes {
        let of: Vec<&Report> = reports.iter().filter(|r| r.cfg.n == n).collect();
        let split = of
            .iter()
            .filter(|r| r.get("topology.partitions_max").unwrap_or(0.0) > 0.0)
            .count();
        let heal: Vec<f64> = of.iter().filter_map(|r| r.get("topology.heal_s")).collect();
        let worst = heal.iter().copied().fold(0.0, f64::max);
        let _ = writeln!(
            md,
            "| {n} | {} | {split} | {} | {worst} |",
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
