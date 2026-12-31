//! Compares N = 45 baselines with measured values.

use crate::config::Config;
use crate::json::Json;
use crate::report::Report;
use std::fmt::Write;

pub const TOLERANCE: f64 = 0.20;

/// Name, configuration and measured values.
pub type Profile = (&'static str, fn() -> Config, &'static str);

pub const PROFILES: [Profile; 3] = [
    (
        "t1-base45",
        || Config::t1(false),
        include_str!("../calibration/t1_base45.json"),
    ),
    (
        "t1-netem45",
        || Config::t1(true),
        include_str!("../calibration/t1_netem45.json"),
    ),
    (
        "xx315",
        Config::calibration,
        include_str!("../calibration/xx315.json"),
    ),
];

pub struct Line {
    pub metric: String,
    pub basis: String,
    pub model: f64,
    /// Measured value and relative error per column, then for the mean of the columns.
    pub cells: Vec<Cell>,
}

type Cell = (Option<f64>, Option<f64>);

pub struct Comparison {
    pub columns: Vec<String>,
    pub lines: Vec<Line>,
}

impl Line {
    pub fn error(&self) -> Option<f64> {
        self.cells.last().and_then(|c| c.1)
    }

    pub fn within(&self) -> Option<bool> {
        self.error().map(|e| e.abs() <= TOLERANCE)
    }
}

/// Mean of a value over calibration seeds.
fn mean(reports: &[Report], key: &str) -> Option<f64> {
    let v: Vec<f64> = reports.iter().filter_map(|r| r.get(key)).collect();
    (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64)
}

pub fn compare(reports: &[Report], targets: &Json) -> Result<Comparison, String> {
    let columns = targets.get("columns").ok_or("no columns array")?.arr();
    let columns: Vec<String> = columns
        .iter()
        .filter_map(|c| c.str().map(str::to_string))
        .collect();
    let list = targets.get("targets").ok_or("no targets array")?.arr();
    let mut out = Vec::new();
    for t in list {
        let text = |k: &str| {
            t.get(k)
                .and_then(Json::str)
                .map(str::to_string)
                .ok_or_else(|| format!("target without {k}"))
        };
        let keys = text("model")?;
        // `a+b` sums model values that the live node meters as one class.
        let mut model = 0.0;
        for key in keys.split('+') {
            model += mean(reports, key).ok_or_else(|| format!("model has no {key}"))?;
        }
        let measured = columns.iter().map(|c| t.get(c).and_then(Json::num));
        let mut measured: Vec<Option<f64>> = measured.collect();
        let known: Vec<f64> = measured.iter().copied().flatten().collect();
        measured.push((!known.is_empty()).then(|| known.iter().sum::<f64>() / known.len() as f64));
        let cell = |v: Option<f64>| (v, v.filter(|x| *x != 0.0).map(|x| model / x - 1.0));
        out.push(Line {
            metric: text("name")?,
            basis: text("basis")?,
            model,
            cells: measured.into_iter().map(cell).collect(),
        });
    }
    Ok(Comparison {
        columns,
        lines: out,
    })
}

fn number(v: f64) -> String {
    match v.abs() {
        a if a >= 1_000.0 => format!("{v:.0}"),
        a if a >= 10.0 => format!("{v:.1}"),
        _ => format!("{v:.3}"),
    }
}

pub fn markdown(c: &Comparison) -> String {
    // With one column the mean repeats it.
    let mean = c.columns.len() > 1;
    let mut s = String::from("| Metric | Basis | Model |");
    for name in &c.columns {
        let _ = write!(s, " {name} | err |");
    }
    s.push_str(if mean { " err vs mean |" } else { "" });
    s.push_str(" within ±20% |\n|---|---|---|");
    s.push_str(&"---|".repeat(2 * c.columns.len() + usize::from(mean) + 1));
    s.push('\n');
    for l in &c.lines {
        let pct = |e: Option<f64>| e.map_or("-".into(), |e| format!("{:+.1}%", e * 100.0));
        let val = |v: Option<f64>| v.map_or("-".into(), number);
        let _ = write!(s, "| {} | {} | {} |", l.metric, l.basis, number(l.model));
        for cell in &l.cells[..c.columns.len()] {
            let _ = write!(s, " {} | {} |", val(cell.0), pct(cell.1));
        }
        if mean {
            let _ = write!(s, " {} |", pct(l.error()));
        }
        let within = match l.within() {
            Some(true) => "yes",
            Some(false) => "**no**",
            None => "-",
        };
        let _ = writeln!(s, " {within} |");
    }
    s
}

pub fn json(c: &Comparison) -> Json {
    let line = |l: &Line| {
        let mut f = vec![
            ("metric".to_string(), l.metric.as_str().into()),
            ("basis".to_string(), l.basis.as_str().into()),
            ("model".to_string(), l.model.into()),
        ];
        for (name, cell) in c.columns.iter().zip(&l.cells) {
            f.push((name.clone(), cell.0.into()));
            f.push((format!("{name}_error"), cell.1.into()));
        }
        f.push(("mean_error".to_string(), l.error().into()));
        let within = l.within().map_or(Json::Null, Json::Bool);
        f.push(("within_20pct".to_string(), within));
        Json::Obj(f)
    };
    Json::Arr(c.lines.iter().map(line).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_is_relative_to_the_measured_value() {
        let r = Report::for_test(Config::calibration(), &[("a", 60.0), ("b", 58.0)]);
        let t = Json::parse(
            r#"{"columns":["m5","studio1"],
                "targets":[{"name":"x","model":"a+b","basis":"b","m5":100,"studio1":null}]}"#,
        )
        .expect("valid json");
        let c = compare(&[r], &t).expect("compares");
        let l = &c.lines;
        assert!((l[0].error().expect("error") - 0.18).abs() < 1e-9);
        assert_eq!(l[0].within(), Some(true));
        assert_eq!(l[0].cells[1], (None, None));
    }

    #[test]
    fn every_profile_names_values_that_the_model_reports() {
        for (name, config, text) in PROFILES {
            let mut c = config();
            c.window_s = None;
            // The T1 heartbeats run at 10 minutes.
            c.warmup_minutes = 9;
            c.minutes = 11;
            let targets = Json::parse(text).expect("valid json");
            let c = compare(&[crate::simulate(c)], &targets).expect(name);
            assert!(!c.lines.is_empty());
        }
    }

    #[test]
    fn an_unknown_model_key_is_an_error() {
        let r = Report::for_test(Config::calibration(), &[]);
        let t =
            Json::parse(r#"{"columns":["m"],"targets":[{"name":"x","model":"nope","basis":"b"}]}"#)
                .expect("valid json");
        assert!(compare(&[r], &t).is_err());
    }
}
