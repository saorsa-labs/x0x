//! Compares the N = 45 baseline with measured values.

use crate::json::{obj, Json};
use crate::report::Report;
use std::fmt::Write;

pub const TOLERANCE: f64 = 0.20;

pub struct Line {
    pub metric: String,
    pub basis: String,
    pub model: f64,
    /// Measured value and relative error for M5, Studio1 and their mean.
    pub cells: [(Option<f64>, Option<f64>); 3],
}

impl Line {
    pub fn error(&self) -> Option<f64> {
        self.cells[2].1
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

pub fn compare(reports: &[Report], targets: &Json) -> Result<Vec<Line>, String> {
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
        let m5 = t.get("m5").and_then(Json::num);
        let s1 = t.get("studio1").and_then(Json::num);
        let both: Vec<f64> = [m5, s1].into_iter().flatten().collect();
        let avg = (!both.is_empty()).then(|| both.iter().sum::<f64>() / both.len() as f64);
        let cell = |v: Option<f64>| (v, v.filter(|x| *x != 0.0).map(|x| model / x - 1.0));
        out.push(Line {
            metric: text("name")?,
            basis: text("basis")?,
            model,
            cells: [cell(m5), cell(s1), cell(avg)],
        });
    }
    Ok(out)
}

fn number(v: f64) -> String {
    match v.abs() {
        a if a >= 1_000.0 => format!("{v:.0}"),
        a if a >= 10.0 => format!("{v:.1}"),
        _ => format!("{v:.3}"),
    }
}

pub fn markdown(lines: &[Line]) -> String {
    let mut s = String::from(
        "| Metric | Basis | Model | M5 | err | Studio1 | err | err vs mean | within ±20% |\n\
         |---|---|---|---|---|---|---|---|---|\n",
    );
    for l in lines {
        let pct = |e: Option<f64>| e.map_or("-".into(), |e| format!("{:+.1}%", e * 100.0));
        let val = |v: Option<f64>| v.map_or("-".into(), number);
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            l.metric,
            l.basis,
            number(l.model),
            val(l.cells[0].0),
            pct(l.cells[0].1),
            val(l.cells[1].0),
            pct(l.cells[1].1),
            pct(l.cells[2].1),
            match l.within() {
                Some(true) => "yes",
                Some(false) => "**no**",
                None => "-",
            }
        );
    }
    s
}

pub fn json(lines: &[Line]) -> Json {
    Json::Arr(
        lines
            .iter()
            .map(|l| {
                obj(vec![
                    ("metric", l.metric.as_str().into()),
                    ("basis", l.basis.as_str().into()),
                    ("model", l.model.into()),
                    ("m5", l.cells[0].0.into()),
                    ("m5_error", l.cells[0].1.into()),
                    ("studio1", l.cells[1].0.into()),
                    ("studio1_error", l.cells[1].1.into()),
                    ("mean_error", l.cells[2].1.into()),
                    ("within_20pct", l.within().map_or(Json::Null, Json::Bool)),
                ])
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn error_is_relative_to_the_measured_value() {
        let r = Report::for_test(Config::calibration(), &[("a", 60.0), ("b", 58.0)]);
        let t = Json::parse(
            r#"{"targets":[{"name":"x","model":"a+b","basis":"b","m5":100,"studio1":null}]}"#,
        )
        .expect("valid json");
        let l = compare(&[r], &t).expect("compares");
        assert!((l[0].error().expect("error") - 0.18).abs() < 1e-9);
        assert_eq!(l[0].within(), Some(true));
        assert_eq!(l[0].cells[1], (None, None));
    }

    #[test]
    fn an_unknown_model_key_is_an_error() {
        let r = Report::for_test(Config::calibration(), &[]);
        let t = Json::parse(r#"{"targets":[{"name":"x","model":"nope","basis":"b"}]}"#)
            .expect("valid json");
        assert!(compare(&[r], &t).is_err());
    }
}
