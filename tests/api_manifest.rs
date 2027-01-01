#![allow(clippy::expect_used, clippy::panic)]

//! API manifest — deterministic projection of `x0x::api::ENDPOINTS` to JSON.
//!
//! Downstream clients (communitas Rust client, Swift client, the embedded
//! GUI, and cross-surface parity tests) read
//! `docs/design/api-manifest.json` to know which REST endpoints exist and
//! which CLI names back them. The manifest is **generated**, not hand-
//! maintained, so it cannot drift from the `ENDPOINTS` registry.
//!
//! Modes:
//! - Default (`cargo nextest run --test api_manifest`): validates that the
//!   committed manifest matches the live registry. Fails with a diff on
//!   drift.
//! - Regenerate (`X0X_REGEN_MANIFEST=1 cargo test --test api_manifest`):
//!   rewrites the manifest. Run this whenever you add/rename endpoints.

use std::path::PathBuf;

use x0x::api::ENDPOINTS;

/// Relative path (from crate root) of the committed manifest.
const MANIFEST_PATH: &str = "docs/design/api-manifest.json";
/// Pretty-printed JSON projection of `ENDPOINTS`. Stable alphabetical field
/// order (`category`, `cli_name`, `description`, `effect`, `method`, `path`,
/// `request`, `reversible`, `since`) so diffs are review-friendly and
/// consumers can rely on the shape.
fn render_request(ep: &x0x::api::EndpointDef) -> serde_json::Value {
    use x0x::api::{CliExpose, RequestSpec};
    match &ep.request {
        RequestSpec::None => serde_json::json!({ "kind": "none" }),
        RequestSpec::Passthrough => serde_json::json!({ "kind": "passthrough" }),
        RequestSpec::Fields(fields) => serde_json::json!({
            "kind": "fields",
            "fields": fields
                .iter()
                .map(|f| {
                    let cli = match &f.cli {
                        CliExpose::Default => "default".to_string(),
                        CliExpose::Token(t) => (*t).to_string(),
                        CliExpose::Derived => "derived".to_string(),
                        CliExpose::JsonDoc => "json-doc".to_string(),
                        CliExpose::BoolValue => "bool-value".to_string(),
                        CliExpose::Ignored => "ignored".to_string(),
                        CliExpose::ApiOnly => "api-only".to_string(),
                    };
                    serde_json::json!({
                        "name": f.name,
                        "in": f.location.as_str(),
                        "required": f.required,
                        "cli": cli,
                    })
                })
                .collect::<Vec<_>>(),
        }),
    }
}

fn render_manifest() -> String {
    let entries: Vec<serde_json::Value> = ENDPOINTS
        .iter()
        .map(|ep| {
            serde_json::json!({
                "method": ep.method.to_string(),
                "path": ep.path,
                "cli_name": ep.cli_name,
                "category": ep.category,
                "description": ep.description,
                "effect": ep.effect.as_str(),
                "reversible": ep.reversible,
                "since": ep.since,
                "request": render_request(ep),
            })
        })
        .collect();

    let root = serde_json::json!({
        "schema": "x0x-api-manifest/v1",
        "source": "src/api/mod.rs::ENDPOINTS",
        "generator": "tests/api_manifest.rs",
        "endpoint_count": ENDPOINTS.len(),
        "endpoints": entries,
    });

    let mut out = serde_json::to_string_pretty(&root).expect("serialize manifest");
    out.push('\n');
    out
}

fn manifest_abs_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(MANIFEST_PATH)
}

#[test]
fn manifest_matches_registry() {
    let expected = render_manifest();
    let path = manifest_abs_path();

    if std::env::var("X0X_REGEN_MANIFEST").is_ok() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create manifest dir");
        }
        std::fs::write(&path, &expected).expect("write manifest");
        eprintln!("regenerated {}", path.display());
        return;
    }

    let actual = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => panic!(
            "failed to read {}: {e}\n\
             Generate it with: X0X_REGEN_MANIFEST=1 cargo test --test api_manifest",
            path.display()
        ),
    };

    if actual != expected {
        panic!(
            "{} is stale vs src/api/mod.rs::ENDPOINTS.\n\
             Regenerate with: X0X_REGEN_MANIFEST=1 cargo test --test api_manifest\n\
             \n\
             First diverging byte: {}\n",
            path.display(),
            first_diff(&actual, &expected)
        );
    }
}

fn first_diff(a: &str, b: &str) -> String {
    let max = a.len().min(b.len());
    for (i, (ac, bc)) in a.bytes().zip(b.bytes()).take(max).enumerate() {
        if ac != bc {
            let ctx = 40;
            let start = i.saturating_sub(ctx);
            let a_end = (i + ctx).min(a.len());
            let b_end = (i + ctx).min(b.len());
            return format!(
                "offset {i}\n  committed: …{}…\n  expected:  …{}…",
                a[start..a_end].escape_debug(),
                b[start..b_end].escape_debug(),
            );
        }
    }
    format!(
        "length differs (committed={}, expected={})",
        a.len(),
        b.len()
    )
}

#[test]
fn every_endpoint_has_cli_name() {
    let mut blanks = Vec::new();
    for ep in ENDPOINTS {
        if ep.cli_name.trim().is_empty() {
            blanks.push(format!("  {} {}", ep.method, ep.path));
        }
    }
    assert!(
        blanks.is_empty(),
        "endpoints without a cli_name (CLI parity violation):\n{}",
        blanks.join("\n")
    );
}

#[test]
fn cli_names_are_unique() {
    use std::collections::HashMap;
    let mut seen: HashMap<&str, Vec<String>> = HashMap::new();
    for ep in ENDPOINTS {
        seen.entry(ep.cli_name)
            .or_default()
            .push(format!("{} {}", ep.method, ep.path));
    }
    let mut dupes: Vec<String> = seen
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(n, v)| format!("  \"{n}\" → {}", v.join(", ")))
        .collect();
    dupes.sort();
    assert!(
        dupes.is_empty(),
        "duplicate cli_name values — each endpoint must map to a unique CLI command:\n{}",
        dupes.join("\n")
    );
}

#[test]
fn every_endpoint_manifest_metadata_is_valid() {
    let parsed: serde_json::Value =
        serde_json::from_str(&render_manifest()).expect("rendered manifest is valid JSON");
    let endpoints = parsed["endpoints"]
        .as_array()
        .expect("endpoints is an array");
    assert_eq!(endpoints.len(), ENDPOINTS.len());

    for (ep, entry) in ENDPOINTS.iter().zip(endpoints.iter()) {
        let effect = entry["effect"].as_str().expect("effect must be a string");
        assert!(
            matches!(effect, "read" | "write" | "send" | "destructive"),
            "invalid effect {effect:?} for {} {}",
            ep.method,
            ep.path
        );
        let reversible = entry["reversible"]
            .as_bool()
            .expect("reversible must be a bool");
        if effect == "read" {
            assert!(
                reversible,
                "read endpoint {} {} must be reversible",
                ep.method, ep.path
            );
        }
        if matches!(effect, "send" | "destructive") {
            assert!(
                !reversible,
                "{effect} endpoint {} {} must not be reversible",
                ep.method, ep.path
            );
        }
        let since = entry["since"].as_str().expect("since must be a string");
        assert!(
            x0x::api::is_valid_since(since),
            "invalid since {since:?} for {} {}",
            ep.method,
            ep.path
        );
    }
}

#[test]
fn non_read_and_irreversible_route_effects_are_pinned() {
    use x0x::api::{Method, RouteEffect};

    let expected: &[(Method, &str, RouteEffect, bool)] = &[
        (Method::Get, "/ws", RouteEffect::Send, false),
        (Method::Get, "/ws/direct", RouteEffect::Send, false),
        (Method::Get, "/ws/webrtc", RouteEffect::Send, false),
        (Method::Get, "/calls/:id/media", RouteEffect::Send, false),
        (Method::Post, "/mls/groups", RouteEffect::Write, false),
        (
            Method::Post,
            "/groups/cards/import",
            RouteEffect::Write,
            false,
        ),
        (Method::Get, "/owner/placement", RouteEffect::Write, false),
    ];

    for &(method, path, effect, reversible) in expected {
        let ep = ENDPOINTS
            .iter()
            .find(|ep| ep.method == method && ep.path == path)
            .unwrap_or_else(|| panic!("missing endpoint {method} {path}"));
        assert_eq!(
            ep.effect, effect,
            "unexpected effect for {} {}",
            ep.method, ep.path
        );
        assert_eq!(
            ep.reversible, reversible,
            "unexpected reversible for {} {}",
            ep.method, ep.path
        );
    }
}
