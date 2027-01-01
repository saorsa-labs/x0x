#![allow(clippy::expect_used, clippy::panic)]

//! CLI request-field parity — argument-level, not just token-level.
//!
//! WHY: the CLI is the only non-Rust integration surface besides raw HTTP;
//! a request-struct field the CLI does not expose is a hidden capability.
//! `parity_cli::every_endpoint_is_reachable_from_cli` proves a subcommand
//! token path exists; these tests prove the subcommand accepts every
//! request field the daemon's handler struct defines.
//!
//! Three artifacts are locked together:
//! 1. the daemon's request structs (source-parsed from `src/server/**`,
//!    the same technique `api_coverage::route_set_matches_registry` uses),
//! 2. the registry's `RequestSpec` metadata in `src/api/mod.rs`,
//! 3. the `x0x <cli_name> --help` surface the user actually sees.
//!
//! Any drift between two of the three fails with a diff naming the field.

use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use x0x::api::{CliExpose, EndpointDef, FieldLocation, RequestSpec, ENDPOINTS};

// ─── CLI help-surface probing ───────────────────────────────────────────

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_x0x")
}

/// Run the `x0x` binary to completion with every stdio stream stated
/// explicitly, and wait for the child directly.
///
/// This spells out what `Command::output()` already does by default (stdin
/// null, stdout/stderr captured) rather than relying on the default, and
/// uses `spawn` + `wait_with_output` so the child is reaped at an explicit
/// call site. It is a readability/ownership choice, not a fix: no LEAK
/// cause is claimed here, and no guarantee is made about descendants the
/// child may spawn.
fn run_cli(args: &[String]) -> std::io::Result<std::process::Output> {
    Command::new(bin_path())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?
        .wait_with_output()
}
/// Resolve an `EndpointDef::cli_name` into argv invocations (handles the
/// `"tasks claim / tasks complete"` and `"constitution --json"`
/// conventions; mirrors `parity_cli::tokenize_cli_name`).
fn tokenize_cli_name(cli: &str) -> Vec<Vec<String>> {
    cli.split(" / ")
        .map(|variant| {
            variant
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .collect()
}

/// Cached `--help` output for an endpoint's CLI command, if it parses.
fn help_for(method: &str, path: &str) -> Option<String> {
    let ep = ENDPOINTS
        .iter()
        .find(|e| e.method.to_string().to_uppercase() == method && e.path == path)?;
    tokenize_cli_name(ep.cli_name)
        .into_iter()
        .next()
        .map(|tokens| cached_help(&tokens))
}

fn cached_help(tokens: &[String]) -> String {
    static HELPS: LazyLock<BTreeMap<Vec<String>, String>> = LazyLock::new(|| {
        let mut m: BTreeMap<Vec<String>, String> = BTreeMap::new();
        for ep in ENDPOINTS {
            for tokens in tokenize_cli_name(ep.cli_name) {
                if m.contains_key(&tokens) {
                    continue;
                }
                let mut args = tokens.clone();
                args.push("--help".to_string());
                let out = run_cli(&args)
                    .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", bin_path()));
                assert!(
                    out.status.success(),
                    "`x0x {} --help` failed: {}",
                    tokens.join(" "),
                    String::from_utf8_lossy(&out.stderr)
                );
                m.insert(tokens, String::from_utf8_lossy(&out.stdout).to_string());
            }
        }
        m
    });
    HELPS.get(tokens).cloned().unwrap_or_else(|| {
        panic!(
            "no cached help for `x0x {}` (registry drift?)",
            tokens.join(" ")
        )
    })
}

fn kebab(name: &str) -> String {
    name.replace('_', "-")
}

/// Normalize a bracketed positional value name (`<AGENT_ID>`, `[QUERY]`)
/// to the field-name spelling (`agent_id`).
fn normalize_positional(inner: &str) -> String {
    inner
        .trim()
        .trim_matches(|c| c == '<' || c == '>' || c == '[' || c == ']')
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
}

/// The structural CLI surface parsed from `--help`, immune to
/// description-text false positives (review r2, finding 2): a flag counts
/// only when it is the leading token of an option line, a positional only
/// when it appears in the Arguments section or the Usage line.
#[derive(Debug, Default)]
struct HelpSurface {
    /// Exact flag spellings, e.g. `--payload-b64`, `-h`.
    flags: BTreeSet<String>,
    /// Flags that take a value (`--flag <VAL>`), i.e. can express
    /// non-default values including an explicit `false`.
    value_flags: BTreeSet<String>,
    /// Positional value names normalized (`<AGENT_ID>` -> `agent_id`).
    positionals: BTreeSet<String>,
    /// The raw Usage line (requiredness evidence: required options appear
    /// unbracketed there; required positionals as `<X>` not `[X]`).
    usage_raw: String,
    /// flag -> its `<VAL>` placeholder spelling (dummy-value heuristics).
    flag_placeholders: BTreeMap<String, String>,
    /// flag -> first clap `possible value` when the arg has fixed choices.
    flag_choices: BTreeMap<String, String>,
    /// Positional value names in usage order, with bracketing preserved
    /// (`<NAME>` required, `[NAME]` optional).
    ordered_positionals: Vec<String>,
}

fn is_value_token(tok: &str) -> bool {
    (tok.starts_with('<') && tok.ends_with('>') && tok.len() > 2)
        || (tok.starts_with('[') && tok.ends_with(']') && tok.len() > 2)
}

fn parse_help_surface(help: &str) -> HelpSurface {
    let mut out = HelpSurface::default();
    let mut in_arguments_section = false;
    for line in help.lines() {
        let trimmed = line.trim();
        if trimmed == "Arguments:" {
            in_arguments_section = true;
            continue;
        }
        if trimmed == "Options:" || trimmed == "Commands:" {
            in_arguments_section = false;
        }
        if trimmed.starts_with("Usage:") {
            out.usage_raw = trimmed.to_string();
            let mut prev_was_flag = false;
            for tok in trimmed.split_whitespace().skip(1) {
                if tok.starts_with('-') && tok.len() > 1 {
                    prev_was_flag = true;
                    continue;
                }
                // A value token right after a flag is that flag's VALUE
                // placeholder (e.g. `--context <CONTEXT>`), not a positional.
                if is_value_token(tok) && tok != "[OPTIONS]" && tok != "[COMMAND]" && !prev_was_flag
                {
                    out.positionals.insert(normalize_positional(tok));
                    out.ordered_positionals.push(tok.to_string());
                }
                prev_was_flag = false;
            }
            continue;
        }
        // Leading-token run of an argument/option line: everything up to
        // the first token that is not a flag or value placeholder. The
        // description after it can mention other flags harmlessly.
        let first = trimmed.split_whitespace().next().unwrap_or("");
        let is_opt_line = trimmed.starts_with('-');
        let is_arg_line = in_arguments_section && is_value_token(first);
        if !(is_opt_line || is_arg_line) {
            continue;
        }
        let mut last_flag: Option<String> = None;
        for tok in trimmed.split_whitespace() {
            let bare = tok.trim_end_matches(',');
            if bare.starts_with('-') && bare.len() > 1 {
                out.flags.insert(bare.to_string());
                last_flag = Some(bare.to_string());
            } else if is_value_token(tok) {
                if let Some(flag) = &last_flag {
                    out.value_flags.insert(flag.clone());
                    out.flag_placeholders
                        .entry(flag.clone())
                        .or_insert_with(|| tok.to_string());
                    if in_arguments_section {
                        out.positionals.insert(normalize_positional(tok));
                    }
                }
                last_flag = None;
            } else if tok == "..." {
                continue;
            } else {
                break;
            }
        }
        // clap prints fixed choices as `[possible values: a, b]` on the
        // option's own line; capture the first for dummy-value synthesis.
        if let Some(leading) = trimmed.split_whitespace().find(|t| t.starts_with("--")) {
            let leading = leading.trim_end_matches(',');
            if let Some(idx) = trimmed.find("[possible values: ") {
                let rest = &trimmed[idx + "[possible values: ".len()..];
                if let Some(first) = rest.split(',').next() {
                    let first = first.trim_end_matches(']').trim().trim_end();
                    if !first.is_empty() {
                        out.flag_choices
                            .insert(leading.to_string(), first.to_string());
                    }
                }
            }
        }
    }
    out
}

/// Assert one `RequestField` is visible in the structural CLI surface.
fn field_exposed(surface: &HelpSurface, field: &x0x::api::RequestField) -> Result<(), String> {
    match &field.cli {
        CliExpose::Derived | CliExpose::Ignored | CliExpose::JsonDoc | CliExpose::ApiOnly => Ok(()),
        CliExpose::BoolValue => {
            let flag = format!("--{}", kebab(field.name));
            if surface.flags.contains(&flag) {
                Ok(())
            } else {
                Err(format!("flag `{flag}` is not an argument of this command"))
            }
        }
        CliExpose::Token(token) => {
            if token.starts_with('-') {
                if surface.flags.contains(*token) {
                    Ok(())
                } else {
                    Err(format!("flag `{token}` is not an argument of this command"))
                }
            } else if surface.positionals.contains(&normalize_positional(token)) {
                Ok(())
            } else {
                Err(format!(
                    "positional `{token}` is not an argument of this command"
                ))
            }
        }
        CliExpose::Default => {
            let flag = format!("--{}", kebab(field.name));
            if surface.flags.contains(&flag) || surface.positionals.contains(field.name) {
                Ok(())
            } else {
                Err(format!(
                    "neither flag `{flag}` nor a matching positional is an argument of this command"
                ))
            }
        }
    }
}

/// Is `flag` present in the Usage line OUTSIDE brackets (i.e. required)?
fn usage_has_required_flag(usage: &str, flag: &str) -> bool {
    let mut from = 0usize;
    while let Some(pos) = usage[from..].find(flag) {
        let start = from + pos;
        let unbracketed = usage[..start]
            .chars()
            .rev()
            .find(|c| *c == '[' || *c == ']')
            != Some('[');
        if unbracketed {
            return true;
        }
        from = start + flag.len();
    }
    false
}

/// Required-on-the-wire fields whose requiredness is enforced by the CLI
/// BEFORE dispatch rather than by clap, because the argument shape is an
/// XOR/multi-form command. Each is pinned with its enforcement site so the
/// exemption cannot rot silently.
const CLIENT_ENFORCED_REQUIRED: &[(&str, &str, &str, &str)] = &[
    // `--payload-b64` XOR `--file` (or `-` stdin): exactly one is required
    // and validated before any daemon contact (payload_b64_from_args).
    (
        "POST",
        "/agent/sign",
        "payload_b64",
        "src/cli/commands/identity.rs::payload_b64_from_args",
    ),
    (
        "POST",
        "/agent/verify",
        "payload_b64",
        "src/cli/commands/identity.rs::payload_b64_from_args",
    ),
    // `x0x exec` is a multi-form command (run / --cancel / sub-actions);
    // the run form requires the agent and bails pre-dispatch.
    (
        "POST",
        "/exec/run",
        "agent_id",
        "src/cli/commands/exec.rs::run (argv-empty bail)",
    ),
    // `x0x call` is a multi-form command (ring / sub-actions); the ring
    // form requires the agent and bails pre-dispatch.
    (
        "POST",
        "/calls",
        "agent_id",
        "src/bin/x0x.rs::Commands::Call (agent-less ring form bails)",
    ),
    // `x0x history search` is a two-form command (issue #275):
    // `<SCOPE> <QUERY>` (legacy, scoped) or `<QUERY>` alone (cross-scope).
    // The needle is therefore carried by the FIRST positional in the
    // one-argument form, which clap makes mandatory — so `q` can never be
    // absent from the wire even though its `[QUERY]` token is bracketed.
    (
        "GET",
        "/history/search",
        "q",
        "src/cli/commands/history.rs::split_search_args (clap's mandatory first positional becomes `q` when no second positional is given)",
    ),
    // `x0x harness status` is a two-form command: bare `x0x harness status`
    // lists enrolled harnesses, while `--as <LABEL> <STATE>` posts to
    // `POST /rider/status`. Mutual clap `requires` and the pre-dispatch
    // match guarantee `state` is never absent when posting.
    (
        "POST",
        "/rider/status",
        "state",
        "src/bin/x0x.rs::HarnessSub::Status (clap mutual `requires` on `--as` and `<STATE>` + pre-dispatch bail)",
    ),
];

/// WHY (review r3, item 1): registry `required` must match clap's own
/// requiredness — a required field exposed as an optional flag (or an
/// optional positional) silently shifts validation to the daemon.
#[test]
fn registry_requiredness_matches_clap() {
    let mut failures = Vec::new();
    for ep in ENDPOINTS {
        let RequestSpec::Fields(fields) = &ep.request else {
            continue;
        };
        for tokens in tokenize_cli_name(ep.cli_name) {
            let surface = parse_help_surface(&cached_help(&tokens));
            for field in *fields {
                if !field.required {
                    continue;
                }
                if CLIENT_ENFORCED_REQUIRED.iter().any(|(m, p, f, _)| {
                    *m == ep.method.to_string().to_uppercase() && *p == ep.path && *f == field.name
                }) {
                    continue;
                }
                let flag = match &field.cli {
                    CliExpose::BoolValue => format!("--{}", kebab(field.name)),
                    CliExpose::Token(t) if t.starts_with('-') => t.to_string(),
                    CliExpose::Token(t) => {
                        let bracketed = format!("[{t}]");
                        if surface.usage_raw.contains(&bracketed)
                            && !surface.usage_raw.contains(&format!("<{t}>"))
                        {
                            failures.push(format!(
                                "  {} {}: `{}` is required on the wire but positional `{t}` is optional",
                                ep.method, ep.path, field.name
                            ));
                        }
                        if !surface.usage_raw.contains(&format!("<{t}>")) {
                            failures.push(format!(
                                "  {} {}: required positional `{t}` missing from the usage line",
                                ep.method, ep.path
                            ));
                        }
                        continue;
                    }
                    CliExpose::Default => format!("--{}", kebab(field.name)),
                    _ => continue,
                };
                if CLIENT_ENFORCED_REQUIRED.iter().any(|(m, p, f, _)| {
                    *m == ep.method.to_string().to_uppercase() && *p == ep.path && *f == field.name
                }) {
                    continue;
                }
                if surface.flags.contains(&flag) {
                    if !usage_has_required_flag(&surface.usage_raw, &flag) {
                        failures.push(format!(
                            "  {} {}: `{}` is required on the wire but `{flag}` is optional (or absent) in the usage line",
                            ep.method, ep.path, field.name
                        ));
                    }
                } else if let CliExpose::Default = field.cli {
                    let bracketed = format!("[{}]", field.name.to_uppercase());
                    let angled = format!("<{}>", field.name.to_uppercase());
                    if surface.usage_raw.contains(&bracketed)
                        && !surface.usage_raw.contains(&angled)
                    {
                        failures.push(format!(
                            "  {} {}: `{}` is required on the wire but its positional is optional",
                            ep.method, ep.path, field.name
                        ));
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "\n\nRegistry requiredness vs clap mismatches ({}):\n{}\n",
        failures.len(),
        failures.join("\n")
    );
}

/// Dummy CLI value for a flag/positional: BOOL placeholders need a real
/// boolean, PATH/JSON placeholders point at a valid-JSON temp file (some
/// commands read AND parse the file client-side), AGENT and MACHINE_ID need
/// a complete hexadecimal identity (`x0x owner lose-device` refuses any
/// other value before it builds the URL, #1108), and other placeholders
/// retain the scalar exemplar "1".
fn dummy_value(placeholder: &str) -> String {
    let up = placeholder.to_ascii_uppercase();
    let normalized = normalize_positional(placeholder);
    if normalized == "agent" {
        "ab".repeat(32)
    } else if up.contains("GROUP_ID:STORE:RO|RW") {
        "g:s:ro".to_string()
    } else if up.contains("GROUP_ID:STORE") {
        "g:s".to_string()
    } else if normalized == "machine_id" {
        "cd".repeat(32)
    } else if up.contains("BOOL") {
        "true".to_string()
    } else if up.contains("FILE") {
        "/dev/null".to_string()
    } else if up.contains("PATH") || up.contains("JSON") || up.contains("ENVELOPE") {
        static JSON_TMP: LazyLock<String> = LazyLock::new(|| {
            let p = std::env::temp_dir().join("x0x-parity-dummy.json");
            let _ = std::fs::write(&p, "{}");
            p.display().to_string()
        });
        JSON_TMP.clone()
    } else {
        "1".to_string()
    }
}

#[test]
fn agent_dummy_value_passes_exact_diagnostics_validation() {
    // A parity input must reach request construction without relaxing the
    // production filter or exempting the endpoint from wire-field checks.
    let surface = parse_help_surface(
        "Usage: x0x diagnostics dm [OPTIONS]\n\nOptions:\n  --agent <AGENT>  Inspect one exact agent\n",
    );
    let flag_placeholder = surface
        .flag_placeholders
        .get("--agent")
        .expect("actual flag placeholder from help parser");
    assert_eq!(flag_placeholder, "<AGENT>");
    assert_eq!(
        x0x::dm_digest_diagnostics::parse_agent_filter(&dummy_value(flag_placeholder)),
        Ok([0xab; 32])
    );
    for placeholder in ["AGENT", "agent", "<AGENT>", "[AGENT]"] {
        assert_eq!(
            x0x::dm_digest_diagnostics::parse_agent_filter(&dummy_value(placeholder)),
            Ok([0xab; 32])
        );
    }
    assert!(x0x::dm_digest_diagnostics::parse_agent_filter("1").is_err());
    // #1108: a machine id is a path segment of a signing route; the CLI
    // checks its shape, so the exemplar is a complete id.
    for placeholder in ["MACHINE_ID", "<MACHINE_ID>", "[MACHINE_ID]"] {
        assert_eq!(dummy_value(placeholder), "cd".repeat(32));
    }
    assert_eq!(dummy_value("LIMIT"), "1");
    assert_eq!(dummy_value("BOOL"), "true");
}

/// Build argv exercising the command's path-parameter positionals plus
/// every registry flag field, and run `x0x ... --dump-request`.
fn dump_request(ep: &EndpointDef, tokens: &[String]) -> Result<serde_json::Value, String> {
    let surface = parse_help_surface(&cached_help(tokens));
    let mut argv: Vec<String> = tokens.to_vec();

    // Positionals in usage order (covers path params AND field positionals).
    for tok in &surface.ordered_positionals {
        let inner = tok
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_start_matches('<')
            .trim_end_matches('>');
        argv.push(dummy_value(inner));
    }
    // Flags from the registry fields.
    if let RequestSpec::Fields(fields) = &ep.request {
        for field in *fields {
            let flag = match &field.cli {
                CliExpose::BoolValue => format!("--{}", kebab(field.name)),
                CliExpose::Token(t) if t.starts_with('-') => t.to_string(),
                // Default fields are `--kebab` flags when the command has
                // that flag (positional Defaults are covered by the
                // usage-order pass above).
                CliExpose::Default => format!("--{}", kebab(field.name)),
                _ => continue,
            };
            if !surface.flags.contains(&flag) {
                continue; // presence already enforced by the other tests
            }
            argv.push(flag.clone());
            if surface.value_flags.contains(&flag) {
                let value = surface.flag_choices.get(&flag).cloned().unwrap_or_else(|| {
                    surface
                        .flag_placeholders
                        .get(&flag)
                        .map(|p| dummy_value(p))
                        .unwrap_or_else(|| "1".to_string())
                });
                argv.push(value);
            }
        }
    }
    // Required flags named in the usage line that the registry did not
    // already cover (e.g. a `requires =` sibling like
    // --delegation-signature) must also be supplied.
    let pushed: BTreeSet<String> = argv.iter().cloned().collect();
    let mut prev_was_flag = false;
    for tok in surface.usage_raw.split_whitespace().skip(1) {
        if tok.starts_with("--") && tok.len() > 2 {
            prev_was_flag = true;
            let flag = tok.trim_end_matches(',');
            if !pushed.contains(flag) && surface.flags.contains(flag) {
                argv.push(flag.to_string());
                if surface.value_flags.contains(flag) {
                    let value = surface.flag_choices.get(flag).cloned().unwrap_or_else(|| {
                        surface
                            .flag_placeholders
                            .get(flag)
                            .map(|p| dummy_value(p))
                            .unwrap_or_else(|| "1".to_string())
                    });
                    argv.push(value);
                }
            }
            continue;
        }
        if prev_was_flag && is_value_token(tok) {
            continue; // flag value placeholder, handled above
        }
        prev_was_flag = false;
    }
    argv.push("--dump-request".to_string());
    // Trailing var-args (`[ARGV]...` in the usage line) need one element
    // or the command bails pre-dispatch — AFTER the global flag, which
    // would otherwise be swallowed as remote argv.
    if surface.usage_raw.contains("ARGV]") {
        argv.push("--".to_string());
        argv.push("1".to_string());
    }

    // clap conflicts (e.g. --no-durable-ack vs --logical-id): run one
    // variant per side of each conflict so BOTH fields get their wire
    // presence proven across the collected dumps.
    let mut variants: Vec<Vec<String>> = vec![argv];
    let mut dumps: Vec<serde_json::Value> = Vec::new();
    let mut last_err = String::new();
    while let Some(candidate) = variants.pop() {
        match run_dump(&candidate) {
            Ok(dumped) => dumps.push(dumped),
            Err(msg) => {
                last_err = msg.clone();
                if let Some((first, second)) = conflicting_flag(&msg) {
                    for drop_flag in [first, second] {
                        let Some(pos) = candidate.iter().position(|a| *a == drop_flag) else {
                            continue;
                        };
                        let mut variant = candidate.clone();
                        let has_value = pos + 1 < variant.len()
                            && !variant[pos + 1].starts_with('-')
                            && surface.value_flags.contains(&drop_flag);
                        variant.drain(pos..=pos + usize::from(has_value));
                        variants.push(variant);
                    }
                }
            }
        }
    }
    if dumps.is_empty() {
        return Err(last_err);
    }
    Ok(serde_json::Value::Array(dumps))
}

/// Parse `the argument 'A' cannot be used with 'B'` from a clap error. With
/// several conflicts clap lists them on lines after `cannot be used with:`;
/// the first one is returned, and the caller's retry loop meets the rest.
fn conflicting_flag(err: &str) -> Option<(String, String)> {
    let first_idx = err.find("the argument '")? + "the argument '".len();
    let first_end = first_idx + err[first_idx..].find('\'')?;
    let first = err[first_idx..first_end]
        .split_whitespace()
        .next()?
        .to_string();
    if let Some(list_idx) = err.find("cannot be used with:") {
        let second = err[list_idx + "cannot be used with:".len()..]
            .split_whitespace()
            .next()?
            .to_string();
        return Some((first, second));
    }
    let second_idx = err.find("cannot be used with '")? + "cannot be used with '".len();
    let second_end = second_idx + err[second_idx..].find('\'')?;
    let second = err[second_idx..second_end]
        .split_whitespace()
        .next()?
        .to_string();
    Some((first, second))
}

fn run_dump(argv: &[String]) -> Result<serde_json::Value, String> {
    let out = run_cli(argv).map_err(|e| format!("spawn failed: {e}"))?;
    // Streaming commands (subscribe/events) dump their request and then
    // exit non-zero when no daemon answers — the dump line is the proof.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let dumped = stdout
        .lines()
        .find(|l| l.starts_with('{') && l.contains("\"method\""))
        .and_then(|l| serde_json::from_str(l).ok());
    if let Some(dumped) = dumped {
        return Ok(dumped);
    }
    Err(format!(
        "`x0x {}` produced no request dump (status {:?}): {}",
        argv.join(" "),
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Endpoints whose CLI command deliberately issues no HTTP request (URL
/// printers for external clients) — dispatch-to-wire does not apply.
const DISPATCH_EXEMPT: &[(&str, &str, &str)] = &[
    // `x0x ws direct` prints the WebSocket URL (with ?backfill=) for an
    // external client to dial; the CLI never opens the socket.
    (
        "GET",
        "/ws/direct",
        "ws/commands/ws.rs::direct (URL printer)",
    ),
    (
        "GET",
        "/ws/webrtc",
        "cli/commands/ws.rs::webrtc (URL printer)",
    ),
    (
        "GET",
        "/calls/:id/media",
        "cli/commands/call.rs::media (URL printer)",
    ),
    // `x0x harness send` posts to `/groups/:id/send` and reaches
    // `/groups/:id/secure/send` only when the daemon answers "not SignedPublic".
    (
        "POST",
        "/groups/:id/secure/send",
        "cli/commands/harness.rs::send (fallback route)",
    ),
    // `x0x harness enrol` posts to `/owner/harnesses` only after it reads
    // `/agent`, resolves the group, adds the member and mints a rider token.
    (
        "POST",
        "/owner/harnesses",
        "cli/commands/harness.rs::enrol (final step of a multi-request flow)",
    ),
    // The `x0x harness` rider commands send through RiderClient with the
    // enrolled harness's own rider token; RiderClient has no --dump-request.
    (
        "GET",
        "/rider/inbox",
        "cli/commands/harness.rs::inbox (RiderClient)",
    ),
    (
        "POST",
        "/rider/inbox/ack",
        "cli/commands/harness.rs::ack (RiderClient)",
    ),
    (
        "GET",
        "/rider/events",
        "cli/commands/harness.rs::events (RiderClient)",
    ),
    (
        "POST",
        "/rider/status",
        "cli/commands/harness.rs::status (RiderClient)",
    ),
    (
        "POST",
        "/rider/refresh",
        "cli/commands/harness.rs::refresh (RiderClient)",
    ),
    (
        "POST",
        "/rider/veto",
        "cli/commands/harness.rs::veto (RiderClient)",
    ),
    (
        "POST",
        "/rider/dm/send",
        "cli/commands/harness.rs::dm (RiderClient)",
    ),
];

/// WHY (review r3, item 1): presence checks cannot prove the DISPATCH
/// serializes a field. `--dump-request` emits the exact wire request the
/// builder would send; this test asserts every registry field of every
/// field-bearing endpoint actually lands in the emitted body/query, and
/// that the emitted method matches the registry.
#[test]
fn dispatched_requests_carry_every_registry_field() {
    let mut failures = Vec::new();
    for ep in ENDPOINTS {
        let RequestSpec::Fields(fields) = &ep.request else {
            continue;
        };
        if DISPATCH_EXEMPT
            .iter()
            .any(|(m, p, _)| *m == ep.method.to_string().to_uppercase() && *p == ep.path)
        {
            continue;
        }
        for tokens in tokenize_cli_name(ep.cli_name) {
            let dumped = match dump_request(ep, &tokens) {
                Ok(d) => d,
                Err(msg) => {
                    failures.push(format!("  {} {}: {msg}", ep.method, ep.path));
                    continue;
                }
            };
            let variants = dumped.as_array().cloned().unwrap_or_else(|| vec![dumped]);
            for field in *fields {
                if matches!(
                    field.cli,
                    CliExpose::Derived | CliExpose::Ignored | CliExpose::JsonDoc
                ) {
                    continue;
                }
                // Present if ANY conflict-variant dump carries the field
                // (mutually exclusive flags prove presence across variants).
                let present = variants.iter().any(|d| {
                    d["body"]
                        .as_object()
                        .map(|o| o.contains_key(field.name))
                        .unwrap_or(false)
                        || d["path"]
                            .as_str()
                            .map(|p| p.contains(&format!("{}=", field.name)))
                            .unwrap_or(false)
                });
                if matches!(field.cli, CliExpose::ApiOnly) {
                    let on_wire = variants.iter().any(|d| {
                        d["body"]
                            .as_object()
                            .is_some_and(|o| o.contains_key(field.name))
                            || d["path"]
                                .as_str()
                                .is_some_and(|p| query_has_key(p, field.name))
                    });
                    if on_wire {
                        failures.push(format!(
                            "  {} {}: API-only field `{}` reaches the wire request built by `x0x {}`",
                            ep.method,
                            ep.path,
                            field.name,
                            tokens.join(" ")
                        ));
                    }
                    continue;
                }
                if !present {
                    failures.push(format!(
                        "  {} {}: field `{}` never reaches the wire request built by `x0x {}`",
                        ep.method,
                        ep.path,
                        field.name,
                        tokens.join(" ")
                    ));
                }
            }
            for d in &variants {
                let method = d["method"].as_str().unwrap_or_default();
                if method != ep.method.to_string().to_uppercase() {
                    failures.push(format!(
                        "  {} {}: dump emitted method {method}",
                        ep.method, ep.path
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "\n\nDispatch-to-wire violations ({}):\n{}\n\n\
         Fix the body/query builder in src/cli/commands/ — the argument \
         exists but is not serialized.",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn every_request_field_is_exposed_by_the_cli() {
    let mut failures = Vec::new();
    for ep in ENDPOINTS {
        let RequestSpec::Fields(fields) = &ep.request else {
            continue;
        };
        for tokens in tokenize_cli_name(ep.cli_name) {
            let surface = parse_help_surface(&cached_help(&tokens));
            for field in *fields {
                if let Err(msg) = field_exposed(&surface, field) {
                    failures.push(format!(
                        "  {} {} ({} {}): field `{}` — {msg}",
                        ep.method,
                        ep.path,
                        ep.cli_name,
                        tokens.join(" "),
                        field.name
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "\n\nCLI request-field parity violations — registry request fields \
         with no CLI argument ({} failures):\n{}\n\n\
         Fix: add the flag/positional to src/bin/x0x.rs (and the body \
         builder in src/cli/commands/) or correct the RequestSpec in \
         src/api/mod.rs::ENDPOINTS.\n",
        failures.len(),
        failures.join("\n")
    );
}

// ─── Registry ⇄ request-struct drift guard ──────────────────────────────

/// Daemon sources holding router wiring, handlers, and request DTOs.
/// Keep in sync with `src/server/` layout (same convention as
/// `api_coverage::COVERAGE_MARKER_SOURCES`).
const SERVER_SOURCES: &[&str] = &[
    "src/server/mod.rs",
    "src/server/auth.rs",
    "src/server/pairing.rs",
    "src/server/delegations.rs",
    "src/server/harness_supervisor.rs",
    "src/server/data_read.rs",
    "src/server/report.rs",
    "src/server/sse.rs",
    "src/server/ws.rs",
    "src/server/routes/mod.rs",
    "src/server/routes/acl.rs",
    "src/server/routes/disclosure.rs",
    "src/server/routes/grants.rs",
    "src/server/routes/names.rs",
    "src/server/routes/calls.rs",
    "src/server/routes/call_media.rs",
    "src/server/routes/ws_webrtc.rs",
    "src/server/routes/connect.rs",
    "src/server/routes/contact_requests.rs",
    "src/server/routes/contacts.rs",
    "src/server/routes/direct.rs",
    "src/server/routes/discovery.rs",
    "src/server/routes/exec.rs",
    "src/server/routes/files.rs",
    "src/server/routes/groups.rs",
    "src/server/routes/history.rs",
    "src/server/routes/home.rs",
    "src/server/routes/identity.rs",
    "src/server/routes/key_move.rs",
    "src/server/routes/machines.rs",
    "src/server/routes/messaging.rs",
    "src/server/routes/named_groups.rs",
    "src/server/routes/named_groups/group_recovery.rs",
    "src/server/routes/named_groups/revocation_eviction/rebind.rs",
    "src/server/routes/network.rs",
    "src/server/routes/onboard.rs",
    "src/server/routes/owner.rs",
    "src/server/routes/presence.rs",
    "src/server/routes/profile.rs",
    "src/server/routes/public_group_bootstrap_outbox.rs",
    "src/server/routes/rider.rs",
    "src/server/routes/rider_info.rs",
    "src/server/routes/sidecar_quarantine.rs",
    "src/server/routes/status.rs",
    "src/server/routes/stores.rs",
    "src/server/routes/succession.rs",
    "src/server/routes/sync.rs",
    "src/server/routes/tasks.rs",
    "src/server/routes/trust.rs",
    "src/server/routes/upgrade.rs",
    // ADR 0083: handler lives here; `GuiShowRequest` lives in src/gui/show.rs.
    "src/server/routes/gui_show.rs",
    "src/gui/show.rs",
    "src/server/webhook.rs",
];

/// How a handler consumes request data, from its extractor signature.
#[derive(Debug, PartialEq, Eq, Clone)]
enum Extracted {
    /// `Json<Struct>` / `Query<Struct>` (also `Option<Json<Struct>>`).
    Struct(FieldLocation, String),
    /// `Json<serde_json::Value>` — loosely parsed body.
    RawValue,
    /// `Query<HashMap<..>>` — free-form query keys.
    FreeFormQuery,
    /// No body/query extractor at all.
    None,
}

fn crate_root(relative: &str) -> String {
    format!("{}/{}", env!("CARGO_MANIFEST_DIR"), relative)
}

/// `(method, path) -> handler identifier` from the axum router builder.
fn router_handlers(server_mod: &str) -> BTreeMap<(String, String), Vec<(&'static str, String)>> {
    let flat = server_mod.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out: BTreeMap<(String, String), Vec<(&'static str, String)>> = BTreeMap::new();
    let marker = ".route(";
    let mut i = 0usize;
    while let Some(pos) = flat[i..].find(marker) {
        let start = i + pos + marker.len();
        // Walk to the matching close paren (string-aware).
        let bytes = flat.as_bytes();
        let mut depth = 1usize;
        let mut j = start;
        while j < bytes.len() && depth > 0 {
            match bytes[j] as char {
                '"' => {
                    j += 1;
                    while j < bytes.len() {
                        match bytes[j] as char {
                            '\\' => j += 2,
                            '"' => break,
                            _ => j += 1,
                        }
                    }
                }
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        if j <= start {
            break;
        }
        let inner = flat[start..j - 1].trim();
        i = j;

        let Some(path_start) = inner.find('"') else {
            continue;
        };
        let rest = &inner[path_start + 1..];
        let Some(path_end) = rest.find('"') else {
            continue;
        };
        let path = rest[..path_end].to_string();
        let methods_src = &rest[path_end + 1..];

        for (needle, method) in [
            ("get(", "GET"),
            ("post(", "POST"),
            ("put(", "PUT"),
            ("patch(", "PATCH"),
            ("delete(", "DELETE"),
        ] {
            if let Some(fn_pos) = methods_src.find(needle) {
                let after = &methods_src[fn_pos + needle.len()..];
                let name: String = after
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                    .collect();
                if !name.is_empty() {
                    out.entry((method.to_string(), path.clone()))
                        .or_default()
                        .push((method, name));
                }
            }
        }
    }
    out
}

/// `handler -> Extracted` from every `fn <name>(...)` signature found in
/// the source set (last segment of path-qualified router names matches).
fn handler_extractors(sources: &[(String, String)]) -> BTreeMap<String, Extracted> {
    let mut out = BTreeMap::new();
    for (_path, src) in sources {
        let flat = src.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut search = 0usize;
        while let Some(pos) = flat[search..].find("fn ") {
            let after = &flat[search + pos + 3..];
            // Only top-level-ish `pub ... fn name(` / `fn name(` shapes.
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let rest_offset = name.len();
            let rest = after[rest_offset..].trim_start();
            if let Some(params_src) = rest.strip_prefix('(') {
                let close = matching_paren(params_src);
                let params = &params_src[..close];
                let extracted = if params.contains("Json<serde_json::Value>")
                    || params.contains("Json<Value>")
                {
                    Extracted::RawValue
                } else if params.contains("Query<std::collections::HashMap")
                    || params.contains("Query<HashMap")
                {
                    Extracted::FreeFormQuery
                } else if let Some(t) = first_generic(params, "Json<") {
                    Extracted::Struct(FieldLocation::Body, t)
                } else if let Some(t) = first_generic(params, "Query<") {
                    Extracted::Struct(FieldLocation::Query, t)
                } else {
                    Extracted::None
                };
                out.insert(name, extracted);
                search += pos + 3 + rest_offset + 1 + close;
            } else {
                search += pos + 3;
            }
        }
    }
    out
}

/// Length of `haystack` before the closing paren matching the one that
/// opens `haystack` at position 0.
fn matching_paren(haystack: &str) -> usize {
    let mut depth = 1usize;
    for (idx, ch) in haystack.char_indices() {
        match ch {
            '(' | '<' | '[' => depth += 1,
            ')' | '>' | ']' => {
                depth -= 1;
                if depth == 0 {
                    return idx;
                }
            }
            _ => {}
        }
    }
    haystack.len()
}

/// First `Outer<Ident>` argument in the params list (Ident is a single
/// path-free identifier, so `Json<serde_json::Value>` returns None).
fn first_generic(params: &str, outer: &str) -> Option<String> {
    let needle = outer;
    let mut from = 0usize;
    while let Some(pos) = params[from..].find(needle) {
        let start = from + pos + needle.len();
        let ident: String = params[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        // Must actually be followed by `>`.
        let after = &params[start + ident.len()..];
        if !ident.is_empty() && after.starts_with('>') {
            return Some(ident);
        }
        from = start;
    }
    None
}

/// `StructName -> field names` for `struct Name { ... }` definitions
/// outside `#[cfg(test)]` modules (parsed on the raw source so the
/// one-field-per-line layout survives).
fn struct_fields(sources: &[(String, String)]) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (_path, src) in sources {
        let cleaned = strip_test_mods(src);
        let mut rest: &str = &cleaned;
        while let Some(pos) = rest.find("struct ") {
            let after = &rest[pos + "struct ".len()..];
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let between = &after[name.len()..];
            // Skip tuple structs / unit structs / generics we don't model.
            if let Some(open) = between.find('{') {
                let pre_brace = &between[..open];
                if pre_brace.trim().is_empty() {
                    let body = &between[open + 1..];
                    let close = flat_brace_close(body);
                    let fields = parse_struct_fields(&body[..close]);
                    out.insert(name, fields);
                    rest = &body[close..];
                    continue;
                }
            }
            rest = after;
        }
    }
    out
}

fn strip_test_mods(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(pos) = rest.find("mod tests") {
        out.push_str(&rest[..pos]);
        let after_brace = match rest[pos..].find('{') {
            Some(b) => pos + b + 1,
            None => return out,
        };
        let close = flat_brace_close(&rest[after_brace..]);
        rest = &rest[after_brace + close..];
    }
    out.push_str(rest);
    out
}

fn flat_brace_close(body: &str) -> usize {
    let mut depth = 1usize;
    for (idx, ch) in body.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return idx;
                }
            }
            _ => {}
        }
    }
    body.len()
}

fn parse_struct_fields(body: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    for line in body.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("pub(crate)")
            || trimmed.starts_with('*')
        {
            continue;
        }
        let no_vis = trimmed.strip_prefix("pub ").or_else(|| {
            trimmed
                .strip_prefix("pub(")
                .and_then(|rest| rest.find(')').map(|i| &rest[i + 1..]))
                .map(|rest| rest.trim_start())
        });
        let candidate = no_vis.unwrap_or(trimmed);
        let Some((name, tail)) = candidate.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let name = name.strip_prefix("r#").unwrap_or(name);
        if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !name.is_empty()
            && !keywords().contains(&name)
        {
            let ty = tail.split(',').next().unwrap_or("").trim().to_string();
            fields.insert(name.to_string(), ty);
        }
    }
    fields
}

fn keywords() -> BTreeSet<&'static str> {
    [
        "fn", "let", "match", "if", "for", "while", "impl", "struct", "enum",
    ]
    .into_iter()
    .collect()
}

/// Endpoints whose registry `Fields` cannot be checked against a resolvable
/// handler struct (manual `Bytes`/`Value` body parsing). Pinned EXACTLY —
/// endpoints AND their field lists — so a new manual endpoint or a field
/// change on an existing one is a conscious edit, not silent drift
/// (review r2, finding 2c).
const PINNED_MANUAL_BODY_ENDPOINTS: &[(&str, &str, &[&str])] = &[
    // ADR 0116 §4: raw Bytes, decoded by parse_retain_body so every refusal
    // is a 400 (axum's Json would answer 415/422).
    ("POST", "/history/retain", &["budget_ms", "max_rows"]),
    // #2416: raw Bytes, an empty body takes the defaults, any other body
    // must parse strictly as CreateUserIdRequest (create_agent_user_id)
    (
        "POST",
        "/agent/user-id",
        &["from_seed", "human_name", "publish_in_announces"],
    ),
    // parse_optional_json over raw Bytes (announce_identity)
    (
        "POST",
        "/announce",
        &["human_consent", "include_user_identity", "withdraw_consent"],
    ),
    // Query<Vec<(String, String)>> parsed manually for duplicate_param and repeatable tag (#2411)
    ("GET", "/groups/discover", &["after", "limit", "q", "tag"]),
    // parse_optional_json over raw Bytes (create_group_invite)
    ("POST", "/groups/:id/invite", &["expiry_secs"]),
    // parse_optional_json over raw Bytes (open_join_named_group)
    (
        "POST",
        "/groups/:id/open-join",
        &["allow_unproven_legacy", "display_name"],
    ),
    // raw Bytes -> serde GroupCard passthrough (import_group_card)
    ("POST", "/groups/cards/import", &[]),
    // #2470: raw Bytes, an empty body takes the defaults, any other body
    // must parse strictly as AcceptDirectRequestBody (direct_requests_accept)
    (
        "POST",
        "/direct/requests/:id/accept",
        &[
            "accept_all_from_sender",
            "allow_dm",
            "scope",
            "trust_sender",
        ],
    ),
    // #2470: raw Bytes, an empty body takes the defaults, any other body
    // must parse strictly as DropDirectRequestBody (direct_requests_drop)
    ("DELETE", "/direct/requests/:id", &["block_sender"]),
    // #2472: raw Bytes parsed strictly as PutUserTrustBody (put_user_trust)
    ("PUT", "/trust/users/:user_id", &["label", "state"]),
    // #1350: raw Bytes, an empty body takes the defaults, any other body
    // must parse strictly (grants_renew)
    (
        "POST",
        "/grants/:id/renew",
        &["deliver_to", "include_names", "ttl_secs"],
    ),
    // Request body read to bytes; an empty body is a background refresh
    // (refresh_session).
    ("POST", "/auth/pair/approve", &["code"]),
    ("POST", "/auth/pair/claim", &["pairing_id"]),
    ("POST", "/auth/session/refresh", &["idle_ms"]),
    // #2384: raw Bytes, an empty body is a dry run, any other body must
    // parse strictly (prune_contacts)
    ("POST", "/contacts/prune", &["dry_run", "older_than_secs"]),
    ("POST", "/calls/:id/accept", &["video_codecs"]),
    // parse_optional_json over raw Bytes; an empty body fetches from
    // GitHub (announce_upgrade, #1169)
    (
        "POST",
        "/upgrade/announce",
        &["manifest_b64", "signature_b64"],
    ),
];

const API_ONLY_FIELDS: &[(&str, &str, &str)] = &[
    // #2416: POST /agent/user-id honours these, but `x0x user-id create`
    // has no flag for either; they are REST-only.
    ("POST", "/agent/user-id", "human_name"),
    ("POST", "/agent/user-id", "publish_in_announces"),
    ("PATCH", "/task-lists/:id/tasks/:tid", "to_agent"),
    ("POST", "/owner/harnesses", "wake_delay_secs"),
    (
        "POST",
        "/owner/harnesses",
        "max_foreign_wakes_per_sender_hour",
    ),
    (
        "POST",
        "/owner/harnesses",
        "max_foreign_wakes_per_sender_day",
    ),
    ("GET", "/rider/inbox", "after_id"),
    ("GET", "/rider/inbox", "scope"),
    ("GET", "/rider/inbox", "include_acked"),
    ("GET", "/rider/events", "cursor"),
    ("GET", "/diagnostics/gossip", "limit"),
    ("GET", "/diagnostics/gossip", "offset"),
];

fn server_sources() -> Vec<(String, String)> {
    SERVER_SOURCES
        .iter()
        .map(|rel| {
            let p = crate_root(rel);
            (
                p.clone(),
                std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("failed to read {p}: {e}")),
            )
        })
        .collect()
}

fn query_has_key(path: &str, key: &str) -> bool {
    path.split_once('?').is_some_and(|(_, query)| {
        query
            .split('&')
            .any(|pair| pair.split('=').next() == Some(key))
    })
}

fn api_only_violations(
    ep: &EndpointDef,
    field: &x0x::api::RequestField,
    handler_struct: Option<(&FieldLocation, &BTreeMap<String, String>)>,
    surfaces: &[(Vec<String>, HelpSurface)],
) -> Vec<String> {
    let mut out = Vec::new();
    let method = ep.method.to_string().to_uppercase();
    match handler_struct {
        Some((location, fields)) => {
            if !fields.contains_key(field.name) {
                out.push(format!(
                    "  {method} {}: API-only field `{}` is not a field of the handler request struct",
                    ep.path, field.name
                ));
            }
            if field.location != *location {
                out.push(format!(
                    "  {method} {}: API-only field `{}` is {} in the registry but the handler extracts it from the {}",
                    ep.path,
                    field.name,
                    field.location.as_str(),
                    location.as_str()
                ));
            }
        }
        None => out.push(format!(
            "  {method} {}: API-only field `{}` has no resolvable handler request struct",
            ep.path, field.name
        )),
    }
    if field.required {
        out.push(format!(
            "  {method} {}: API-only field `{}` is required, so the CLI could never call this endpoint",
            ep.path, field.name
        ));
    }
    let flags = [
        format!("--{}", kebab(field.name)),
        format!("--{}", field.name),
    ];
    for (tokens, surface) in surfaces {
        for flag in &flags {
            if surface.flags.contains(flag) {
                out.push(format!(
                    "  {method} {}: API-only field `{}` is exposed by `x0x {}` as `{flag}`",
                    ep.path,
                    field.name,
                    tokens.join(" ")
                ));
            }
        }
        if surface.positionals.contains(field.name) {
            out.push(format!(
                "  {method} {}: API-only field `{}` is exposed by `x0x {}` as a positional",
                ep.path,
                field.name,
                tokens.join(" ")
            ));
        }
    }
    out
}

#[test]
fn api_only_fields_are_handler_fields_unreachable_from_the_cli() {
    let sources = server_sources();
    let server_mod = sources
        .iter()
        .find(|(p, _)| p.ends_with("src/server/mod.rs"))
        .expect("server/mod.rs in source set")
        .1
        .clone();
    let routes = router_handlers(&server_mod);
    let extractors = handler_extractors(&sources);
    let structs = struct_fields(&sources);

    let mut failures = Vec::new();
    let mut checked: Vec<(String, String, String)> = Vec::new();
    for ep in ENDPOINTS {
        let RequestSpec::Fields(fields) = &ep.request else {
            continue;
        };
        if !fields.iter().any(|f| matches!(f.cli, CliExpose::ApiOnly)) {
            continue;
        }
        let method = ep.method.to_string().to_uppercase();
        let handler_struct = routes
            .get(&(method, ep.path.to_string()))
            .and_then(|handlers| handlers.first())
            .and_then(|(_, handler)| extractors.get(handler.rsplit("::").next().unwrap_or(handler)))
            .and_then(|extracted| match extracted {
                Extracted::Struct(location, name) => structs.get(name).map(|f| (location, f)),
                // #2416: POST /agent/user-id parses raw `Bytes` strictly as
                // `CreateUserIdRequest` (empty body = defaults), so its
                // request struct is that named struct, read from the body.
                Extracted::None
                    if ep.method.to_string().to_uppercase() == "POST"
                        && ep.path == "/agent/user-id" =>
                {
                    structs
                        .get("CreateUserIdRequest")
                        .map(|f| (&FieldLocation::Body, f))
                }
                _ => None,
            });
        let surfaces: Vec<(Vec<String>, HelpSurface)> = tokenize_cli_name(ep.cli_name)
            .into_iter()
            .map(|tokens| {
                let surface = parse_help_surface(&cached_help(&tokens));
                (tokens, surface)
            })
            .collect();
        for field in fields
            .iter()
            .filter(|f| matches!(f.cli, CliExpose::ApiOnly))
        {
            checked.push((
                ep.method.to_string().to_uppercase(),
                ep.path.to_string(),
                field.name.to_string(),
            ));
            failures.extend(api_only_violations(ep, field, handler_struct, &surfaces));
        }
    }
    checked.sort();
    let mut pinned: Vec<(String, String, String)> = API_ONLY_FIELDS
        .iter()
        .map(|(m, p, f)| (m.to_string(), p.to_string(), f.to_string()))
        .collect();
    pinned.sort();
    assert_eq!(
        checked, pinned,
        "the set of CliExpose::ApiOnly fields changed; update API_ONLY_FIELDS consciously"
    );
    assert!(
        failures.is_empty(),
        "\n\nAPI-only field violations ({}):\n{}\n",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn api_only_check_rejects_a_field_the_cli_exposes() {
    let surface = parse_help_surface(
        "Usage: x0x tasks claim [OPTIONS] <LIST_ID> <TASK_ID>\n\nArguments:\n  <LIST_ID>  List\n  <TASK_ID>  Task\n\nOptions:\n      --to-agent <TO_AGENT>  Target agent\n",
    );
    let ep = ENDPOINTS
        .iter()
        .find(|e| e.path == "/task-lists/:id/tasks/:tid")
        .expect("task PATCH endpoint");
    let field = x0x::api::RequestField::body_api_only("to_agent");
    let struct_fields: BTreeMap<String, String> =
        [("to_agent".to_string(), "Option<String>".to_string())].into();
    let violations = api_only_violations(
        ep,
        &field,
        Some((&FieldLocation::Body, &struct_fields)),
        &[(vec!["tasks".into(), "claim".into()], surface)],
    );
    assert_eq!(violations.len(), 1, "{violations:?}");
    assert!(violations[0].contains("as `--to-agent`"), "{violations:?}");

    let hidden = || {
        vec![(
            vec!["tasks".to_string(), "claim".to_string()],
            parse_help_surface("Usage: x0x tasks claim <LIST_ID> <TASK_ID>\n"),
        )]
    };
    assert!(api_only_violations(
        ep,
        &field,
        Some((&FieldLocation::Body, &struct_fields)),
        &hidden(),
    )
    .is_empty());
    assert_eq!(
        api_only_violations(
            ep,
            &field,
            Some((&FieldLocation::Body, &BTreeMap::new())),
            &hidden(),
        )
        .len(),
        1
    );
    assert!(query_has_key("/rider/inbox?limit=5&scope=x", "scope"));
    assert!(!query_has_key("/rider/inbox?subscope=x", "scope"));
}

#[test]
fn registry_request_metadata_matches_handler_structs() {
    let sources = server_sources();
    let server_mod = sources
        .iter()
        .find(|(p, _)| p.ends_with("src/server/mod.rs"))
        .expect("server/mod.rs in source set")
        .1
        .clone();
    let routes = router_handlers(&server_mod);
    let extractors = handler_extractors(&sources);
    let structs = struct_fields(&sources);

    let mut failures = Vec::new();
    let mut manual_bodies: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut resolved = 0usize;

    for ep in ENDPOINTS {
        let method = ep.method.to_string().to_uppercase();
        let Some(handlers) = routes.get(&(method.clone(), ep.path.to_string())) else {
            failures.push(format!(
                "  {} {} not found in router wiring",
                method, ep.path
            ));
            continue;
        };
        for (_m, handler) in handlers {
            let short = handler.rsplit("::").next().unwrap_or(handler);
            let Some(extracted) = extractors.get(short) else {
                failures.push(format!(
                    "  {} {}: handler `{}` not found in scanned sources",
                    method, ep.path, handler
                ));
                continue;
            };
            match extracted {
                Extracted::None => {
                    // Manual body parsing (raw `Bytes` + parse_optional_json);
                    // both Fields (documented keys) and Passthrough are honest.
                    if let RequestSpec::Fields(fields) = &ep.request {
                        manual_bodies.push((
                            method.clone(),
                            ep.path.to_string(),
                            fields.iter().map(|f| f.name.to_string()).collect(),
                        ));
                    } else if matches!(ep.request, RequestSpec::Passthrough) {
                        manual_bodies.push((method.clone(), ep.path.to_string(), Vec::new()));
                    }
                }
                Extracted::RawValue => {
                    if !matches!(
                        ep.request,
                        RequestSpec::Fields(_) | RequestSpec::Passthrough
                    ) {
                        failures.push(format!(
                            "  {} {}: handler `{}` takes a raw JSON value; registry must be Fields or Passthrough",
                            method, ep.path, handler
                        ));
                    }
                }
                Extracted::FreeFormQuery => {
                    if !matches!(ep.request, RequestSpec::None) {
                        failures.push(format!(
                            "  {} {}: handler `{}` takes a free-form query map; registry must be None",
                            method, ep.path, handler
                        ));
                    }
                }
                Extracted::Struct(location, struct_name) => {
                    resolved += 1;
                    let Some(fields) = structs.get(struct_name) else {
                        // Struct defined outside the scanned server tree
                        // (e.g. `TransferBundle` in src/key_move.rs): the CLI
                        // can only post such a document verbatim.
                        if !matches!(ep.request, RequestSpec::Passthrough) {
                            failures.push(format!(
                                "  {} {}: external request struct `{}` is only reachable as a verbatim JSON document; registry request must be Passthrough",
                                method, ep.path, struct_name
                            ));
                        }
                        continue;
                    };
                    let RequestSpec::Fields(registry_fields) = &ep.request else {
                        failures.push(format!(
                            "  {} {}: handler takes `{struct_name}` with fields [{}] but registry request is {:?}",
                            method,
                            ep.path,
                            fields.keys().cloned().collect::<Vec<_>>().join(", "),
                            request_kind(ep)
                        ));
                        continue;
                    };
                    let registry_names: BTreeSet<&str> =
                        registry_fields.iter().map(|f| f.name).collect();
                    let struct_names: BTreeSet<&str> = fields.keys().map(|s| s.as_str()).collect();
                    let missing: Vec<_> = struct_names.difference(&registry_names).collect();
                    let extra: Vec<_> = registry_names.difference(&struct_names).collect();
                    if !missing.is_empty() {
                        failures.push(format!(
                            "  {} {}: struct `{struct_name}` fields missing from registry ENDPOINTS: {:?}",
                            method, ep.path, missing
                        ));
                    }
                    if !extra.is_empty() {
                        failures.push(format!(
                            "  {} {}: registry fields not present in struct `{struct_name}`: {:?}",
                            method, ep.path, extra
                        ));
                    }
                    for f in *registry_fields {
                        // WHY (review r3, item 1): the daemon's field TYPE
                        // must be compatible with the CLI's argument shape:
                        // booleans may be bare flags; everything else must
                        // take a value (flag or positional). Catches e.g. a
                        // daemon u64 exposed as a valueless switch.
                        if let Some(ty) = fields.get(f.name) {
                            let inner = ty.replace("Option<", "").trim_end_matches('>').to_string();
                            let is_bool =
                                inner.trim() == "bool" || inner.trim().starts_with("bool");
                            let shape_ok = help_for(&method, ep.path)
                                .as_deref()
                                .map(|h| {
                                    let surface = parse_help_surface(h);
                                    let flag = match &f.cli {
                                        CliExpose::Default | CliExpose::BoolValue => {
                                            format!("--{}", kebab(f.name))
                                        }
                                        CliExpose::Token(t) if t.starts_with('-') => t.to_string(),
                                        CliExpose::Token(t) => {
                                            // Positional binding: its value
                                            // name may differ from the wire
                                            // field name (e.g. EPOCH for
                                            // move_epoch).
                                            return surface
                                                .positionals
                                                .contains(&normalize_positional(t));
                                        }
                                        _ => return true,
                                    };
                                    let positional_names = [f.name.to_string(), kebab(f.name)];
                                    if surface
                                        .positionals
                                        .intersection(&positional_names.iter().cloned().collect())
                                        .next()
                                        .is_some()
                                    {
                                        true
                                    } else if is_bool {
                                        surface.flags.contains(&flag)
                                    } else {
                                        surface.value_flags.contains(&flag)
                                    }
                                })
                                .unwrap_or(true);
                            if !shape_ok {
                                failures.push(format!(
                                    "  {} {}: daemon types `{}` as `{ty}` but the CLI exposes it without a value",
                                    method, ep.path, f.name
                                ));
                            }
                        }
                        // WHY (review r2, finding 1): an `Option<bool>` whose
                        // daemon default when omitted is TRUE can only be
                        // steered to false by an explicit value; a bare
                        // SetTrue flag could never serialize `false`. Fields
                        // marked CliExpose::BoolValue must therefore be a
                        // value-taking flag AND typed Option<bool> on the
                        // daemon (default-false bools are exempt — omission
                        // already reaches false).
                        if matches!(f.cli, CliExpose::BoolValue) {
                            let flag = format!("--{}", f.name.replace('_', "-"));
                            let ty = fields.get(f.name).cloned().unwrap_or_default();
                            let value_flag = help_for(&method, ep.path)
                                .as_deref()
                                .map(|h| parse_help_surface(h).value_flags.contains(&flag))
                                .unwrap_or(true);
                            if !ty.contains("Option<bool>") {
                                failures.push(format!(
                                    "  {} {}: field `{}` is marked BoolValue but the daemon types it `{ty}`",
                                    method, ep.path, f.name
                                ));
                            }
                            if !value_flag {
                                failures.push(format!(
                                    "  {} {}: field `{}` defaults to true when omitted; the CLI flag `{flag}` must take an explicit true|false value or `false` is unreachable",
                                    method, ep.path, f.name
                                ));
                            }
                        }
                        if f.location != *location {
                            failures.push(format!(
                                "  {} {}: field `{}` is {} in the registry but the handler extracts it from the {}",
                                method,
                                ep.path,
                                f.name,
                                f.location.as_str(),
                                location.as_str()
                            ));
                        }
                    }
                }
            }
        }
    }

    let mut pinned: Vec<(String, String, Vec<String>)> = PINNED_MANUAL_BODY_ENDPOINTS
        .iter()
        .map(|(m, p, fs)| {
            (
                m.to_string(),
                p.to_string(),
                fs.iter().map(|f| f.to_string()).collect(),
            )
        })
        .collect();
    for (_, _, fs) in &mut pinned {
        fs.sort();
    }
    pinned.sort();
    let mut actual = manual_bodies.clone();
    for (_, _, fs) in &mut actual {
        fs.sort();
    }
    actual.sort();
    assert_eq!(
        actual, pinned,
        "endpoints with registry Fields but no resolvable handler struct \
         (or their field lists) changed; update PINNED_MANUAL_BODY_ENDPOINTS \
         consciously after verifying each one parses its body manually"
    );
    assert!(
        resolved >= 50,
        "struct drift guard resolved only {resolved} handler request structs; \
         the source parser is rotting and the guard is losing teeth"
    );
    assert!(
        failures.is_empty(),
        "\n\nRegistry ⇄ request-struct drift ({} failures):\n{}\n",
        failures.len(),
        failures.join("\n")
    );
}

fn request_kind(ep: &EndpointDef) -> &'static str {
    match ep.request {
        RequestSpec::None => "None",
        RequestSpec::Fields(_) => "Fields",
        RequestSpec::Passthrough => "Passthrough",
    }
}

#[test]
fn direct_receipt_wait_cli_checks_help_cap_output_and_exit_status() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let help = run_cli(&[
        "direct".to_string(),
        "receipt".to_string(),
        "--help".to_string(),
    ])
    .expect("spawn help");
    assert!(help.status.success(), "help failed: {:?}", help);
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_stdout.contains("86400"),
        "CLI help must mention the 86400 s cap: {help_stdout}"
    );

    let peer = "aa".repeat(32);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock listener");
    let addr = listener.local_addr().expect("local addr");
    let seen_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_requests);

    let server = std::thread::spawn(move || {
        for idx in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept request");
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).expect("read request");
            let req_line = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            seen_clone.lock().unwrap().push(req_line);
            let body = if idx == 1 {
                serde_json::json!({
                    "ok": true,
                    "logical_id": "order-8",
                    "agent_id": "aa".repeat(32),
                    "status": "queued",
                    "timed_out": true,
                })
            } else {
                serde_json::json!({
                    "ok": true,
                    "logical_id": "order-7",
                    "agent_id": "aa".repeat(32),
                    "status": "delivered",
                })
            }
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).expect("write response");
        }
    });

    let scratch = tempfile::tempdir().expect("scratch dir");
    let run_receipt = |extra_args: &[&str]| -> std::process::Output {
        let scratch_str = scratch.path().to_string_lossy().to_string();
        let mut cmd = Command::new(bin_path());
        cmd.arg("--api")
            .arg(format!("http://{addr}"))
            .args(extra_args)
            .env("HOME", &scratch_str)
            .env("X0X_HOME", &scratch_str)
            .env("XDG_DATA_HOME", &scratch_str)
            .env("TMPDIR", &scratch_str)
            .env("X0X_API_TOKEN", "dummy-test-token")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn()
            .expect("spawn x0x")
            .wait_with_output()
            .expect("wait x0x")
    };

    let ok_out = run_receipt(&[
        "--json", "direct", "receipt", "order-7", &peer, "--wait", "15",
    ]);
    assert!(
        ok_out.status.success(),
        "delivered receipt must exit 0; stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value =
        serde_json::from_slice(&ok_out.stdout).expect("delivered JSON stdout");
    assert_eq!(ok_json["status"], "delivered");
    assert_eq!(ok_json["logical_id"], "order-7");

    let timeout_out = run_receipt(&["direct", "receipt", "order-8", &peer, "--wait", "1"]);
    assert!(
        !timeout_out.status.success(),
        "timed_out receipt must exit non-zero"
    );
    let timeout_stdout = String::from_utf8_lossy(&timeout_out.stdout);
    let timeout_stderr = String::from_utf8_lossy(&timeout_out.stderr);
    assert!(
        timeout_stdout.contains("status: queued") && timeout_stdout.contains("timed_out: true"),
        "expected receipt status on stdout, got: {timeout_stdout}"
    );
    assert!(
        timeout_stderr.contains("timed out waiting for receipt order-8 (status: queued)"),
        "expected timeout error on stderr, got: {timeout_stderr}"
    );

    let cap_out = run_receipt(&[
        "--json", "direct", "receipt", "order-7", &peer, "--wait", "100000",
    ]);
    assert!(cap_out.status.success());
    let cap_stderr = String::from_utf8_lossy(&cap_out.stderr);
    assert!(
        cap_stderr.contains("86400"),
        "expected 86400 cap notice on stderr, got: {cap_stderr}"
    );

    server.join().expect("mock server thread");
    let reqs = seen_requests.lock().unwrap().clone();
    assert!(reqs[0].contains("wait=15"), "req 0: {}", reqs[0]);
    assert!(reqs[1].contains("wait=1"), "req 1: {}", reqs[1]);
    assert!(reqs[2].contains("wait=86400"), "req 2: {}", reqs[2]);
}
