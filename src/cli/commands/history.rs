//! `x0x history …` — ADR-0023 durable-history commands.

use crate::cli::{print_value, DaemonClient, NewerOperation, OutputFormat};
use anyhow::Result;
use base64::Engine;
use std::collections::HashMap;

pub(crate) fn pending_approval_text(recipient_label: Option<&str>) -> String {
    match recipient_label.map(str::trim).filter(|s| !s.is_empty()) {
        Some(friend) => format!("waiting for {friend} to approve"),
        None => "waiting for the recipient to approve".to_string(),
    }
}

fn has_pending_approval_row(value: &serde_json::Value) -> bool {
    let row_pending = |row: &serde_json::Value| {
        row.get("delivery_state").and_then(|v| v.as_str()) == Some("pending_approval")
    };
    if value.get("record").is_some_and(row_pending) {
        return true;
    }
    value
        .get("records")
        .and_then(|v| v.as_array())
        .is_some_and(|rows| rows.iter().any(row_pending))
}

fn rewrite_row_pending_approval(
    row: &mut serde_json::Value,
    contact_labels: &HashMap<String, String>,
) {
    let is_pending = row.get("delivery_state").and_then(|v| v.as_str()) == Some("pending_approval");
    if !is_pending {
        return;
    }
    let recipient_label = row
        .get("scope")
        .and_then(|v| v.as_str())
        .and_then(|s| s.strip_prefix("dm:"))
        .and_then(|agent| contact_labels.get(&agent.to_ascii_lowercase()))
        .map(String::as_str);
    if let Some(obj) = row.as_object_mut() {
        obj.insert(
            "delivery_state".to_string(),
            serde_json::Value::String(pending_approval_text(recipient_label)),
        );
    }
}

pub(crate) fn format_history_delivery_states_for_text(
    value: &serde_json::Value,
    contact_labels: &HashMap<String, String>,
) -> serde_json::Value {
    let mut out = value.clone();
    if let Some(record) = out.get_mut("record") {
        rewrite_row_pending_approval(record, contact_labels);
    }
    if let Some(records) = out.get_mut("records").and_then(|v| v.as_array_mut()) {
        for row in records {
            rewrite_row_pending_approval(row, contact_labels);
        }
    }
    out
}

pub(crate) async fn load_contact_labels(client: &DaemonClient) -> HashMap<String, String> {
    let Ok(resp) = client.get("/contacts").await else {
        return HashMap::new();
    };
    resp.get("contacts")
        .and_then(|v| v.as_array())
        .map(|entries| {
            entries
                .iter()
                .filter_map(|c| {
                    let agent = c.get("agent_id")?.as_str()?.to_ascii_lowercase();
                    let label = c.get("label")?.as_str()?.trim();
                    if label.is_empty() {
                        None
                    } else {
                        Some((agent, label.to_string()))
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Escape control characters and Unicode line/paragraph separators so decoded
/// payloads stay single-line and safe for terminal output.
fn escape_control_chars(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Decode a base64 history payload for human (`OutputFormat::Text`) output.
///
/// Valid UTF-8 is returned readably with control characters escaped; non-UTF-8
/// binary payloads keep their base64 representation with a byte count prefix;
/// malformed base64 falls back safely with control characters escaped.
pub(crate) fn decode_history_payload_for_text(b64: &str) -> String {
    match base64::engine::general_purpose::STANDARD.decode(b64) {
        Ok(bytes) => match std::str::from_utf8(&bytes) {
            Ok(text) => escape_control_chars(text),
            Err(_) => format!(
                "[binary {} bytes] {}",
                bytes.len(),
                escape_control_chars(b64)
            ),
        },
        Err(_) => escape_control_chars(b64),
    }
}

fn decode_record_payload(record: &mut serde_json::Value) {
    if let Some(obj) = record.as_object_mut() {
        if let Some(raw) = obj.get("payload").and_then(|v| v.as_str()) {
            let decoded = decode_history_payload_for_text(raw);
            obj.insert("payload".to_string(), serde_json::Value::String(decoded));
        }
    }
}

/// Transform a history API response for human (`OutputFormat::Text`) display by
/// decoding `payload` fields in `records` (`list`/`search`) or `record`
/// (`message`).
pub(crate) fn format_history_response_for_text(resp: &serde_json::Value) -> serde_json::Value {
    let mut out = resp.clone();
    if let Some(records) = out.get_mut("records").and_then(|v| v.as_array_mut()) {
        for record in records {
            decode_record_payload(record);
        }
    }
    if let Some(record) = out.get_mut("record") {
        if record.is_object() {
            decode_record_payload(record);
        }
    }
    out
}

async fn run_history_query(
    client: &DaemonClient,
    path: &str,
    query: &[(&str, &str)],
) -> Result<()> {
    client.ensure_running().await?;
    let resp = client.get_query(path, query).await?;
    match client.format() {
        OutputFormat::Json => print_value(OutputFormat::Json, &resp),
        OutputFormat::Text => {
            let decoded = format_history_response_for_text(&resp);
            if has_pending_approval_row(&decoded) {
                let labels = load_contact_labels(client).await;
                let rendered = format_history_delivery_states_for_text(&decoded, &labels);
                print_value(OutputFormat::Text, &rendered);
            } else {
                print_value(OutputFormat::Text, &decoded);
            }
        }
    }
    Ok(())
}

/// Build the shared `(key, value)` query list for list/search.
///
/// `scope` is `None` only for the cross-scope search form (issue #275);
/// `history list` always supplies it.
fn common_query<'a>(
    scope: Option<&'a str>,
    since_ms: &'a Option<String>,
    until_ms: &'a Option<String>,
    limit: &'a Option<String>,
    before_id: &'a Option<String>,
) -> Vec<(&'a str, &'a str)> {
    let mut q: Vec<(&str, &str)> = Vec::new();
    if let Some(scope) = scope {
        q.push(("scope", scope));
    }
    if let Some(v) = since_ms {
        q.push(("since_ms", v));
    }
    if let Some(v) = until_ms {
        q.push(("until_ms", v));
    }
    if let Some(v) = limit {
        q.push(("limit", v));
    }
    if let Some(v) = before_id {
        q.push(("before_id", v));
    }
    q
}

/// `x0x history list` — GET /history
///
/// Lists durable history for one scope (`dm:<agent_hex>`,
/// `group:<stable_id>`, `topic:<name>`), newest first, keyset-paginated via
/// `--before-id`.
pub async fn list(
    client: &DaemonClient,
    scope: &str,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    limit: Option<usize>,
    before_id: Option<i64>,
) -> Result<()> {
    let since = since_ms.map(|v| v.to_string());
    let until = until_ms.map(|v| v.to_string());
    let lim = limit.map(|v| v.to_string());
    let before = before_id.map(|v| v.to_string());
    let q = common_query(Some(scope), &since, &until, &lim, &before);
    run_history_query(client, "/history", &q).await
}

/// `x0x history message` — GET /history/message/:msg_id
///
/// Point lookup by any id the listing exposes; canonical group ids need
/// the scope hint (issue #319).
pub async fn message(client: &DaemonClient, msg_id: &str, scope: Option<&str>) -> Result<()> {
    let mut q: Vec<(&str, &str)> = Vec::new();
    if let Some(scope) = scope {
        q.push(("scope", scope));
    }
    run_history_query(client, &format!("/history/message/{msg_id}"), &q).await
}

/// `x0x history search` — GET /history/search
///
/// Full-text search over text payloads. `scope = None` omits the `scope`
/// query parameter entirely, which the daemon reads as "every retained
/// scope" (issue #275); `Some(..)` keeps the legacy scoped behaviour.
pub async fn search(
    client: &DaemonClient,
    scope: Option<&str>,
    needle: &str,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    limit: Option<usize>,
    before_id: Option<i64>,
) -> Result<()> {
    let since = since_ms.map(|v| v.to_string());
    let until = until_ms.map(|v| v.to_string());
    let lim = limit.map(|v| v.to_string());
    let before = before_id.map(|v| v.to_string());
    let pairs = search_query_pairs(scope, needle, &since, &until, &lim, &before);
    let q: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    run_history_query(client, "/history/search", &q).await
}

/// Split `x0x history search`'s positionals into `(scope, needle)`.
///
/// The command has two forms (issue #275) and they are told apart by
/// argument COUNT, never by inspecting the text:
///
/// - two positionals ⇒ `(Some(scope), query)` — the legacy scoped form;
/// - one positional  ⇒ `(None, query)` — search every retained scope.
///
/// `src/bin/x0x.rs` calls exactly this function, so the CLI cannot drift
/// from what the tests below pin.
#[must_use]
pub fn split_search_args(first: String, second: Option<String>) -> (Option<String>, String) {
    match second {
        Some(needle) => (Some(first), needle),
        None => (None, first),
    }
}

/// The exact query pairs `search` puts on the wire.
///
/// Extracted so the two-form contract is provable without spawning the
/// binary: an omitted scope must produce NO `scope` key at all (an empty or
/// echoed one would be a 400 instead of a cross-scope search).
fn search_query_pairs(
    scope: Option<&str>,
    needle: &str,
    since: &Option<String>,
    until: &Option<String>,
    lim: &Option<String>,
    before: &Option<String>,
) -> Vec<(String, String)> {
    let mut q = common_query(scope, since, until, lim, before);
    q.push(("q", needle));
    q.into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// `x0x history scopes` — GET /history/scopes
///
/// Lists the scopes that still hold retained rows, with row counts and the
/// newest local receipt time, keyset-paginated via `--after-scope`.
pub async fn scopes(
    client: &DaemonClient,
    after_scope: Option<&str>,
    limit: Option<usize>,
) -> Result<()> {
    let lim = limit.map(|v| v.to_string());
    let mut q: Vec<(&str, &str)> = Vec::new();
    if let Some(after) = after_scope {
        q.push(("after_scope", after));
    }
    if let Some(v) = &lim {
        q.push(("limit", v));
    }
    client.run_get_query("/history/scopes", &q).await
}

/// `x0x history stats` — GET /history/stats
///
/// Prints row counts, database size, and the retention bounds in force.
pub async fn stats(client: &DaemonClient) -> Result<()> {
    client.run_get("/history/stats").await
}

/// `x0x history policy` — GET /history/policy (ADR 0116 §3)
///
/// Prints the local history policy in force: rules, defaults, protected
/// groups and counters. Needs the durable API token.
pub async fn policy(client: &DaemonClient) -> Result<()> {
    client.run_newer(&POLICY, None).await
}

/// `x0x history policy`: older daemons lack the route (ADR 0116 §5).
pub(crate) const POLICY: NewerOperation = NewerOperation {
    command: "x0x history policy",
    method: x0x_api::api::Method::Get,
    path: "/history/policy",
};

/// `x0x history retain` — POST /history/retain (ADR 0116 §4)
///
/// Trims local history now under the daemon's startup policy, within a row
/// budget and a time budget, and prints the report: committed deletions by
/// phase, pin-ceiling deletions, elapsed time and `state` (`complete`,
/// `more_work` or `blocked_by_protected_rows`). Needs the durable API token.
/// Only the budgets given are sent; the daemon applies its defaults for the
/// rest. An older daemon reports an unsupported operation.
pub async fn retain(
    client: &DaemonClient,
    max_rows: Option<u32>,
    budget_ms: Option<u32>,
) -> Result<()> {
    client
        .run_newer(&RETAIN, Some(&retain_body(max_rows, budget_ms)))
        .await
}

/// The `POST /history/retain` body: only the budgets the user gave.
fn retain_body(max_rows: Option<u32>, budget_ms: Option<u32>) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    if let Some(max_rows) = max_rows {
        body.insert("max_rows".into(), max_rows.into());
    }
    if let Some(budget_ms) = budget_ms {
        body.insert("budget_ms".into(), budget_ms.into());
    }
    serde_json::Value::Object(body)
}

/// `x0x history retain`: older daemons lack the route (ADR 0116 §5).
pub(crate) const RETAIN: NewerOperation = NewerOperation {
    command: "x0x history retain",
    method: x0x_api::api::Method::Post,
    path: "/history/retain",
};

/// `x0x history purge` — DELETE /history
///
/// Purges one scope from the local store. Local-only: never propagated to
/// the network (ADR-0023 non-goal).
pub async fn purge(client: &DaemonClient, scope: &str) -> Result<()> {
    client.run_delete(&format!("/history?scope={scope}")).await
}

/// `x0x diagnostics history` — GET /diagnostics/history
///
/// Prints the durable-history writer/reaper counters (written, dropped-full,
/// dedupe hits, write errors, reaper evictions).
pub async fn diagnostics(client: &DaemonClient) -> Result<()> {
    client.run_get("/diagnostics/history").await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WHY (issue #275, independent design review): the registry is metadata
    /// — it does not implement the CLI. `history search` is the only history
    /// command whose argument COUNT changes the request it builds, so both
    /// forms are pinned on the request the client actually constructs. This
    /// is fully inert: no process is spawned, no socket is opened.
    #[test]
    fn search_two_forms_build_distinct_wire_queries() {
        let (scope, needle) =
            split_search_args("group:g-1".to_string(), Some("needle".to_string()));
        assert_eq!(scope.as_deref(), Some("group:g-1"));
        assert_eq!(needle, "needle");
        let scoped = search_query_pairs(scope.as_deref(), &needle, &None, &None, &None, &None);
        assert_eq!(
            scoped,
            vec![
                ("scope".to_string(), "group:g-1".to_string()),
                ("q".to_string(), "needle".to_string()),
            ],
            "the legacy two-positional form must keep sending scope"
        );

        let (scope, needle) = split_search_args("needle".to_string(), None);
        assert!(scope.is_none(), "one positional is the query, not a scope");
        assert_eq!(needle, "needle");
        let cross = search_query_pairs(scope.as_deref(), &needle, &None, &None, &None, &None);
        assert_eq!(
            cross,
            vec![("q".to_string(), "needle".to_string())],
            "the one-positional form must omit the scope key entirely"
        );
    }

    /// WHY: a scope string that happens to look like a query (or vice versa)
    /// must not change the split — the form is decided by COUNT alone, so a
    /// user searching for the literal text `dm:peer` gets a cross-scope
    /// search rather than a silently scoped one.
    #[test]
    fn the_split_never_sniffs_the_text() {
        let (scope, needle) = split_search_args("dm:peer".to_string(), None);
        assert!(scope.is_none());
        assert_eq!(needle, "dm:peer");

        let (scope, needle) = split_search_args("plain".to_string(), Some("terms".to_string()));
        assert_eq!(
            scope.as_deref(),
            Some("plain"),
            "with two positionals the first is the scope even if malformed — \
             the daemon owns that 400, the CLI does not guess"
        );
        assert_eq!(needle, "terms");
    }

    /// WHY: `history list` has no cross-scope form; its scope is mandatory
    /// and must always reach the wire.
    #[test]
    fn list_always_sends_its_scope() {
        let q = common_query(Some("dm:abc"), &None, &None, &None, &None);
        assert_eq!(q, vec![("scope", "dm:abc")]);
    }

    /// Every operation older daemons may lack names the registered route
    /// and the registered CLI command, so the unsupported-operation error
    /// points at the real route.
    /// Every history operation older daemons may lack.
    const NEWER_OPERATIONS: &[NewerOperation] = &[POLICY, RETAIN];

    #[test]
    fn adr0116_unsupported_operations_match_the_api_registry() {
        for op in NEWER_OPERATIONS {
            let entry = x0x_api::api::ENDPOINTS
                .iter()
                .find(|e| e.method == op.method && e.path == op.path)
                .unwrap_or_else(|| panic!("{} {} is not registered", op.method, op.path));
            assert_eq!(format!("x0x {}", entry.cli_name), op.command);
        }
    }

    /// Serve `router` on a loopback port and point a CLI client at it.
    /// Loopback only: the sandbox and CI forbid anything else.
    async fn daemon_at(router: axum::Router) -> (DaemonClient, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let client = DaemonClient::new(
            None,
            Some(&addr.to_string()),
            crate::cli::OutputFormat::Json,
        )
        .expect("client");
        (client, server)
    }

    /// A daemon from before ADR 0116: it serves `/health` and has no
    /// `/history/policy` route, so axum answers an empty 404.
    fn older_daemon() -> axum::Router {
        axum::Router::new().route(
            "/health",
            axum::routing::get(|| async { axum::Json(serde_json::json!({ "ok": true })) }),
        )
    }

    /// WHY (ADR 0116 §5 and its validation line "test the new API's absence
    /// on an older daemon", Codex E r1 P2): `x0x history policy` against an
    /// older daemon must report an unsupported operation, not `unknown
    /// error (HTTP 404)`.
    #[tokio::test]
    async fn adr0116_unsupported_policy_on_an_older_daemon() {
        let (client, server) = daemon_at(older_daemon()).await;
        let rendered = policy(&client)
            .await
            .expect_err("an older daemon cannot serve the policy")
            .to_string();
        server.abort();
        assert!(
            rendered.contains("unsupported operation")
                && rendered.contains("`x0x history policy`")
                && rendered.contains("GET /history/policy")
                && rendered.contains("predates"),
            "{rendered}"
        );
        assert!(!rendered.contains("unknown error"), "{rendered}");
    }

    /// The same with an older daemon whose unknown routes answer a JSON 404.
    #[tokio::test]
    async fn adr0116_unsupported_policy_json_404_on_an_older_daemon() {
        let router = older_daemon().fallback(|| async {
            (
                axum::http::StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({ "ok": false, "error": "not found" })),
            )
        });
        let (client, server) = daemon_at(router).await;
        let rendered = policy(&client)
            .await
            .expect_err("an older daemon cannot serve the policy")
            .to_string();
        server.abort();
        assert!(
            rendered.contains("unsupported operation")
                && rendered.contains("`x0x history policy`")
                && rendered.contains("predates"),
            "{rendered}"
        );
    }

    /// Control: a daemon that has the route but refuses the caller keeps
    /// its own error. A 403 is never reported as an older daemon.
    #[tokio::test]
    async fn adr0116_unsupported_policy_keeps_a_403() {
        let router = older_daemon().route(
            "/history/policy",
            axum::routing::get(|| async {
                (
                    axum::http::StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({
                        "ok": false,
                        "error": "durable API token required",
                    })),
                )
            }),
        );
        let (client, server) = daemon_at(router).await;
        let rendered = policy(&client)
            .await
            .expect_err("a 403 is an error")
            .to_string();
        server.abort();
        assert_eq!(rendered, "durable API token required (HTTP 403)");
    }

    /// ADR 0116 §5 for the trim: `x0x history retain` against a daemon from
    /// before ADR 0116 reports an unsupported operation, as `policy` does.
    #[tokio::test]
    async fn adr0116_unsupported_retain_on_an_older_daemon() {
        let (client, server) = daemon_at(older_daemon()).await;
        let rendered = retain(&client, Some(10), None)
            .await
            .expect_err("an older daemon cannot trim")
            .to_string();
        server.abort();
        assert!(
            rendered.contains("unsupported operation")
                && rendered.contains("`x0x history retain`")
                && rendered.contains("POST /history/retain")
                && rendered.contains("predates"),
            "{rendered}"
        );
    }

    /// The CLI sends only the budgets the user gave; the daemon applies its
    /// defaults (ruling Q12: an empty object is the default request).
    #[test]
    fn retain_sends_only_the_budgets_given() {
        assert_eq!(retain_body(None, None), serde_json::json!({}));
        assert_eq!(
            retain_body(Some(5), None),
            serde_json::json!({ "max_rows": 5 })
        );
        assert_eq!(
            retain_body(Some(5), Some(50)),
            serde_json::json!({ "max_rows": 5, "budget_ms": 50 })
        );
    }

    #[test]
    fn pending_approval_formats_plain_english_in_text_without_mutating_json() {
        let friend_hex = "aa".repeat(32);
        let unknown_hex = "bb".repeat(32);
        let hello_b64 = base64::engine::general_purpose::STANDARD.encode("hello Alice");
        let mut labels = HashMap::new();
        labels.insert(friend_hex.clone(), "Alice".to_string());

        let raw = serde_json::json!({
            "ok": true,
            "records": [
                {
                    "scope": format!("dm:{friend_hex}"),
                    "delivery_state": "pending_approval",
                    "payload": hello_b64
                },
                {
                    "scope": format!("dm:{unknown_hex}"),
                    "delivery_state": "pending_approval"
                },
                {
                    "scope": format!("dm:{friend_hex}"),
                    "delivery_state": "failed"
                }
            ]
        });
        let decoded = format_history_response_for_text(&raw);
        let formatted = format_history_delivery_states_for_text(&decoded, &labels);
        assert_eq!(formatted["records"][0]["payload"], "hello Alice");
        assert_eq!(
            formatted["records"][0]["delivery_state"],
            "waiting for Alice to approve"
        );
        assert_eq!(
            formatted["records"][1]["delivery_state"],
            "waiting for the recipient to approve"
        );
        assert_eq!(formatted["records"][2]["delivery_state"], "failed");
        assert_eq!(
            raw["records"][0]["delivery_state"], "pending_approval",
            "source JSON must keep machine value"
        );
        assert_eq!(
            raw["records"][0]["payload"], hello_b64,
            "source JSON must keep raw base64 payload"
        );
    }

    #[test]
    fn decode_history_payload_for_text_handles_utf8_controls_binary_and_invalid() {
        let std_b64 = base64::engine::general_purpose::STANDARD;

        let plain = std_b64.encode("hello world! café 🚀");
        assert_eq!(
            decode_history_payload_for_text(&plain),
            "hello world! café 🚀"
        );

        let with_controls = std_b64.encode("line1\nline2\r\ttab\x1b[31mred\0\u{009b}\u{2028}end");
        let rendered = decode_history_payload_for_text(&with_controls);
        assert_eq!(
            rendered,
            r"line1\nline2\r\ttab\u{1b}[31mred\u{0}\u{9b}\u{2028}end"
        );
        assert!(
            !rendered
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
            "{rendered:?}"
        );

        let raw_bin = [0xff_u8, 0xfe, 0x00, 0x01];
        let bin_b64 = std_b64.encode(raw_bin);
        assert_eq!(
            decode_history_payload_for_text(&bin_b64),
            format!("[binary 4 bytes] {bin_b64}")
        );

        assert_eq!(decode_history_payload_for_text(""), "");
        assert_eq!(
            decode_history_payload_for_text("!!!not-b64\n"),
            r"!!!not-b64\n"
        );
    }

    #[test]
    fn format_history_response_for_text_decodes_records_and_single_record() {
        let std_b64 = base64::engine::general_purpose::STANDARD;
        let hello_b64 = std_b64.encode("hello peer");
        let bin_b64 = std_b64.encode([0x80_u8, 0x81]);

        let list_resp = serde_json::json!({
            "ok": true,
            "count": 2,
            "next_before_id": 10,
            "records": [
                {
                    "id": 11,
                    "msg_id": "aa",
                    "scope": "dm:peer",
                    "author_agent": "bb",
                    "delivery_state": "delivered",
                    "payload": hello_b64,
                },
                {
                    "id": 10,
                    "msg_id": "cc",
                    "scope": "dm:peer",
                    "payload": bin_b64,
                },
            ],
        });
        let text_list = format_history_response_for_text(&list_resp);
        assert_eq!(text_list["ok"], true);
        assert_eq!(text_list["count"], 2);
        assert_eq!(text_list["next_before_id"], 10);
        assert_eq!(text_list["records"][0]["id"], 11);
        assert_eq!(text_list["records"][0]["msg_id"], "aa");
        assert_eq!(text_list["records"][0]["scope"], "dm:peer");
        assert_eq!(text_list["records"][0]["author_agent"], "bb");
        assert_eq!(text_list["records"][0]["delivery_state"], "delivered");
        assert_eq!(text_list["records"][0]["payload"], "hello peer");
        assert_eq!(
            text_list["records"][1]["payload"],
            format!("[binary 2 bytes] {bin_b64}")
        );
        // Original response (used for --json) stays unchanged.
        assert_eq!(list_resp["records"][0]["payload"], hello_b64);

        let msg_resp = serde_json::json!({
            "ok": true,
            "record": {
                "id": 12,
                "msg_id": "dd",
                "payload": hello_b64,
            }
        });
        let text_msg = format_history_response_for_text(&msg_resp);
        assert_eq!(text_msg["record"]["id"], 12);
        assert_eq!(text_msg["record"]["msg_id"], "dd");
        assert_eq!(text_msg["record"]["payload"], "hello peer");
        assert_eq!(msg_resp["record"]["payload"], hello_b64);

        // Dump-request synthetic response passes through untouched.
        let dump = serde_json::json!({ "ok": true });
        assert_eq!(format_history_response_for_text(&dump), dump);
    }

    #[tokio::test]
    async fn history_list_and_message_work_in_text_and_json_modes() {
        use axum::extract::{Path, Query, State};
        use std::sync::{Arc, Mutex};

        type Seen = Arc<Mutex<Vec<(String, String)>>>;
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let hello_b64 = base64::engine::general_purpose::STANDARD.encode("hi there");
        let list_payload = hello_b64.clone();
        let msg_payload = hello_b64.clone();

        let router = axum::Router::new()
            .route(
                "/health",
                axum::routing::get(|| async { axum::Json(serde_json::json!({ "ok": true })) }),
            )
            .route(
                "/history",
                axum::routing::get(
                    move |State(seen): State<Seen>,
                          Query(params): Query<std::collections::HashMap<String, String>>| {
                        let list_payload = list_payload.clone();
                        async move {
                            seen.lock().expect("lock").push((
                                "/history".to_string(),
                                params.get("scope").cloned().unwrap_or_default(),
                            ));
                            axum::Json(serde_json::json!({
                                "ok": true,
                                "count": 1,
                                "records": [{ "id": 1, "msg_id": "aa", "payload": list_payload }],
                            }))
                        }
                    },
                ),
            )
            .route(
                "/history/message/:msg_id",
                axum::routing::get(
                    move |State(seen): State<Seen>, Path(id): Path<String>| {
                        let msg_payload = msg_payload.clone();
                        async move {
                            seen.lock()
                                .expect("lock")
                                .push(("/history/message".to_string(), id));
                            axum::Json(serde_json::json!({
                                "ok": true,
                                "record": { "id": 1, "msg_id": "aa", "payload": msg_payload },
                            }))
                        }
                    },
                ),
            )
            .with_state(Arc::clone(&seen));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("loopback address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let addr_str = addr.to_string();

        for format in [OutputFormat::Text, OutputFormat::Json] {
            let client = DaemonClient::new(None, Some(&addr_str), format).expect("client");
            list(&client, "dm:peer", None, None, Some(10), None)
                .await
                .expect("history list");
            message(&client, "aa", None).await.expect("history message");
        }
        server.abort();

        let recorded = seen.lock().expect("lock").clone();
        assert_eq!(
            recorded,
            vec![
                ("/history".to_string(), "dm:peer".to_string()),
                ("/history/message".to_string(), "aa".to_string()),
                ("/history".to_string(), "dm:peer".to_string()),
                ("/history/message".to_string(), "aa".to_string()),
            ]
        );
    }
}
