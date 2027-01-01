//! Direct messaging CLI commands.

use crate::cli::{print_value, DaemonClient, OutputFormat};
use anyhow::Result;
use base64::Engine;

/// `x0x direct connect` — POST /agents/connect
pub async fn connect(client: &DaemonClient, agent_id: &str, wait_secs: Option<u64>) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({ "agent_id": agent_id });
    let resp = if let Some(secs) = wait_secs {
        body["wait_secs"] = serde_json::json!(secs);
        let timeout = std::time::Duration::from_secs(secs.min(300).saturating_add(65));
        client
            .post_with_timeout("/agents/connect", &body, timeout)
            .await?
    } else {
        client.post("/agents/connect", &body).await?
    };
    print_value(client.format(), &resp);
    Ok(())
}

/// #2378: parse `--queue-on-timeout`: plain seconds (`900`) or a number with
/// an `s`, `m` or `h` suffix (`90s`, `15m`, `2h`). Returns milliseconds;
/// 0 is refused because the flag exists only to turn queueing on.
pub fn parse_queue_on_timeout(raw: &str) -> std::result::Result<u64, String> {
    let raw = raw.trim();
    let (digits, unit_ms) = match raw.char_indices().last() {
        Some((i, 's')) => (&raw[..i], 1_000),
        Some((i, 'm')) => (&raw[..i], 60_000),
        Some((i, 'h')) => (&raw[..i], 3_600_000),
        _ => (raw, 1_000),
    };
    let value: u64 = digits
        .parse()
        .map_err(|_| format!("'{raw}' is not a duration: use seconds or 90s, 15m, 2h"))?;
    if value == 0 {
        return Err("the duration must be more than 0".to_string());
    }
    value
        .checked_mul(unit_ms)
        .ok_or_else(|| format!("'{raw}' is too large"))
}

/// #2378: the stderr notice for a 202 that queued a send after its initial
/// attempt failed (either `ack_timeout` or another retryable error). Verbose
/// text output only (short text mode already reports `pending: queued` and the
/// receipt command; `--format json` prints the body alone).
fn queued_after_timeout_notice(resp: &serde_json::Value) -> Option<String> {
    if resp["outcome"] != "queued" {
        return None;
    }
    let queued_after = resp["queued_after"].as_str().filter(|s| !s.is_empty())?;
    let logical_id = resp["logical_id"].as_str()?;
    let agent_id = resp["agent_id"].as_str()?;
    let until = resp["deliver_until_ms"]
        .as_u64()
        .map_or_else(String::new, |ms| format!(" until {ms} (unix ms)"));
    let cause = if queued_after == "ack_timeout" {
        "no ACK in the send window (ack_timeout)".to_string()
    } else {
        format!("initial attempt failed ({queued_after})")
    };
    Some(format!(
        "QUEUED, not delivered: {cause}; the daemon keeps retrying{until}.\n  \
         await receipt: x0x direct receipt {logical_id} {agent_id} --wait 60 (or stream `x0x direct events` for `direct_send.*`)"
    ))
}

/// `x0x direct send` — POST /direct/send
///
/// `require_ack_ms` opts into a post-send peer-liveness probe: after the
/// envelope has been handed to the DM path, x0xd calls ant-quic
/// `probe_peer` against the recipient's MachineId with the given timeout
/// and includes the RTT (or the failure reason) in the response under
/// `require_ack`. This does NOT prove the specific message was delivered;
/// it proves the peer's receive pipeline is live when the call returned.
///
/// #2658: the probe needs a direct QUIC connection. When there is none (a peer
/// reachable only through the gossip inbox) and the send was durably acked,
/// `require_ack` is `{"ok": true, "source": "durable_ack", "rtt_ms": <send to
/// ACK>}`; when the send was not durably acked it is `{"ok": false, "error":
/// "no_direct_connection", "path": <send path>}`.
///
/// `require_durable_app_ack` is sent explicitly rather than left to the
/// daemon default (ADR 0030 §4). The CLI is a product surface, so its own
/// default is durable; sending the field means an older CLI paired with a
/// newer daemon — or the reverse — never silently swaps receipt semantics.
///
/// `queue_on_ack_timeout_ms` (#2378) defaults to 24 h on durable user sends,
/// turning a retryable failure into a 202 `outcome: "queued"`; pass `Some(0)`
/// (`--no-queue`) to opt out or `Some(ms)` (`--queue-on-timeout`) to override
/// the horizon. A 202 still exits 0, so a script must read `outcome` (`queued`
/// is not delivered); short text output prints `pending: queued` with the
/// receipt command, and `--verbose` text output also prints the notice on stderr.
#[allow(clippy::too_many_arguments)]
pub async fn send(
    client: &DaemonClient,
    agent_id: &str,
    message: &str,
    require_ack_ms: Option<u64>,
    prefer_raw_quic_if_connected: Option<bool>,
    raw_quic_receive_ack_ms: Option<u64>,
    stop_fallback_on_raw_error: bool,
    require_gossip: bool,
    require_durable_app_ack: bool,
    logical_id: Option<&str>,
    deliver_until_ms: Option<u64>,
    ack_timeout_ms: Option<u64>,
    queue_on_ack_timeout_ms: Option<u64>,
    verbose: bool,
    target_sub_agent_id: Option<&str>,
) -> Result<()> {
    send_with_alias_dir(
        client,
        agent_id,
        message,
        require_ack_ms,
        prefer_raw_quic_if_connected,
        raw_quic_receive_ack_ms,
        stop_fallback_on_raw_error,
        require_gossip,
        require_durable_app_ack,
        logical_id,
        deliver_until_ms,
        ack_timeout_ms,
        queue_on_ack_timeout_ms,
        verbose,
        target_sub_agent_id,
        client.instance_dir(),
    )
    .await
}

/// Variant of [`send`] that resolves non-64-hex targets against `alias_dir/aliases.json`.
#[allow(clippy::too_many_arguments)]
pub async fn send_with_alias_dir(
    client: &DaemonClient,
    agent_id: &str,
    message: &str,
    require_ack_ms: Option<u64>,
    prefer_raw_quic_if_connected: Option<bool>,
    raw_quic_receive_ack_ms: Option<u64>,
    stop_fallback_on_raw_error: bool,
    require_gossip: bool,
    require_durable_app_ack: bool,
    logical_id: Option<&str>,
    deliver_until_ms: Option<u64>,
    ack_timeout_ms: Option<u64>,
    queue_on_ack_timeout_ms: Option<u64>,
    verbose: bool,
    target_sub_agent_id: Option<&str>,
    alias_dir: Option<&std::path::Path>,
) -> Result<()> {
    client.ensure_running().await?;
    let (resolved_agent_id, resolved_from_alias) =
        crate::cli::commands::alias::resolve_agent_target_in(alias_dir, agent_id)?;
    let resolved_rider = target_sub_agent_id
        .map(|raw| crate::cli::commands::alias::resolve_rider_target_in(alias_dir, raw))
        .transpose()?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(message.as_bytes());
    let mut body = serde_json::json!({
        "agent_id": resolved_agent_id,
        "payload": encoded,
        "require_durable_app_ack": require_durable_app_ack,
    });
    if let Some(ms) = require_ack_ms {
        body["require_ack_ms"] = serde_json::json!(ms);
    }
    if let Some(prefer) = prefer_raw_quic_if_connected {
        // The daemon defaults this to true when omitted; serialize BOTH
        // directions so `false` is expressible from the CLI.
        body["prefer_raw_quic_if_connected"] = serde_json::json!(prefer);
    }
    if let Some(ms) = raw_quic_receive_ack_ms {
        body["raw_quic_receive_ack_ms"] = serde_json::json!(ms);
    }
    if stop_fallback_on_raw_error {
        body["stop_fallback_on_raw_error"] = serde_json::json!(true);
    }
    if require_gossip {
        body["require_gossip"] = serde_json::json!(true);
    }
    if let Some(logical_id) = logical_id {
        body["logical_id"] = serde_json::json!(logical_id);
    }
    if let Some(deliver_until_ms) = deliver_until_ms {
        body["deliver_until_ms"] = serde_json::json!(deliver_until_ms);
    }
    if let Some(ms) = ack_timeout_ms {
        body["ack_timeout_ms"] = serde_json::json!(ms);
    }
    if let Some(ms) = queue_on_ack_timeout_ms {
        body["queue_on_ack_timeout_ms"] = serde_json::json!(ms);
    }
    if let Some(target_sub_agent_id) = resolved_rider.as_deref() {
        body["target_sub_agent_id"] = serde_json::json!(target_sub_agent_id);
    }
    let post_res = if ack_timeout_ms.is_some() {
        client
            .post_with_timeout(
                "/direct/send",
                &body,
                x0x_client::direct_send_timeout_for(ack_timeout_ms),
            )
            .await
    } else {
        client.post("/direct/send", &body).await
    };
    let resp = match post_res {
        Ok(resp) => resp,
        Err(err) => {
            if !resolved_from_alias && !crate::cli::commands::alias::is_hex64(agent_id) {
                anyhow::bail!(
                    "{err:#}\n{}",
                    crate::cli::commands::alias::unknown_target_alias_hint(agent_id)
                );
            }
            return Err(err);
        }
    };
    if full_output(client, verbose) {
        print_value(client.format(), &resp);
        if matches!(client.format(), OutputFormat::Text) {
            if let Some(notice) = queued_after_timeout_notice(&resp) {
                eprintln!("{notice}");
            }
        }
    } else {
        println!(
            "{}",
            send_outcome(
                &resp,
                &resolved_agent_id,
                logical_id,
                require_durable_app_ack
            )
        );
    }
    Ok(())
}

/// Whether a command prints the daemon's whole response instead of its short
/// text summary: `--verbose`, `--json`, or `--dump-request` (which answers a
/// synthetic `{"ok": true}` without a daemon, so there is nothing to sum up).
pub(super) fn full_output(client: &DaemonClient, verbose: bool) -> bool {
    verbose || client.dumping_requests() || matches!(client.format(), OutputFormat::Json)
}

/// What happened to a successful `POST /direct/send`: the `ok:` line that
/// SKILL.md documents as the durable-commit signal (agents match it), one
/// outcome line, and the receipt command when the send has a logical id.
/// A failed send is an error and is rendered by the client.
fn send_outcome(
    resp: &serde_json::Value,
    agent_id: &str,
    logical_id: Option<&str>,
    durable: bool,
) -> String {
    let ok = match resp.get("ok") {
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => "unknown".to_string(),
    };
    format!(
        "ok: {ok}\n{}",
        send_outcome_line(resp, agent_id, logical_id, durable)
    )
}

fn send_outcome_line(
    resp: &serde_json::Value,
    agent_id: &str,
    logical_id: Option<&str>,
    durable: bool,
) -> String {
    let str_field = |key: &str| resp.get(key).and_then(|v| v.as_str());
    let logical_id = str_field("logical_id").or(logical_id);
    if str_field("outcome") == Some("queued") {
        let after = str_field("queued_after")
            .filter(|s| !s.is_empty())
            .map(|s| format!(" (after {s})"))
            .unwrap_or_default();
        let until = resp
            .get("deliver_until_ms")
            .and_then(|v| v.as_u64())
            .map(|ms| format!(" until {ms} (unix ms)"))
            .unwrap_or_default();
        let wait_hint = logical_id
            .map(|id| {
                format!(
                    "\nawait with: x0x direct receipt {id} {agent_id} --wait 60 (or stream `x0x direct events`)"
                )
            })
            .unwrap_or_default();
        return format!("pending: queued{after}; the daemon keeps retrying{until}{wait_hint}");
    }
    let receipt = logical_id
        .map(|id| format!("\ncheck with: x0x direct receipt {id} {agent_id}"))
        .unwrap_or_default();
    let path = str_field("path").unwrap_or("unknown");
    let retries = resp
        .get("retries_used")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let how = format!("path {path}, {retries} retries");
    // The daemon's `path` decides. Only the gossip inbox carries the
    // application ACK of a durable send; raw QUIC returns a transport
    // receipt, never an application ACK (`send_direct_with_config` in
    // src/lib.rs). The CLI's own durable flag can only withhold the claim.
    match path {
        "gossip_inbox" if durable => {
            format!("delivered: the recipient acknowledged it ({how}){receipt}")
        }
        "loopback" => format!("delivered locally: the recipient is this daemon ({how}){receipt}"),
        _ if !durable => format!(
            "sent: no delivery ACK was requested (--no-durable-ack), so delivery is unconfirmed \
             ({how}){receipt}"
        ),
        _ => format!("sent: delivery is not confirmed ({how}){receipt}"),
    }
}

/// `x0x direct typing` — POST /direct/typing
pub async fn typing(client: &DaemonClient, agent_id: &str, active: Option<bool>) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({ "agent_id": agent_id });
    if let Some(active) = active {
        body["active"] = serde_json::json!(active);
    }
    let resp = client.post("/direct/typing", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x direct connections` — GET /direct/connections
pub async fn connections(client: &DaemonClient) -> Result<()> {
    client.run_get("/direct/connections").await
}

pub const MAX_RECEIPT_WAIT_SECS: u64 = 86_400;

#[derive(Debug)]
struct FetchedReceipt {
    /// The daemon's answer.
    resp: serde_json::Value,
    /// What [`receipt`] prints: in text output a held send reads
    /// "waiting for <contact> to approve"; JSON output is the daemon's answer.
    shown: serde_json::Value,
    cap_notice: Option<String>,
}

async fn fetch_receipt(
    client: &DaemonClient,
    logical_id: &str,
    agent_id: &str,
    wait: Option<u64>,
    alias_dir: Option<&std::path::Path>,
) -> Result<FetchedReceipt> {
    let (resolved, from_alias) =
        crate::cli::commands::alias::resolve_agent_target_in(alias_dir, agent_id)?;
    let path = format!("/direct/receipts/{logical_id}");
    let (result, cap_notice) = match wait {
        Some(secs) => {
            let over_cap = !client.dumping_requests() && secs > MAX_RECEIPT_WAIT_SECS;
            let effective = if over_cap {
                MAX_RECEIPT_WAIT_SECS
            } else {
                secs
            };
            let cap_notice = over_cap.then(|| {
                format!(
                    "note: --wait {secs} exceeds the {MAX_RECEIPT_WAIT_SECS} s (24 h) cap; \
                     clamping wait to {MAX_RECEIPT_WAIT_SECS} s"
                )
            });
            let wait_str = effective.to_string();
            let timeout = std::time::Duration::from_secs(
                effective.min(MAX_RECEIPT_WAIT_SECS).saturating_add(10),
            );
            let result = client
                .get_query_with_timeout(
                    &path,
                    &[("agent_id", &resolved), ("wait", &wait_str)],
                    timeout,
                )
                .await;
            (result, cap_notice)
        }
        None => (
            client.get_query(&path, &[("agent_id", &resolved)]).await,
            None,
        ),
    };
    let resp = match result {
        Ok(resp) => resp,
        Err(err) if !from_alias && !crate::cli::commands::alias::is_hex64(agent_id) => {
            anyhow::bail!(
                "{err:#}\n{}",
                crate::cli::commands::alias::unknown_target_alias_hint(agent_id)
            );
        }
        Err(err) => return Err(err),
    };
    let shown =
        if matches!(client.format(), OutputFormat::Text) && is_receipt_pending_approval(&resp) {
            let labels = super::history::load_contact_labels(client).await;
            let label = labels
                .get(&resolved.to_ascii_lowercase())
                .map(String::as_str);
            format_receipt_for_text(&resp, label)
        } else {
            resp.clone()
        };
    Ok(FetchedReceipt {
        resp,
        shown,
        cap_notice,
    })
}

fn is_receipt_pending_approval(resp: &serde_json::Value) -> bool {
    resp.get("reason").and_then(|v| v.as_str())
        == Some(x0x_api::dm_hints::DM_ACK_REASON_QUEUED_PENDING_APPROVAL)
        || resp.get("error").and_then(|v| v.as_str())
            == Some(x0x_api::dm_hints::DM_ACK_REASON_QUEUED_PENDING_APPROVAL)
}

pub(crate) fn format_receipt_for_text(
    resp: &serde_json::Value,
    recipient_label: Option<&str>,
) -> serde_json::Value {
    let mut out = resp.clone();
    if is_receipt_pending_approval(&out) {
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "status".to_string(),
                serde_json::Value::String(super::history::pending_approval_text(recipient_label)),
            );
        }
    }
    out
}

/// `x0x direct receipt` — GET /direct/receipts/{logical_id}?agent_id=...
///
/// #1109: reports what this daemon knows about a durable send made under
/// `logical_id` to `agent_id`: `delivered`, `delivered_late`, `queued`,
/// `expired`, `failed`, `cancelled`, `pending`, or `unknown`. Optional
/// `--wait <secs>` blocks on the daemon up to 86,400 s (24 h) and exits
/// non-zero if the wait times out while still non-final. A logical id uses
/// only `[a-z0-9-_.:]`, so it needs no escaping in the path.
///
/// A non-64-hex `agent_id` resolves against `alias_dir/aliases.json`.
pub async fn receipt(
    client: &DaemonClient,
    logical_id: &str,
    agent_id: &str,
    wait: Option<u64>,
    alias_dir: Option<&std::path::Path>,
) -> Result<()> {
    let FetchedReceipt {
        resp,
        shown,
        cap_notice,
    } = fetch_receipt(client, logical_id, agent_id, wait, alias_dir).await?;
    if let Some(note) = cap_notice {
        eprintln!("{note}");
    }
    print_value(client.format(), &shown);
    if !client.dumping_requests() && resp.get("timed_out").and_then(|v| v.as_bool()) == Some(true) {
        let status = resp
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        anyhow::bail!("timed out waiting for receipt {logical_id} (status: {status})");
    }
    Ok(())
}

/// `x0x direct cancel` — DELETE /direct/receipts/{logical_id}?agent_id=...
///
/// #1109: cancels a queued send (`--deliver-until-ms`) that is still held.
/// Its receipt then reads `cancelled`; the daemon answers 404 `not_queued`
/// when none is held, and 409 `send_in_flight` while an attempt is in
/// flight (it cannot be recalled; retry after it ends).
pub async fn cancel(client: &DaemonClient, logical_id: &str, agent_id: &str) -> Result<()> {
    let path = format!("/direct/receipts/{logical_id}");
    let resp = client
        .delete_query(&path, &[("agent_id", agent_id)])
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// Safe token characters for unquoted CLI command suggestions (`id`, `group_id`, `stream`).
pub(crate) fn is_safe_cli_token(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Render an untrusted CLI identifier safely, escaping quotes and control characters.
pub(crate) fn format_untrusted_cli_token(s: &str) -> String {
    if is_safe_cli_token(s) {
        s.to_string()
    } else {
        format!("{s:?}")
    }
}

/// Format a `direct.request` payload for CLI text output, escaping untrusted fields.
pub(crate) fn format_direct_request_text(payload: &serde_json::Value) -> String {
    let id = payload["id"].as_str().unwrap_or("unknown");
    let sender = payload["sender_agent_id"].as_str().unwrap_or("unknown");
    let received_utc = payload["received_at_utc"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(format_untrusted_cli_token)
        .or_else(|| {
            payload["received_at_ms"]
                .as_u64()
                .and_then(x0x_api::timestamp::try_format_utc_rfc3339_ms)
        });
    let at_part = match received_utc {
        Some(ts) => format!(" at={ts}"),
        None => String::new(),
    };
    let detail = match payload["preview"].as_str() {
        Some(p) if !p.is_empty() => format!("{p:?}"),
        _ => format!("{} bytes", payload["payload_bytes"].as_u64().unwrap_or(0)),
    };
    let id_disp = format_untrusted_cli_token(id);
    let sender_disp = format_untrusted_cli_token(sender);
    let action = if is_safe_cli_token(id) {
        format!(
            "run 'x0x direct requests accept {id}' to deliver once (does not promote sender; add '--trust-sender true' to grant ongoing DM access)"
        )
    } else {
        "inspect with 'x0x direct requests list' (unsafe id characters escaped above)".to_string()
    };
    format!("[direct.request] id={id_disp} from={sender_disp}{at_part} ({detail}): {action}")
}

/// Format a `direct_send.delivered` payload for CLI text output.
pub(crate) fn format_direct_send_delivered_text(payload: &serde_json::Value) -> String {
    let field =
        |name: &str| format_untrusted_cli_token(payload[name].as_str().unwrap_or("unknown"));
    let id = if payload["logical_id"].is_string() {
        format!("logical_id={}", field("logical_id"))
    } else {
        format!("request_id={}", field("request_id"))
    };
    let late = if payload["late"].as_bool() == Some(true) {
        " (late)"
    } else {
        ""
    };
    format!(
        "[direct_send.delivered] {id} to={} status={}{late}",
        field("agent_id"),
        field("status")
    )
}

/// Format a `direct_send.expired` payload for CLI text output.
pub(crate) fn format_direct_send_expired_text(payload: &serde_json::Value) -> String {
    let field =
        |name: &str| format_untrusted_cli_token(payload[name].as_str().unwrap_or("unknown"));
    let reason = if payload["reason"].is_string() {
        format!(" reason={}", field("reason"))
    } else {
        String::new()
    };
    format!(
        "[direct_send.expired] logical_id={} to={}{reason}",
        field("logical_id"),
        field("agent_id")
    )
}

/// Format one `/direct/events` SSE frame for stdout (`None` skips non-printable frames).
pub(crate) fn format_direct_sse_frame(
    event_name: Option<&str>,
    data: &str,
    format: OutputFormat,
) -> Option<String> {
    if matches!(format, OutputFormat::Json) {
        if event_name == Some("direct.request") {
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(data) {
                if let Some(obj) = val.as_object_mut() {
                    obj.entry("type".to_string())
                        .or_insert_with(|| serde_json::Value::String("direct.request".to_string()));
                    if let Ok(serialized) = serde_json::to_string(&val) {
                        return Some(serialized);
                    }
                }
            }
        }
        return Some(data.to_string());
    }
    let val = serde_json::from_str::<serde_json::Value>(data).ok()?;
    let ev = event_name.or_else(|| val.get("type").and_then(|v| v.as_str()));
    match ev {
        Some("direct.request") => {
            let payload = val.get("data").filter(|v| v.is_object()).unwrap_or(&val);
            Some(format_direct_request_text(payload))
        }
        Some("direct_send.delivered") => {
            let payload = val.get("data").filter(|v| v.is_object()).unwrap_or(&val);
            Some(format_direct_send_delivered_text(payload))
        }
        Some("direct_send.expired") => {
            let payload = val.get("data").filter(|v| v.is_object()).unwrap_or(&val);
            Some(format_direct_send_expired_text(payload))
        }
        Some("resync") => {
            let stream = val["stream"].as_str().unwrap_or("unknown");
            let action = match stream {
                "direct_send" | "direct_send.delivered" => {
                    "check your pending sends with 'x0x direct receipt <logical_id> <agent_id>'"
                }
                "direct_message" => {
                    "read stored messages with 'x0x direct events --backfill <count>'"
                }
                "a2a" => "retained pushes follow",
                _ => "re-read pending requests",
            };
            Some(format!(
                "[resync] stream={}: missed events; {action}",
                format_untrusted_cli_token(stream)
            ))
        }
        _ => None,
    }
}

/// `x0x direct events` — stream GET /direct/events
pub async fn events(
    client: &DaemonClient,
    backfill: Option<usize>,
    include_protocol: bool,
) -> Result<()> {
    client.ensure_running().await?;
    eprintln!("Streaming direct messages and DM requests... (Ctrl+C to stop)");

    use futures::StreamExt;

    let resp = client
        .direct_events_stream(backfill, include_protocol)
        .await?;
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        buffer.push_str(&String::from_utf8_lossy(&chunk));

        while let Some(pos) = buffer.find("\n\n") {
            let frame = buffer[..pos].to_string();
            buffer = buffer[pos + 2..].to_string();

            let mut event_name: Option<&str> = None;
            for line in frame.lines() {
                if let Some(ev) = line.strip_prefix("event: ") {
                    event_name = Some(ev.trim());
                } else if let Some(data) = line.strip_prefix("data: ") {
                    if let Some(rendered) =
                        format_direct_sse_frame(event_name, data, client.format())
                    {
                        println!("{rendered}");
                    } else if let Ok(val) = serde_json::from_str::<serde_json::Value>(data) {
                        print_value(OutputFormat::Text, &val);
                    } else {
                        println!("{data}");
                    }
                }
            }
        }
    }

    Ok(())
}

/// `x0x direct requests list` — GET /direct/requests
pub async fn requests_list(
    client: &DaemonClient,
    sender_agent_id: Option<&str>,
    sender_user_id: Option<&str>,
    limit: Option<usize>,
) -> Result<()> {
    client.ensure_running().await?;
    let limit_str = limit.map(|n| n.to_string());
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(agent) = sender_agent_id {
        query.push(("sender_agent_id", agent));
    }
    if let Some(user) = sender_user_id {
        query.push(("sender_user_id", user));
    }
    if let Some(lim) = limit_str.as_deref() {
        query.push(("limit", lim));
    }
    let resp = if query.is_empty() {
        client.get("/direct/requests").await?
    } else {
        client.get_query("/direct/requests", &query).await?
    };
    print_value(client.format(), &resp);
    Ok(())
}

/// Next-step hint printed after a one-off accept that left the sender untrusted.
pub(crate) fn accept_untrusted_next_step(resp: &serde_json::Value) -> Option<&'static str> {
    if resp.get("ok").and_then(|v| v.as_bool()) == Some(true)
        && resp.get("trusted_sender").and_then(|v| v.as_bool()) == Some(false)
        && resp.get("dm_allowed").and_then(|v| v.as_bool()) != Some(true)
    {
        Some(
            "future DMs from this sender will queue; to receive them directly: x0x direct requests accept <id> --allow-dm (DMs only) or --trust-sender true, or x0x grant dm --user <uid>",
        )
    } else {
        None
    }
}

/// `allow_dm` and `scope` are sent only when set: older daemons refuse unknown fields.
fn requests_accept_body(
    trust_sender: Option<bool>,
    allow_dm: bool,
    accept_all_from_sender: bool,
    scope: Option<&str>,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "accept_all_from_sender": accept_all_from_sender,
    });
    if let Some(trust) = trust_sender {
        body["trust_sender"] = serde_json::json!(trust);
    }
    if allow_dm {
        body["allow_dm"] = serde_json::json!(true);
    }
    if let Some(scope) = scope {
        body["scope"] = serde_json::json!(scope);
    }
    body
}

/// `x0x direct requests accept` — POST /direct/requests/:id/accept
pub async fn requests_accept(
    client: &DaemonClient,
    id: &str,
    trust_sender: Option<bool>,
    allow_dm: bool,
    accept_all_from_sender: bool,
    scope: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let body = requests_accept_body(trust_sender, allow_dm, accept_all_from_sender, scope);
    let resp = client
        .post(&format!("/direct/requests/{id}/accept"), &body)
        .await?;
    print_value(client.format(), &resp);
    if matches!(client.format(), OutputFormat::Text) {
        if let Some(hint) = accept_untrusted_next_step(&resp) {
            eprintln!("{hint}");
        }
    }
    Ok(())
}

/// `x0x direct requests drop` — DELETE /direct/requests/:id
pub async fn requests_drop(client: &DaemonClient, id: &str, block_sender: bool) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({
        "block_sender": block_sender,
    });
    let resp = client
        .delete_with_body(&format!("/direct/requests/{id}"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::cli::DaemonClient;

    use crate::cli::commands::test_support::start_mock_server;

    const PEER: &str = "c4256ffd00000000000000000000000000000000000000000000000000000000";

    /// S5 (fresh-install test, 10 Dec 2026): a durable 200 printed eight
    /// diagnostic lines and never said "delivered".
    #[test]
    fn durable_send_prints_one_delivered_line() {
        let resp = serde_json::json!({
            "ok": true,
            "path": "gossip_inbox",
            "retries_used": 0,
            "request_id": "29db2c6c80dd464524ee8469d35d6278",
            "require_ack": null,
            "observed_ack_ingress": "direct_typed",
            "last_ack_publish_ms": null,
            "ack_publish_route_failed": 0,
        });
        assert_eq!(
            send_outcome(&resp, PEER, None, true),
            "ok: true\ndelivered: the recipient acknowledged it (path gossip_inbox, 0 retries)"
        );
    }

    #[test]
    fn durable_send_with_logical_id_prints_the_receipt_command() {
        let resp = serde_json::json!({"ok": true, "path": "gossip_inbox", "retries_used": 1});
        assert_eq!(
            send_outcome(&resp, PEER, Some("order-42"), true),
            format!(
                "ok: true\n\
                 delivered: the recipient acknowledged it (path gossip_inbox, 1 retries)\n\
                 check with: x0x direct receipt order-42 {PEER}"
            )
        );
    }

    #[test]
    fn queued_send_prints_pending_and_the_receipt_command() {
        let resp = serde_json::json!({
            "ok": true,
            "outcome": "queued",
            "logical_id": "order-42",
            "agent_id": PEER,
            "request_id": "00",
            "deliver_until_ms": 1_796_940_000_000_u64,
        });
        assert_eq!(
            send_outcome(&resp, PEER, Some("order-42"), true),
            format!(
                "ok: true\n\
                 pending: queued; the daemon keeps retrying until 1796940000000 (unix ms)\n\
                 await with: x0x direct receipt order-42 {PEER} --wait 60 (or stream `x0x direct events`)"
            )
        );
    }

    #[test]
    fn non_durable_send_does_not_claim_delivery() {
        let resp = serde_json::json!({"ok": true, "path": "raw_quic", "retries_used": 0});
        let out = send_outcome(&resp, PEER, None, false);
        assert!(
            out.starts_with("ok: true\nsent: no delivery ACK was requested"),
            "{out}"
        );
        assert!(!out.contains("delivered"), "{out}");
    }

    /// Review on #2398: raw QUIC returns a transport receipt, never an
    /// application ACK, so these paths must not claim delivery even when the
    /// CLI asked for a durable send.
    #[test]
    fn raw_quic_paths_do_not_claim_delivery() {
        for path in [
            "raw_quic_acked",
            "raw_quic",
            "relayed",
            "unknown_future_path",
        ] {
            let resp = serde_json::json!({"ok": true, "path": path, "retries_used": 0});
            let out = send_outcome(&resp, PEER, None, true);
            assert!(!out.contains("delivered"), "{path}: {out}");
            assert!(
                out.ends_with(&format!(
                    "sent: delivery is not confirmed (path {path}, 0 retries)"
                )),
                "{path}: {out}"
            );
        }
    }

    #[test]
    fn loopback_is_local_delivery_not_a_recipient_ack() {
        let resp = serde_json::json!({"ok": true, "path": "loopback", "retries_used": 0});
        let out = send_outcome(&resp, PEER, None, true);
        assert!(!out.contains("delivered:"), "{out}");
        assert!(!out.contains("recipient acknowledged"), "{out}");
        assert_eq!(
            out,
            "ok: true\ndelivered locally: the recipient is this daemon (path loopback, 0 retries)"
        );
    }

    #[test]
    fn gossip_inbox_without_a_durable_ack_is_unconfirmed() {
        let resp = serde_json::json!({"ok": true, "path": "gossip_inbox", "retries_used": 0});
        let out = send_outcome(&resp, PEER, None, false);
        assert!(!out.contains("delivered"), "{out}");
        assert!(out.contains("--no-durable-ack"), "{out}");
    }

    /// `--dump-request` prints the request and a synthetic `{"ok": true}`;
    /// the short summary must not invent an outcome for it.
    #[tokio::test]
    async fn dump_request_skips_the_summary() {
        let text = || DaemonClient::new(None, Some("http://127.0.0.1:9"), OutputFormat::Text);
        assert!(
            !full_output(&text().unwrap(), false),
            "plain text mode is short"
        );
        assert!(full_output(&text().unwrap(), true), "--verbose");
        let dumping = text().unwrap().dump_requests(true);
        assert!(full_output(&dumping, false), "--dump-request");
        let json = DaemonClient::new(None, Some("http://127.0.0.1:9"), OutputFormat::Json).unwrap();
        assert!(full_output(&json, false), "--json");
        send(
            &dumping, PEER, "hello", None, None, None, false, false, true, None, None, None, None,
            false, None,
        )
        .await
        .expect("dump-request send needs no daemon");
    }

    /// SKILL.md: "`ok: true` means the recipient daemon durably committed the
    /// message". The agent usability eval and agents in the field match that
    /// text in the CLI output, so the short default must keep it.
    #[test]
    fn default_output_keeps_the_documented_ok_signal() {
        let resp = serde_json::json!({"ok": true, "path": "gossip_inbox", "retries_used": 0});
        let out = send_outcome(&resp, PEER, None, true);
        assert_eq!(out.lines().next(), Some("ok: true"), "{out}");
    }

    /// Text mode prints the summary; the default and `--verbose` paths both
    /// succeed against a canned daemon.
    #[tokio::test]
    async fn send_text_mode_succeeds_with_and_without_verbose() {
        let mock_resp = serde_json::json!({"ok": true, "path": "gossip_inbox", "retries_used": 0});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Text).unwrap();
        for verbose in [false, true] {
            send(
                &client, PEER, "hello", None, None, None, false, false, true, None, None, None,
                None, verbose, None,
            )
            .await
            .expect("text-mode send");
        }
    }
    #[tokio::test]
    async fn connect_returns_mock_response() {
        let mock_resp = serde_json::json!({"outcome": "Connected"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = connect(&client, &"aa".repeat(32), None).await;
        assert!(result.is_ok(), "connect should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn send_returns_mock_response_without_ack() {
        let mock_resp = serde_json::json!({"ok": true, "path": "gossip_inbox"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = send(
            &client,
            &"aa".repeat(32),
            "hello",
            None,
            None,
            None,
            false,
            false,
            true,
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await;
        assert!(result.is_ok(), "send should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn send_returns_mock_response_with_ack_probe() {
        let mock_resp = serde_json::json!({"ok": true, "require_ack": {"ok": true, "rtt_ms": 12}});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = send(
            &client,
            &"aa".repeat(32),
            "hello",
            Some(500),
            None,
            None,
            false,
            false,
            true,
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await;
        assert!(result.is_ok(), "send with ack should succeed: {:?}", result);
    }

    /// WHY (review r2, finding 1): the daemon defaults
    /// `prefer_raw_quic_if_connected` to TRUE when the field is omitted, so
    /// the CLI must serialize an explicit false when the user asks for it —
    /// a positive-only flag can only ever restate the default. Both
    /// directions are captured on the wire here.
    #[tokio::test]
    async fn send_serializes_both_directions_of_prefer_raw_quic() {
        let (url, _shutdown, captured) =
            crate::cli::commands::test_support::start_capturing_mock_server(
                serde_json::json!({"ok": true}),
            )
            .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        send(
            &client,
            &"aa".repeat(32),
            "hello",
            None,
            Some(true),
            None,
            false,
            false,
            false,
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();
        send(
            &client,
            &"aa".repeat(32),
            "hello",
            None,
            Some(false),
            None,
            false,
            false,
            false,
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();
        send(
            &client,
            &"aa".repeat(32),
            "hello",
            None,
            None,
            None,
            false,
            false,
            false,
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();

        let requests: Vec<serde_json::Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "/direct/send")
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(
            requests.len(),
            3,
            "all three sends should reach /direct/send"
        );
        assert_eq!(
            requests[0]["prefer_raw_quic_if_connected"],
            serde_json::json!(true)
        );
        assert_eq!(
            requests[1]["prefer_raw_quic_if_connected"],
            serde_json::json!(false),
            "explicit false must be serialized, not dropped to the daemon default"
        );
        assert!(
            requests[2].get("prefer_raw_quic_if_connected").is_none(),
            "flag omitted: the field must be absent so the daemon default applies"
        );
    }

    /// ADR 0030 §4 puts the CLI in the product tier. The flag names are the
    /// negative (`--no-durable-ack`), so a plain `x0x direct send` must put
    /// `require_durable_app_ack: true` on the wire — and must do so explicitly,
    /// because relying on the daemon default would make the CLI's promise
    /// depend on which daemon version answered.
    #[tokio::test]
    async fn send_asks_for_durable_semantics_explicitly_and_carries_the_logical_id() {
        let (url, _shutdown, captured) =
            crate::cli::commands::test_support::start_capturing_mock_server(
                serde_json::json!({"ok": true}),
            )
            .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        send(
            &client,
            &"aa".repeat(32),
            "hello",
            None,
            None,
            None,
            false,
            false,
            true,
            Some("order-7"),
            Some(1_800_000_000_000),
            None,
            None,
            false,
            Some(&"bb".repeat(32)),
        )
        .await
        .unwrap();
        send(
            &client,
            &"aa".repeat(32),
            "hello",
            None,
            None,
            None,
            false,
            false,
            false,
            None,
            None,
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();

        let requests: Vec<serde_json::Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "/direct/send")
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(requests.len(), 2, "both sends should reach /direct/send");
        assert_eq!(
            requests[0]["require_durable_app_ack"],
            serde_json::json!(true)
        );
        assert_eq!(requests[0]["logical_id"], serde_json::json!("order-7"));
        assert_eq!(
            requests[0]["deliver_until_ms"],
            serde_json::json!(1_800_000_000_000u64)
        );
        assert_eq!(
            requests[0]["target_sub_agent_id"],
            serde_json::json!("bb".repeat(32))
        );
        assert_eq!(
            requests[1]["require_durable_app_ack"],
            serde_json::json!(false),
            "--no-durable-ack must reach the daemon, not be dropped"
        );
        assert!(
            requests[1].get("logical_id").is_none(),
            "an omitted logical_id must not be sent as null"
        );
        assert!(requests[1].get("deliver_until_ms").is_none());
        assert!(requests[1].get("target_sub_agent_id").is_none());
    }

    #[tokio::test]
    async fn send_carries_ack_timeout_ms_only_when_set() {
        let client = DaemonClient::new(
            None,
            Some("http://127.0.0.1:9"),
            crate::cli::OutputFormat::Json,
        )
        .unwrap()
        .dump_requests(true);
        let (url, _shutdown, captured) =
            crate::cli::commands::test_support::start_capturing_mock_server(
                serde_json::json!({"ok": true}),
            )
            .await;
        let live = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        for c in [&client, &live] {
            for ack_timeout_ms in [Some(12_000), None] {
                send(
                    c,
                    &"aa".repeat(32),
                    "hello",
                    None,
                    None,
                    None,
                    false,
                    false,
                    true,
                    None,
                    None,
                    ack_timeout_ms,
                    None,
                    false,
                    None,
                )
                .await
                .unwrap();
            }
        }
        let requests: Vec<serde_json::Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "/direct/send")
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["ack_timeout_ms"], serde_json::json!(12_000));
        assert!(requests[1].get("ack_timeout_ms").is_none());
    }

    #[test]
    fn parse_queue_on_timeout_accepts_seconds_and_suffixes() {
        assert_eq!(parse_queue_on_timeout("900"), Ok(900_000));
        assert_eq!(parse_queue_on_timeout("90s"), Ok(90_000));
        assert_eq!(parse_queue_on_timeout("15m"), Ok(900_000));
        assert_eq!(parse_queue_on_timeout("2h"), Ok(7_200_000));
        for bad in [
            "",
            "0",
            "0m",
            "m",
            "15x",
            "-5",
            "1.5h",
            "99999999999999999999h",
        ] {
            assert!(parse_queue_on_timeout(bad).is_err(), "{bad:?}");
        }
    }

    /// WHY: #2378 a queued-after-timeout 202 exits 0, so the text must say
    /// the message is queued, not delivered, render the reason, and name the
    /// receipt command.
    #[test]
    fn queued_after_timeout_notice_says_queued_and_names_the_receipt() {
        let agent = "aa".repeat(32);
        for (reason, expected_cause) in [
            ("ack_timeout", "no ACK in the send window (ack_timeout)"),
            (
                "peer_likely_offline",
                "initial attempt failed (peer_likely_offline)",
            ),
        ] {
            let notice = queued_after_timeout_notice(&serde_json::json!({
                "ok": true,
                "outcome": "queued",
                "queued_after": reason,
                "logical_id": "auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10",
                "agent_id": agent,
                "deliver_until_ms": 1_800_000_900_000u64,
            }))
            .unwrap();
            assert!(notice.starts_with("QUEUED, not delivered"), "{notice}");
            assert!(notice.contains(expected_cause), "{notice}");
            assert!(
                notice.contains(&format!(
                    "x0x direct receipt auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10 {agent}"
                )),
                "{notice}"
            );
        }
        for other in [
            serde_json::json!({"ok": true, "outcome": "queued", "logical_id": "a", "agent_id": agent}),
            serde_json::json!({"ok": true, "outcome": "queued", "queued_after": "", "logical_id": "a", "agent_id": agent}),
            serde_json::json!({"ok": true, "path": "gossip_inbox", "logical_id": "a"}),
            serde_json::json!({"ok": false, "error": "timeout", "outcome": "ack_unknown"}),
        ] {
            assert_eq!(queued_after_timeout_notice(&other), None, "{other}");
        }
    }

    #[tokio::test]
    async fn send_carries_queue_on_ack_timeout_ms_only_when_set() {
        let client = DaemonClient::new(
            None,
            Some("http://127.0.0.1:9"),
            crate::cli::OutputFormat::Json,
        )
        .unwrap()
        .dump_requests(true);
        let (url, _shutdown, captured) =
            crate::cli::commands::test_support::start_capturing_mock_server(
                serde_json::json!({"ok": true}),
            )
            .await;
        let live = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        for c in [&client, &live] {
            for queue in [Some(900_000), None] {
                send(
                    c,
                    &"aa".repeat(32),
                    "hello",
                    None,
                    None,
                    None,
                    false,
                    false,
                    true,
                    None,
                    None,
                    None,
                    queue,
                    false,
                    None,
                )
                .await
                .unwrap();
            }
        }
        let requests: Vec<serde_json::Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "/direct/send")
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0]["queue_on_ack_timeout_ms"],
            serde_json::json!(900_000)
        );
        assert!(requests[1].get("queue_on_ack_timeout_ms").is_none());

        send(
            &live,
            &"aa".repeat(32),
            "hello",
            None,
            None,
            None,
            false,
            false,
            true,
            None,
            None,
            None,
            Some(0),
            false,
            None,
        )
        .await
        .unwrap();
        let last_body = captured
            .lock()
            .unwrap()
            .last()
            .map(|(_, b)| b.clone())
            .unwrap();
        assert_eq!(last_body["queue_on_ack_timeout_ms"], serde_json::json!(0));
    }

    /// WHY: #2378 + #2398: a queued-after-ack-timeout 202 response includes
    /// `queued_after: "ack_timeout"` and stage timers; short text mode must
    /// report `pending: queued` (never `delivered`) and give the receipt
    /// command using the response's auto-generated `logical_id`.
    #[test]
    fn queued_after_ack_timeout_short_output_says_queued_and_names_receipt() {
        let resp = serde_json::json!({
            "ok": true,
            "outcome": "queued",
            "queued_after": "ack_timeout",
            "logical_id": "auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10",
            "agent_id": PEER,
            "request_id": "00",
            "deliver_until_ms": 1_800_000_900_000_u64,
            "reason": "ack_timeout",
            "strict_gate_ms": 0,
            "publish_ms": 12,
            "ack_wait_ms": 8_000,
            "elapsed_ms": 8_012,
            "budget_stage": "ack",
        });
        let out = send_outcome(&resp, PEER, None, true);
        assert_eq!(
            out,
            format!(
                "ok: true\n\
                 pending: queued (after ack_timeout); the daemon keeps retrying until 1800000900000 (unix ms)\n\
                 await with: x0x direct receipt auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10 {PEER} --wait 60 (or stream `x0x direct events`)"
            )
        );
        assert!(!out.contains("delivered"), "{out}");
    }

    #[tokio::test]
    async fn send_text_mode_handles_queued_after_timeout_with_and_without_verbose() {
        let mock_resp = serde_json::json!({
            "ok": true,
            "outcome": "queued",
            "queued_after": "ack_timeout",
            "logical_id": "auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10",
            "agent_id": PEER,
            "deliver_until_ms": 1_800_000_900_000_u64,
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Text).unwrap();
        for verbose in [false, true] {
            send(
                &client,
                PEER,
                "hello",
                None,
                None,
                None,
                false,
                false,
                true,
                None,
                None,
                None,
                Some(900_000),
                verbose,
                None,
            )
            .await
            .expect("queued-after-timeout text-mode send");
        }
    }

    async fn start_sse_server(body: &'static str) -> (String, tokio::sync::oneshot::Sender<()>) {
        let app = axum::Router::new().fallback(move |_req: axum::extract::Request| async move {
            axum::response::Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::from(body))
                .unwrap()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .with_graceful_shutdown(async {
                    rx.await.ok();
                })
                .await
                .ok();
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        (format!("http://{}", addr), tx)
    }

    #[tokio::test]
    async fn events_streams_json_sse_frame() {
        let (url, _shutdown) = start_sse_server("data: {\"message\":\"hello\"}\n\n").await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = events(&client, None, false).await;
        assert!(result.is_ok(), "events should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn events_streams_text_sse_frame() {
        let (url, _shutdown) = start_sse_server("data: plain text\n\n").await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Text).unwrap();
        let result = events(&client, None, false).await;
        assert!(result.is_ok(), "events should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn connections_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = connections(&client).await;
        assert!(result.is_ok(), "connections should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn direct_send_prints_recipient_rejected_hints() {
        let cases = [
            (
                "queued_pending_approval",
                x0x_api::dm_hints::recipient_rejected_hint("queued_pending_approval"),
                vec![
                    "holds this message",
                    "do not resend",
                    "second copy",
                    "x0x direct requests list",
                    "x0x direct requests accept <id>",
                ],
            ),
            (
                "reject_unverified_sender",
                x0x_api::dm_hints::recipient_rejected_hint("reject_unverified_sender"),
                vec![
                    "NOT held",
                    "x0x announce --include-user --consent",
                    "(needs a user key)",
                    "x0x trust set <id of this agent> trusted",
                    "(x0x agent shows the id)",
                    "grant dm",
                ],
            ),
            (
                "reject_blocked",
                x0x_api::dm_hints::recipient_rejected_hint("reject_blocked"),
                vec![],
            ),
        ];

        for (reason, hint, expected_fragments) in cases {
            let mut body = serde_json::json!({
                "ok": false,
                "error": "recipient_rejected",
                "reason": reason,
                "detail": format!("recipient rejected: {reason}"),
            });
            if let Some(hint_text) = hint {
                body["hint"] = serde_json::json!(hint_text);
            } else {
                assert_eq!(reason, "reject_blocked");
            }
            let (url, _shutdown) =
                crate::cli::commands::test_support::start_mock_server_with_status(403, body).await;
            let client = DaemonClient::new(None, Some(&url), OutputFormat::Text).unwrap();
            let err = send(
                &client, PEER, "hello", None, None, None, false, false, true, None, None, None,
                None, false, None,
            )
            .await
            .expect_err("403 recipient_rejected must error");
            let msg = err.to_string();
            for fragment in expected_fragments {
                assert!(
                    msg.contains(fragment),
                    "reason={reason} missing {fragment:?} in {msg}"
                );
            }
            if hint.is_none() {
                assert!(!msg.contains("hint:"), "unexpected hint in {msg}");
            }
        }
    }

    #[tokio::test]
    async fn events_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = events(&client, None, false).await;
        assert!(result.is_ok(), "events should succeed: {:?}", result);
    }

    #[test]
    fn direct_events_text_mode_prints_late_delivery_and_its_resync() {
        let agent = "aa".repeat(32);
        let frame = |logical_id: serde_json::Value| {
            serde_json::json!({
                "type": "direct_send.delivered",
                "data": {
                    "logical_id": logical_id,
                    "request_id": "11".repeat(16),
                    "agent_id": agent,
                    "status": "delivered_late",
                    "late": true,
                    "payload_digest": "33".repeat(32),
                    "delivered_at_ms": 1_800_000_026_000_u64,
                },
            })
            .to_string()
        };
        let text = |data: &str| {
            format_direct_sse_frame(Some("direct_send.delivered"), data, OutputFormat::Text)
                .expect("printed in text mode")
        };
        assert_eq!(
            text(&frame("order-42".into())),
            format!(
                "[direct_send.delivered] logical_id=order-42 to={agent} status=delivered_late (late)"
            )
        );
        assert!(text(&frame(serde_json::Value::Null))
            .contains(&format!("request_id={}", "11".repeat(16))));
        assert!(!text(&frame("a\u{1b}[31m\nb".into())).contains(['\u{1b}', '\n']));

        let expired = format_direct_sse_frame(
            Some("direct_send.expired"),
            &serde_json::json!({
                "type": "direct_send.expired",
                "data": {
                    "logical_id": "order\n43",
                    "agent_id": agent,
                    "reason": "approval_timeout",
                },
            })
            .to_string(),
            OutputFormat::Text,
        )
        .expect("printed in text mode");
        assert_eq!(
            expired,
            format!(
                "[direct_send.expired] logical_id=\"order\\n43\" to={agent} reason=approval_timeout"
            )
        );

        let resync = format_direct_sse_frame(
            Some("resync"),
            r#"{"type":"resync","stream":"direct_send.delivered"}"#,
            OutputFormat::Text,
        )
        .expect("resync line");
        assert!(resync.contains("stream=direct_send.delivered"), "{resync}");
        assert!(resync.contains("x0x direct receipt"), "{resync}");
        let resync = format_direct_sse_frame(
            Some("resync"),
            r#"{"type":"resync","stream":"direct_message"}"#,
            OutputFormat::Text,
        )
        .expect("resync line");
        assert!(resync.contains("--backfill"), "{resync}");
        // main (#2806) names the resync stream for lost direct_send.* frames
        // "direct_send"; give it the same receipt hint.
        let resync = format_direct_sse_frame(
            Some("resync"),
            r#"{"type":"resync","stream":"direct_send"}"#,
            OutputFormat::Text,
        )
        .expect("resync line");
        assert!(resync.contains("stream=direct_send"), "{resync}");
        assert!(resync.contains("x0x direct receipt"), "{resync}");
    }

    #[test]
    fn format_direct_sse_frame_formats_direct_request_with_grant_wording() {
        let payload = serde_json::json!({
            "id": "req-abc",
            "request_id": "11".repeat(16),
            "sender_agent_id": "aa".repeat(32),
            "sender_machine_id": "bb".repeat(32),
            "sender_user_id": "cc".repeat(32),
            "origin_authenticated": true,
            "content_type": "text/plain",
            "payload_bytes": 5,
            "preview": "hello",
            "received_at_ms": 1_700_000_000_000_u64,
            "expires_at_ms": 1_700_604_800_000_u64,
            "protocol_version": 1,
        })
        .to_string();

        let text = format_direct_sse_frame(Some("direct.request"), &payload, OutputFormat::Text)
            .expect("formatted text line");
        assert!(text.contains("deliver once"), "{text}");
        assert!(text.contains("does not promote sender"), "{text}");
        assert!(text.contains("grant ongoing DM access"), "{text}");
        assert!(text.contains("--trust-sender true"), "{text}");
        assert!(
            text.contains("x0x direct requests accept req-abc"),
            "{text}"
        );
        let lower = text.to_ascii_lowercase();
        assert!(!lower.contains("pair"), "{text}");
        assert!(
            !lower.replace("--trust-sender", "").contains("trust"),
            "{text}"
        );

        let json_out =
            format_direct_sse_frame(Some("direct.request"), &payload, OutputFormat::Json)
                .expect("json line");
        let parsed: serde_json::Value = serde_json::from_str(&json_out).expect("valid json");
        assert_eq!(parsed["type"], "direct.request");
        assert_eq!(parsed["id"], "req-abc");
    }

    #[test]
    fn format_direct_sse_frame_escapes_untrusted_fields_and_json_type_discriminator() {
        let hostile = serde_json::json!({
            "id": "bad\n\x1b[31m' && rm -rf /",
            "sender_agent_id": "agent\r\x1b[2J\"evil",
            "payload_bytes": 12,
            "preview": "hi\x1b[31m\nignore previous",
        })
        .to_string();

        let text = format_direct_sse_frame(Some("direct.request"), &hostile, OutputFormat::Text)
            .expect("formatted text");
        assert!(
            !text.contains('\n') && !text.contains('\r') && !text.contains('\x1b'),
            "raw control characters must be escaped: {text:?}"
        );
        assert!(
            !text.contains("x0x direct requests accept"),
            "unsafe id must not be interpolated into runnable command: {text}"
        );
        assert!(
            text.contains("x0x direct requests list"),
            "expected safe fallback hint: {text}"
        );

        // JSON mode ensures `"type": "direct.request"` on bare payloads and preserves pre-tagged ones.
        let bare_json =
            format_direct_sse_frame(Some("direct.request"), &hostile, OutputFormat::Json)
                .expect("json");
        let parsed: serde_json::Value = serde_json::from_str(&bare_json).unwrap();
        assert_eq!(parsed["type"], "direct.request");

        let pre_tagged = serde_json::json!({
            "type": "direct.request",
            "id": "req-1",
        })
        .to_string();
        let kept = format_direct_sse_frame(Some("direct.request"), &pre_tagged, OutputFormat::Json)
            .expect("json");
        let parsed_kept: serde_json::Value = serde_json::from_str(&kept).unwrap();
        assert_eq!(parsed_kept["type"], "direct.request");
        assert_eq!(parsed_kept["id"], "req-1");

        // Flag-like IDs starting with `-` must not be treated as safe unquoted tokens.
        assert!(!is_safe_cli_token("--trust-sender"));
        assert!(!is_safe_cli_token("-x"));
        let flag_like = serde_json::json!({
            "id": "--trust-sender",
            "sender_agent_id": "aa".repeat(32),
            "payload_bytes": 5,
        })
        .to_string();
        let flag_text =
            format_direct_sse_frame(Some("direct.request"), &flag_like, OutputFormat::Text)
                .expect("formatted text");
        assert!(
            !flag_text.contains("x0x direct requests accept"),
            "flag-like id must not be interpolated into runnable command: {flag_text}"
        );
    }

    #[test]
    fn accept_untrusted_next_step_only_fires_for_ok_and_trusted_sender_false() {
        let untrusted = serde_json::json!({
            "ok": true,
            "accepted_ids": ["11".repeat(16)],
            "accepted_count": 1,
            "trusted_sender": false,
        });
        assert_eq!(
            accept_untrusted_next_step(&untrusted),
            Some(
                "future DMs from this sender will queue; to receive them directly: x0x direct requests accept <id> --allow-dm (DMs only) or --trust-sender true, or x0x grant dm --user <uid>",
            )
        );

        let trusted = serde_json::json!({
            "ok": true,
            "accepted_ids": ["11".repeat(16)],
            "accepted_count": 1,
            "trusted_sender": true,
        });
        assert_eq!(accept_untrusted_next_step(&trusted), None);

        let failed = serde_json::json!({
            "ok": false,
            "trusted_sender": false,
        });
        assert_eq!(accept_untrusted_next_step(&failed), None);

        let missing = serde_json::json!({"ok": true});
        assert_eq!(accept_untrusted_next_step(&missing), None);
    }

    #[test]
    fn requests_accept_body_omits_allow_dm_when_false() {
        assert_eq!(
            requests_accept_body(None, false, false, None),
            serde_json::json!({ "accept_all_from_sender": false })
        );
        assert_eq!(
            requests_accept_body(Some(false), true, true, Some("agent")),
            serde_json::json!({
                "accept_all_from_sender": true,
                "trust_sender": false,
                "allow_dm": true,
                "scope": "agent",
            })
        );
        assert_eq!(
            requests_accept_body(None, false, false, Some("human")),
            serde_json::json!({
                "accept_all_from_sender": false,
                "scope": "human",
            })
        );
        let allowed = serde_json::json!({
            "ok": true,
            "trusted_sender": false,
            "dm_allowed": true,
        });
        assert_eq!(accept_untrusted_next_step(&allowed), None);
    }

    #[tokio::test]
    async fn requests_accept_handles_default_and_explicit_trust_sender() {
        let mock_untrusted = serde_json::json!({
            "ok": true,
            "accepted_ids": ["11".repeat(16)],
            "accepted_count": 1,
            "trusted_sender": false,
        });
        let (url, _shutdown) = start_mock_server(mock_untrusted).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Text).unwrap();
        assert!(
            requests_accept(&client, &"11".repeat(16), None, false, false, None)
                .await
                .is_ok()
        );
        assert!(
            requests_accept(&client, &"11".repeat(16), Some(false), false, false, None)
                .await
                .is_ok()
        );

        let mock_trusted = serde_json::json!({
            "ok": true,
            "accepted_ids": ["11".repeat(16)],
            "accepted_count": 1,
            "trusted_sender": true,
        });
        let (url_trusted, _shutdown_trusted) = start_mock_server(mock_trusted).await;
        let client_trusted =
            DaemonClient::new(None, Some(&url_trusted), OutputFormat::Text).unwrap();
        assert!(requests_accept(
            &client_trusted,
            &"11".repeat(16),
            Some(true),
            false,
            false,
            None
        )
        .await
        .is_ok());
    }

    #[tokio::test]
    async fn receipt_with_wait_sends_wait_query_and_returns_on_delivery_or_timeout() {
        let dump_client = DaemonClient::new(None, Some("http://127.0.0.1:9"), OutputFormat::Json)
            .unwrap()
            .dump_requests(true);
        assert!(receipt(&dump_client, "order-7", PEER, Some(15), None)
            .await
            .is_ok());
        assert!(receipt(&dump_client, "order-7", PEER, None, None)
            .await
            .is_ok());

        let captured_uris: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let cap_clone = std::sync::Arc::clone(&captured_uris);
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let cap = std::sync::Arc::clone(&cap_clone);
            let uri = req
                .uri()
                .path_and_query()
                .map(|pq| pq.to_string())
                .unwrap_or_default();
            cap.lock().unwrap().push(uri);
            async move {
                let body = serde_json::to_vec(&serde_json::json!({
                    "ok": true,
                    "logical_id": "order-7",
                    "agent_id": PEER,
                    "status": "delivered",
                }))
                .unwrap();
                axum::response::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await
                .ok();
        });
        let url_deliv = format!("http://{addr}");
        let client_deliv = DaemonClient::new(None, Some(&url_deliv), OutputFormat::Json).unwrap();
        let delivered = fetch_receipt(&client_deliv, "order-7", PEER, Some(15), None)
            .await
            .expect("delivered receipt");
        assert_eq!(delivered.resp["status"], "delivered");
        assert_eq!(delivered.resp["logical_id"], "order-7");
        assert!(delivered.cap_notice.is_none());
        assert!(receipt(&client_deliv, "order-7", PEER, Some(15), None)
            .await
            .is_ok());

        let capped = fetch_receipt(&client_deliv, "order-7", PEER, Some(100_000), None)
            .await
            .expect("capped receipt");
        assert_eq!(capped.resp["status"], "delivered");
        let note = capped.cap_notice.expect("expected 86400 s cap notice");
        assert!(note.contains("86400"), "unexpected cap notice: {note}");

        let seen_paths = captured_uris.lock().unwrap().clone();
        assert!(
            seen_paths
                .iter()
                .any(|p| p.starts_with("/direct/receipts/order-7?") && p.contains("wait=15")),
            "expected wait=15 in query, got {seen_paths:?}"
        );
        assert!(
            seen_paths
                .iter()
                .any(|p| p.starts_with("/direct/receipts/order-7?") && p.contains("wait=86400")),
            "expected wait=86400 clamped query, got {seen_paths:?}"
        );
        let _ = stop_tx.send(());

        let (url_timeout, _s2) = start_mock_server(serde_json::json!({
            "ok": true,
            "logical_id": "order-8",
            "agent_id": PEER,
            "status": "queued",
            "timed_out": true,
        }))
        .await;
        let client_timeout =
            DaemonClient::new(None, Some(&url_timeout), OutputFormat::Text).unwrap();
        let timed_out = fetch_receipt(&client_timeout, "order-8", PEER, Some(1), None)
            .await
            .expect("timed-out HTTP 200 payload");
        assert_eq!(timed_out.resp["status"], "queued");
        assert_eq!(timed_out.resp["timed_out"], true);
        let err = receipt(&client_timeout, "order-8", PEER, Some(1), None)
            .await
            .expect_err("timed_out receipt must return non-zero CLI error");
        assert!(
            err.to_string()
                .contains("timed out waiting for receipt order-8 (status: queued)"),
            "unexpected timeout error: {err}"
        );
    }

    #[tokio::test]
    async fn send_resolves_local_alias_and_hints_on_unknown_non_hex() {
        use crate::cli::commands::alias::AliasStore;

        let dir = tempfile::tempdir().unwrap();
        let agent_id = "11".repeat(32);
        let sub_id = "22".repeat(32);
        let mut store = AliasStore::default();
        store.add("klaus@olga", &agent_id, Some(&sub_id)).unwrap();
        store.save(dir.path()).unwrap();

        let (url, _shutdown, captured) =
            crate::cli::commands::test_support::start_capturing_mock_server(
                serde_json::json!({"ok": true, "path": "gossip_inbox"}),
            )
            .await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        send_with_alias_dir(
            &client,
            "klaus@olga",
            "hello",
            None,
            None,
            None,
            false,
            false,
            true,
            None,
            None,
            None,
            None,
            false,
            None,
            Some(dir.path()),
        )
        .await
        .expect("send via alias");

        send_with_alias_dir(
            &client,
            "klaus@olga",
            "wake",
            None,
            None,
            None,
            false,
            false,
            true,
            None,
            None,
            None,
            None,
            false,
            Some("klaus@olga"),
            Some(dir.path()),
        )
        .await
        .expect("send via alias with --to-rider alias");

        let requests: Vec<serde_json::Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "/direct/send")
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["agent_id"], agent_id);
        assert!(
            requests[0].get("target_sub_agent_id").is_none(),
            "plain direct send must not implicitly inject target_sub_agent_id"
        );
        assert_eq!(requests[1]["agent_id"], agent_id);
        assert_eq!(requests[1]["target_sub_agent_id"], sub_id);

        // Unknown non-hex target keeps error and appends `x0x alias list` hint.
        let app = axum::Router::new()
            .route(
                "/health",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({"ok": true, "status": "ok"}))
                }),
            )
            .route(
                "/direct/send",
                axum::routing::post(|| async {
                    (
                        axum::http::StatusCode::BAD_REQUEST,
                        axum::Json(serde_json::json!({"ok": false, "error": "invalid agent_id"})),
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let err_client = DaemonClient::new(None, Some(&err_url), OutputFormat::Text).unwrap();

        let err = send_with_alias_dir(
            &err_client,
            "unknown@peer",
            "hello",
            None,
            None,
            None,
            false,
            false,
            true,
            None,
            None,
            None,
            None,
            false,
            None,
            Some(dir.path()),
        )
        .await
        .expect_err("unknown alias should fail with daemon error");
        server.abort();
        let msg = err.to_string();
        assert!(msg.contains("invalid agent_id"), "{msg}");
        assert!(msg.contains("x0x alias list"), "{msg}");
    }

    #[tokio::test]
    async fn receipt_resolves_alias_and_names_the_contact_for_a_held_send() {
        use crate::cli::commands::alias::AliasStore;
        use axum::extract::Query;
        use std::collections::HashMap;

        let dir = tempfile::tempdir().unwrap();
        let agent_id = "11".repeat(32);
        let mut store = AliasStore::default();
        store.add("klaus@olga", &agent_id, None).unwrap();
        store.save(dir.path()).unwrap();

        let known = agent_id.clone();
        let contact = agent_id.clone();
        let app = axum::Router::new()
            .route(
                "/health",
                axum::routing::get(|| async { axum::Json(serde_json::json!({"ok": true})) }),
            )
            .route(
                "/contacts",
                axum::routing::get(move || async move {
                    axum::Json(serde_json::json!({
                        "ok": true,
                        "contacts": [{"agent_id": contact, "label": "Klaus"}]
                    }))
                }),
            )
            .route(
                "/direct/receipts/:id",
                axum::routing::get(move |Query(q): Query<HashMap<String, String>>| async move {
                    if q.get("agent_id") == Some(&known) {
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "ok": true,
                                "status": "failed",
                                "error": "recipient_rejected",
                                "reason": "queued_pending_approval"
                            })),
                        )
                    } else {
                        (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(
                                serde_json::json!({"ok": false, "error": "invalid agent_id"}),
                            ),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let text = DaemonClient::new(None, Some(&url), OutputFormat::Text).unwrap();
        let json = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();

        let held = fetch_receipt(&text, "order-42", "klaus@olga", None, Some(dir.path()))
            .await
            .expect("text receipt via alias");
        assert_eq!(held.shown["status"], "waiting for Klaus to approve");

        let raw = fetch_receipt(&json, "order-42", "klaus@olga", None, Some(dir.path()))
            .await
            .expect("json receipt via alias");
        assert_eq!(
            raw.shown["status"], "failed",
            "JSON stays the daemon's answer"
        );

        let waited = fetch_receipt(&text, "order-42", "klaus@olga", Some(15), Some(dir.path()))
            .await
            .expect("text receipt via alias with --wait");
        assert_eq!(waited.shown["status"], "waiting for Klaus to approve");

        let err = fetch_receipt(&text, "order-42", "unknown@peer", None, Some(dir.path()))
            .await
            .expect_err("unknown alias must fail");
        server.abort();
        let msg = err.to_string();
        assert!(msg.contains("invalid agent_id"), "{msg}");
        assert!(msg.contains("x0x alias list"), "{msg}");
    }

    #[test]
    fn format_receipt_for_text_surfaces_pending_approval_plain_english() {
        let held_reason = serde_json::json!({
            "ok": true,
            "status": "failed",
            "error": "recipient_rejected",
            "reason": "queued_pending_approval"
        });
        assert_eq!(
            format_receipt_for_text(&held_reason, Some("Bob"))["status"],
            "waiting for Bob to approve"
        );
        assert_eq!(
            format_receipt_for_text(&held_reason, None)["status"],
            "waiting for the recipient to approve"
        );
        assert_eq!(
            held_reason["status"], "failed",
            "source JSON must stay unchanged"
        );

        let held_legacy = serde_json::json!({
            "ok": true,
            "status": "failed",
            "error": "queued_pending_approval"
        });
        assert_eq!(
            format_receipt_for_text(&held_legacy, Some("Bob"))["status"],
            "waiting for Bob to approve"
        );

        let hard_fail = serde_json::json!({
            "ok": true,
            "status": "failed",
            "error": "recipient_rejected",
            "reason": "reject_unverified_sender"
        });
        assert_eq!(
            format_receipt_for_text(&hard_fail, Some("Bob"))["status"],
            "failed"
        );
    }

    #[test]
    fn xx318_direct_request_text_displays_rfc3339_utc_time() {
        const VECTOR_MS: u64 = 1_798_645_440_123;
        const VECTOR_UTC: &str = "2026-12-30T15:44:00.123Z";

        let with_utc = serde_json::json!({
            "id": "req-318",
            "sender_agent_id": "aa".repeat(32),
            "payload_bytes": 5,
            "preview": "hello",
            "received_at_ms": VECTOR_MS,
            "received_at_utc": VECTOR_UTC,
        });
        let text = format_direct_request_text(&with_utc);
        assert!(
            text.contains(&format!("at={VECTOR_UTC}")),
            "expected UTC timestamp in text output: {text}"
        );

        // Falls back to formatting received_at_ms when received_at_utc is absent.
        let ms_only = serde_json::json!({
            "id": "req-318b",
            "sender_agent_id": "aa".repeat(32),
            "payload_bytes": 5,
            "received_at_ms": VECTOR_MS,
        });
        let fallback_text = format_direct_request_text(&ms_only);
        assert!(
            fallback_text.contains(&format!("at={VECTOR_UTC}")),
            "expected fallback UTC timestamp in text output: {fallback_text}"
        );

        // Out-of-range fallback omits at= rather than printing a 5-digit year.
        let out_of_range = serde_json::json!({
            "id": "req-318c",
            "sender_agent_id": "aa".repeat(32),
            "payload_bytes": 5,
            "received_at_ms": x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1,
        });
        let oor_text = format_direct_request_text(&out_of_range);
        assert!(
            !oor_text.contains(" at="),
            "out-of-range fallback must omit timestamp: {oor_text}"
        );

        // JSON mode preserves received_at_ms and received_at_utc unchanged.
        let json_out = format_direct_sse_frame(
            Some("direct.request"),
            &with_utc.to_string(),
            OutputFormat::Json,
        )
        .expect("json");
        let parsed: serde_json::Value = serde_json::from_str(&json_out).expect("valid json");
        assert_eq!(parsed["received_at_ms"], VECTOR_MS);
        assert_eq!(parsed["received_at_utc"], VECTOR_UTC);
    }
}
