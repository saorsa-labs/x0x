//! Direct messaging CLI commands.

use crate::cli::{print_value, DaemonClient, OutputFormat};
use anyhow::Result;
use base64::Engine;

/// `x0x direct connect` — POST /agents/connect
pub async fn connect(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({ "agent_id": agent_id });
    let resp = client.post("/agents/connect", &body).await?;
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

/// #2378: the stderr notice for a 202 that queued a send after its ACK
/// timed out. Text output only; `--format json` prints the body alone.
fn queued_after_timeout_notice(resp: &serde_json::Value) -> Option<String> {
    if resp["outcome"] != "queued" || resp["queued_after"] != "ack_timeout" {
        return None;
    }
    let logical_id = resp["logical_id"].as_str()?;
    let agent_id = resp["agent_id"].as_str()?;
    let until = resp["deliver_until_ms"]
        .as_u64()
        .map_or_else(String::new, |ms| format!(" until {ms} (unix ms)"));
    Some(format!(
        "QUEUED, not delivered: no ACK in the send window; the daemon keeps retrying{until}.\n  \
         receipt: x0x direct receipt {logical_id} {agent_id}"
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
/// `require_durable_app_ack` is sent explicitly rather than left to the
/// daemon default (ADR 0030 §4). The CLI is a product surface, so its own
/// default is durable; sending the field means an older CLI paired with a
/// newer daemon — or the reverse — never silently swaps receipt semantics.
///
/// `queue_on_ack_timeout_ms` (#2378, opt-in) turns an ACK timeout into a
/// 202 `outcome: "queued"`. That still exits 0, so a script must read
/// `outcome` (`queued` is not delivered); text output also says so on
/// stderr.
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
) -> Result<()> {
    client.ensure_running().await?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(message.as_bytes());
    let mut body = serde_json::json!({
        "agent_id": agent_id,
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
    let resp = if ack_timeout_ms.is_some() {
        client
            .post_with_timeout(
                "/direct/send",
                &body,
                x0x_client::direct_send_timeout_for(ack_timeout_ms),
            )
            .await?
    } else {
        client.post("/direct/send", &body).await?
    };
    print_value(client.format(), &resp);
    if matches!(client.format(), OutputFormat::Text) {
        if let Some(notice) = queued_after_timeout_notice(&resp) {
            eprintln!("{notice}");
        }
    }
    Ok(())
}

/// `x0x direct connections` — GET /direct/connections
pub async fn connections(client: &DaemonClient) -> Result<()> {
    client.run_get("/direct/connections").await
}

/// `x0x direct receipt` — GET /direct/receipts/{logical_id}?agent_id=...
///
/// #1109: reports what this daemon knows about a durable send made under
/// `logical_id` to `agent_id`: `delivered`, `delivered_late`, `pending` or
/// `unknown`. A logical id uses only `[a-z0-9-_.:]`, so it needs no escaping
/// in the path.
pub async fn receipt(client: &DaemonClient, logical_id: &str, agent_id: &str) -> Result<()> {
    let path = format!("/direct/receipts/{logical_id}");
    let resp = client.get_query(&path, &[("agent_id", agent_id)]).await?;
    print_value(client.format(), &resp);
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

/// `x0x direct events` — stream GET /direct/events
pub async fn events(
    client: &DaemonClient,
    backfill: Option<usize>,
    include_protocol: bool,
) -> Result<()> {
    client.ensure_running().await?;
    eprintln!("Streaming direct messages... (Ctrl+C to stop)");

    use futures::StreamExt;

    let mut query = Vec::new();
    if let Some(n) = backfill {
        query.push(format!("backfill={n}"));
    }
    if include_protocol {
        query.push("include_protocol=true".to_string());
    }
    let path = if query.is_empty() {
        "/direct/events".to_string()
    } else {
        format!("/direct/events?{}", query.join("&"))
    };
    let resp = client.get_stream(&path).await?;
    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        buffer.push_str(&String::from_utf8_lossy(&chunk));

        while let Some(pos) = buffer.find("\n\n") {
            let frame = buffer[..pos].to_string();
            buffer = buffer[pos + 2..].to_string();

            for line in frame.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    match client.format() {
                        OutputFormat::Json => println!("{data}"),
                        OutputFormat::Text => {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(data) {
                                print_value(OutputFormat::Text, &val);
                            } else {
                                println!("{data}");
                            }
                        }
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

/// `x0x direct requests accept` — POST /direct/requests/:id/accept
pub async fn requests_accept(
    client: &DaemonClient,
    id: &str,
    trust_sender: Option<bool>,
    accept_all_from_sender: bool,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({
        "accept_all_from_sender": accept_all_from_sender,
    });
    if let Some(trust) = trust_sender {
        body["trust_sender"] = serde_json::json!(trust);
    }
    let resp = client
        .post(&format!("/direct/requests/{id}/accept"), &body)
        .await?;
    print_value(client.format(), &resp);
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
    #[tokio::test]
    async fn connect_returns_mock_response() {
        let mock_resp = serde_json::json!({"outcome": "Connected"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = connect(&client, &"aa".repeat(32)).await;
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
            requests[1]["require_durable_app_ack"],
            serde_json::json!(false),
            "--no-durable-ack must reach the daemon, not be dropped"
        );
        assert!(
            requests[1].get("logical_id").is_none(),
            "an omitted logical_id must not be sent as null"
        );
        assert!(requests[1].get("deliver_until_ms").is_none());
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
    /// the message is queued, not delivered, and name the receipt command.
    #[test]
    fn queued_after_timeout_notice_says_queued_and_names_the_receipt() {
        let agent = "aa".repeat(32);
        let notice = queued_after_timeout_notice(&serde_json::json!({
            "ok": true,
            "outcome": "queued",
            "queued_after": "ack_timeout",
            "logical_id": "auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10",
            "agent_id": agent,
            "deliver_until_ms": 1_800_000_900_000u64,
        }))
        .unwrap();
        assert!(notice.starts_with("QUEUED, not delivered"), "{notice}");
        assert!(
            notice.contains(&format!(
                "x0x direct receipt auto:0b6c3e1e-8d43-4f43-9a51-0d2c9f6a7b10 {agent}"
            )),
            "{notice}"
        );
        for other in [
            serde_json::json!({"ok": true, "outcome": "queued", "logical_id": "a", "agent_id": agent}),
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
    async fn events_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = events(&client, None, false).await;
        assert!(result.is_ok(), "events should succeed: {:?}", result);
    }
}
