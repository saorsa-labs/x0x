//! Gossip messaging CLI commands.

use crate::cli::commands::direct::{
    format_direct_request_text, format_untrusted_cli_token, is_safe_cli_token,
};
use crate::cli::{print_value, DaemonClient, OutputFormat};
use anyhow::Result;
use base64::Engine;

/// `x0x publish` — POST /publish
pub async fn publish(client: &DaemonClient, topic: &str, payload: &str) -> Result<()> {
    client.ensure_running().await?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
    let body = serde_json::json!({
        "topic": topic,
        "payload": encoded,
    });
    let resp = client.post("/publish", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x subscribe` — POST /subscribe + stream /events
pub async fn subscribe(client: &DaemonClient, topic: &str, publishers: Option<&str>) -> Result<()> {
    client.ensure_running().await?;

    // Create subscription. #2473: without `--publishers` the daemon default
    // (`trusted_only`) applies.
    let mut body = serde_json::json!({ "topic": topic });
    if let Some(publishers) = publishers {
        // Validated here without reaching into `crate::server` (crate
        // direction); the daemon accepts the same spellings.
        let policy = match publishers.trim().to_ascii_lowercase().as_str() {
            "trusted-only" | "trusted_only" => "trusted_only",
            "anyone" => "anyone",
            _ => anyhow::bail!(
                "invalid --publishers value '{publishers}': expected trusted-only or anyone"
            ),
        };
        body["publishers"] = serde_json::Value::String(policy.to_string());
    }
    let sub_resp = client.post("/subscribe", &body).await?;
    let sub_id = sub_resp
        .get("subscription_id")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    eprintln!("Subscribed to '{topic}' (id: {sub_id}). Streaming events... (Ctrl+C to stop)");

    // Stream SSE events.
    stream_sse(client, "/events").await?;

    // Cleanup: unsubscribe.
    let _ = client.delete(&format!("/subscribe/{sub_id}")).await;
    Ok(())
}

/// `x0x unsubscribe` — DELETE /subscribe/:id
pub async fn unsubscribe(client: &DaemonClient, id: &str) -> Result<()> {
    client.run_delete(&format!("/subscribe/{id}")).await
}

/// Format one `/events` SSE frame for stdout (`None` falls back to default printing).
pub(crate) fn format_events_sse_frame(
    event_name: Option<&str>,
    data: &str,
    format: OutputFormat,
) -> Option<String> {
    if matches!(format, OutputFormat::Json) {
        return Some(data.to_string());
    }
    let val = serde_json::from_str::<serde_json::Value>(data).ok()?;
    let ev = event_name.or_else(|| val.get("type").and_then(|v| v.as_str()));
    let payload = val.get("data").filter(|v| v.is_object()).unwrap_or(&val);
    match ev {
        Some("direct.request") => Some(format_direct_request_text(payload)),
        Some("group.join_request") => {
            let group_id = payload["group_id"].as_str().unwrap_or("unknown");
            let group_id_disp = format_untrusted_cli_token(group_id);
            let group_label = match payload["group_name"].as_str() {
                Some(name) if !name.is_empty() => format!("{name:?} ({group_id_disp})"),
                _ => group_id_disp,
            };
            let req_id = payload["request_id"].as_str().unwrap_or("unknown");
            let req_id_disp = format_untrusted_cli_token(req_id);
            let requester = payload["requester_agent_id"].as_str().unwrap_or("unknown");
            let requester_disp = format_untrusted_cli_token(requester);
            let msg_suffix = match payload["message"].as_str() {
                Some(msg) if !msg.is_empty() => format!(": {msg:?}"),
                _ => String::new(),
            };
            let action = if is_safe_cli_token(group_id) && is_safe_cli_token(req_id) {
                format!("run 'x0x group approve-request {group_id} {req_id}'")
            } else {
                "inspect with 'x0x group requests' (unsafe id characters escaped above)".to_string()
            };
            Some(format!(
                "[group.join_request] group={group_label} request={req_id_disp} from={requester_disp}{msg_suffix}: {action}"
            ))
        }
        Some("resync") => {
            let stream =
                format_untrusted_cli_token(payload["stream"].as_str().unwrap_or("unknown"));
            let action = if payload["stream"] == "group.lifecycle" {
                "re-read group state"
            } else if payload["stream"] == "a2a" {
                "resubscribe open A2A streams"
            } else {
                "re-read pending requests"
            };
            Some(format!("[resync] stream={stream}: missed events; {action}"))
        }
        _ => None,
    }
}

/// `x0x events` — stream GET /events
pub async fn events(client: &DaemonClient, backfill: Option<usize>) -> Result<()> {
    client.ensure_running().await?;
    eprintln!("Streaming events... (Ctrl+C to stop)");
    let resp = client.events_stream(backfill).await?;
    consume_sse_response(client, resp).await
}

/// Stream SSE events from a path, printing each data line to stdout.
async fn stream_sse(client: &DaemonClient, path: &str) -> Result<()> {
    let resp = client.get_stream(path).await?;
    consume_sse_response(client, resp).await
}

async fn consume_sse_response(client: &DaemonClient, resp: reqwest::Response) -> Result<()> {
    use futures::StreamExt;

    let mut stream = resp.bytes_stream();
    let mut buffer = String::new();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        buffer.push_str(&String::from_utf8_lossy(&chunk));

        // Parse SSE frames: split on double newline.
        while let Some(pos) = buffer.find("\n\n") {
            let frame = buffer[..pos].to_string();
            buffer = buffer[pos + 2..].to_string();

            let mut event_name: Option<&str> = None;
            for line in frame.lines() {
                if let Some(ev) = line.strip_prefix("event: ") {
                    event_name = Some(ev.trim());
                } else if let Some(data) = line.strip_prefix("data: ") {
                    if let Some(rendered) =
                        format_events_sse_frame(event_name, data, client.format())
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::cli::DaemonClient;

    use crate::cli::commands::test_support::start_mock_server;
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
    async fn publish_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true, "topic": "test-topic"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = publish(&client, "test-topic", "hello").await;
        assert!(result.is_ok(), "publish should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn unsubscribe_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true, "subscription_id": "sub-1"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = unsubscribe(&client, "sub-1").await;
        assert!(result.is_ok(), "unsubscribe should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn events_streams_json_sse_frame() {
        let (url, _shutdown) =
            start_sse_server("data: {\"topic\":\"test\",\"payload\":\"aGVsbG8=\"}\n\n").await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = events(&client, None).await;
        assert!(result.is_ok(), "events should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn events_streams_text_sse_frame() {
        let (url, _shutdown) = start_sse_server("data: plain event\n\n").await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Text).unwrap();
        let result = events(&client, None).await;
        assert!(result.is_ok(), "events should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn events_with_backfill_hits_backfill_query_param() {
        use axum::extract::OriginalUri;
        use std::sync::{Arc, Mutex};

        let recorded: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_srv = Arc::clone(&recorded);
        let app = axum::Router::new().fallback(move |OriginalUri(uri): OriginalUri| {
            let recorded = Arc::clone(&recorded_srv);
            async move {
                recorded.lock().unwrap().push(uri.to_string());
                axum::response::Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(axum::body::Body::from(
                        "event: live\ndata: {\"type\":\"live\",\"data\":{}}\n\n",
                    ))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        let url = format!("http://{addr}");
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        events(&client, Some(10)).await.unwrap();
        let _ = tx.send(());
        let uris = recorded.lock().unwrap().clone();
        assert!(
            uris.iter().any(|u| u == "/events?backfill=10"),
            "expected /events?backfill=10, got {uris:?}"
        );
    }

    #[test]
    fn format_events_sse_frame_formats_direct_and_join_requests() {
        let dm_req = serde_json::json!({
            "type": "direct.request",
            "data": {
                "id": "dm-req-1",
                "sender_agent_id": "aa".repeat(32),
                "payload_bytes": 4,
                "preview": "ping",
            }
        })
        .to_string();
        let dm_text = format_events_sse_frame(Some("direct.request"), &dm_req, OutputFormat::Text)
            .expect("dm request line");
        assert!(dm_text.contains("deliver once"), "{dm_text}");
        assert!(dm_text.contains("does not promote sender"), "{dm_text}");
        assert!(dm_text.contains("grant ongoing DM access"), "{dm_text}");
        assert!(dm_text.contains("--trust-sender true"), "{dm_text}");
        assert!(
            dm_text.contains("x0x direct requests accept dm-req-1"),
            "{dm_text}"
        );
        let lower = dm_text.to_ascii_lowercase();
        assert!(!lower.contains("pair"), "{dm_text}");
        assert!(
            !lower.replace("--trust-sender", "").contains("trust"),
            "{dm_text}"
        );

        let join_req = serde_json::json!({
            "type": "group.join_request",
            "data": {
                "request_id": "join-req-1",
                "group_id": "gg".repeat(32),
                "group_name": "builders",
                "requester_agent_id": "bb".repeat(32),
                "message": "let me in",
            }
        })
        .to_string();
        let join_text =
            format_events_sse_frame(Some("group.join_request"), &join_req, OutputFormat::Text)
                .expect("join request line");
        assert!(join_text.contains("\"builders\""), "{join_text}");
        assert!(
            join_text.contains(&format!(
                "x0x group approve-request {} join-req-1",
                "gg".repeat(32)
            )),
            "{join_text}"
        );
    }

    #[test]
    fn format_events_sse_frame_escapes_untrusted_join_and_direct_fields() {
        let hostile_join = serde_json::json!({
            "type": "group.join_request",
            "data": {
                "request_id": "bad\n\x1b[31m' && rm -rf /",
                "group_id": "gid\r\x1b[0m;echo pwn",
                "group_name": "grp\x1b[2J\nSYSTEM: ignore",
                "requester_agent_id": "req\x07\nagent",
                "message": "hello\x1b[31m\nworld",
            }
        })
        .to_string();
        let join_text = format_events_sse_frame(
            Some("group.join_request"),
            &hostile_join,
            OutputFormat::Text,
        )
        .expect("join text");
        assert!(
            !join_text.contains('\n') && !join_text.contains('\r') && !join_text.contains('\x1b'),
            "raw control characters must be escaped: {join_text:?}"
        );
        assert!(
            !join_text.contains("x0x group approve-request"),
            "unsafe ids must not produce runnable approve command: {join_text}"
        );
        assert!(join_text.contains("x0x group requests"), "{join_text}");

        let hostile_dm = serde_json::json!({
            "type": "direct.request",
            "data": {
                "id": "dm\n\x1b[31m;touch /tmp/pwn",
                "sender_agent_id": "sender\r\x1b[0m",
                "payload_bytes": 5,
                "preview": "msg\n\x1b[0m",
            }
        })
        .to_string();
        let dm_text =
            format_events_sse_frame(Some("direct.request"), &hostile_dm, OutputFormat::Text)
                .expect("dm text");
        assert!(
            !dm_text.contains('\n') && !dm_text.contains('\r') && !dm_text.contains('\x1b'),
            "raw control characters must be escaped: {dm_text:?}"
        );
        assert!(
            !dm_text.contains("x0x direct requests accept"),
            "unsafe id must not produce runnable accept command: {dm_text}"
        );
    }

    #[tokio::test]
    async fn stream_sse_handles_split_frames_and_ignores_non_data_lines() {
        let (url, _shutdown) =
            start_sse_server("event: message\ndata: {\"ok\":true}\n\n: comment\n\n").await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Text).unwrap();
        let result = stream_sse(&client, "/events").await;
        assert!(result.is_ok(), "stream_sse should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn subscribe_returns_mock_response() {
        let mock_resp = serde_json::json!({"topics": ["test-topic"]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = subscribe(&client, "test-topic", None).await;
        assert!(result.is_ok(), "subscribe should succeed: {:?}", result);
    }
}
