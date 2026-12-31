//! WebSocket CLI commands.

use crate::cli::{print_value, DaemonClient};
use anyhow::Result;

/// `x0x ws` — GET /ws (diagnostic: prints the WebSocket URL).
///
/// The WebSocket protocol is `ws://<host>/ws` with the API token in the
/// `Authorization: Bearer <token>` header or `?token=<token>` query parameter.
pub async fn general(client: &DaemonClient) -> Result<()> {
    client.ensure_running().await?;
    let base = client.base_url();
    let ws_base = base
        .strip_prefix("http://")
        .map(|rest| format!("ws://{rest}"))
        .or_else(|| {
            base.strip_prefix("https://")
                .map(|rest| format!("wss://{rest}"))
        })
        .unwrap_or_else(|| base.to_string());
    let url = format!("{ws_base}/ws");
    match client.format() {
        crate::cli::OutputFormat::Json => {
            print_value(
                client.format(),
                &serde_json::json!({ "ok": true, "url": url, "protocol": "ws" }),
            );
        }
        crate::cli::OutputFormat::Text => {
            println!("WebSocket URL: {url}");
            println!("Authorization: Bearer <api-token>");
        }
    }
    Ok(())
}

/// `x0x ws sessions` — GET /ws/sessions
pub async fn sessions(client: &DaemonClient) -> Result<()> {
    client.run_get("/ws/sessions").await
}

/// `x0x ws direct` — GET /ws/direct (diagnostic: prints the WebSocket URL).
///
/// The WebSocket protocol is `ws://<host>/ws/direct` with the API token
/// in the `Authorization: Bearer <token>` header or `?token=<token>`
/// query parameter. This command prints the concrete URL a client
/// should open — there is no stdout HTTP response body to render.
pub async fn direct(
    client: &DaemonClient,
    backfill: Option<usize>,
    include_protocol: bool,
    include_typing: bool,
) -> Result<()> {
    client.ensure_running().await?;
    let base = client.base_url();
    let ws_base = base
        .strip_prefix("http://")
        .map(|rest| format!("ws://{rest}"))
        .or_else(|| {
            base.strip_prefix("https://")
                .map(|rest| format!("wss://{rest}"))
        })
        .unwrap_or_else(|| base.to_string());
    let mut query = Vec::new();
    if let Some(n) = backfill {
        query.push(format!("backfill={n}"));
    }
    if include_protocol {
        query.push("include_protocol=true".to_string());
    }
    if include_typing {
        query.push("include_typing=true".to_string());
    }
    let url = if query.is_empty() {
        format!("{ws_base}/ws/direct")
    } else {
        format!("{ws_base}/ws/direct?{}", query.join("&"))
    };
    match client.format() {
        crate::cli::OutputFormat::Json => {
            print_value(
                client.format(),
                &serde_json::json!({ "ok": true, "url": url, "protocol": "ws" }),
            );
        }
        crate::cli::OutputFormat::Text => {
            println!("WebSocket URL: {url}");
            println!("Authorization: Bearer <api-token>");
        }
    }
    Ok(())
}

/// `x0x ws webrtc <PEER> [--type data]` — prints the `GET /ws/webrtc` URL.
///
/// Opens no socket and never prints the API token. Does not validate `<PEER>`;
/// the daemon rejects an invalid ID with `400`.
pub async fn webrtc(client: &DaemonClient, peer: &str, media_type: &str) -> Result<()> {
    client.ensure_running().await?;
    let url = webrtc_url(client.base_url(), peer, media_type);
    match client.format() {
        crate::cli::OutputFormat::Json => {
            print_value(client.format(), &webrtc_json_output(&url));
        }
        crate::cli::OutputFormat::Text => {
            print!("{}", webrtc_text_output(&url));
        }
    }
    Ok(())
}

fn webrtc_url(base: &str, peer: &str, media_type: &str) -> String {
    let ws_base = base
        .strip_prefix("http://")
        .map(|rest| format!("ws://{rest}"))
        .or_else(|| {
            base.strip_prefix("https://")
                .map(|rest| format!("wss://{rest}"))
        })
        .unwrap_or_else(|| base.to_string());
    format!("{ws_base}/ws/webrtc?peer={peer}&type={media_type}")
}

fn webrtc_text_output(url: &str) -> String {
    format!("WebSocket URL: {url}\nAuthorization: Bearer <api-token>\n")
}

fn webrtc_json_output(url: &str) -> serde_json::Value {
    serde_json::json!({ "ok": true, "url": url, "protocol": "ws" })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::cli::DaemonClient;

    use crate::cli::commands::test_support::start_mock_server;
    #[tokio::test]
    async fn sessions_returns_mock_response() {
        let mock_resp = serde_json::json!({"sessions": [{"id": "session-1"}]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = sessions(&client).await;
        assert!(result.is_ok(), "sessions should succeed: {:?}", result);
    }

    #[test]
    fn webrtc_url_formats_ws_and_wss() {
        let peer = "aa".repeat(32);
        let ws = webrtc_url("http://127.0.0.1:12700", &peer, "data");
        assert_eq!(
            ws,
            format!("ws://127.0.0.1:12700/ws/webrtc?peer={peer}&type=data")
        );
        assert_eq!(
            webrtc_text_output(&ws),
            format!("WebSocket URL: {ws}\nAuthorization: Bearer <api-token>\n")
        );
        assert_eq!(
            webrtc_json_output(&ws),
            serde_json::json!({ "ok": true, "url": ws, "protocol": "ws" })
        );

        let wss = webrtc_url("https://127.0.0.1:12700", &peer, "data");
        assert_eq!(
            wss,
            format!("wss://127.0.0.1:12700/ws/webrtc?peer={peer}&type=data")
        );
    }

    #[tokio::test]
    async fn webrtc_command_prints_url_in_text_and_json_modes() {
        let (url, _shutdown) = start_mock_server(serde_json::json!({"ok": true})).await;
        let peer = "bb".repeat(32);
        for fmt in [
            crate::cli::OutputFormat::Text,
            crate::cli::OutputFormat::Json,
        ] {
            let client = DaemonClient::new(None, Some(&url), fmt).unwrap();
            webrtc(&client, &peer, "data")
                .await
                .expect("webrtc URL printer succeeds");
        }
    }
}
