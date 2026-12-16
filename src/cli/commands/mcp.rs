//! Bundled stdio JSON-RPC 2.0 MCP server (`x0x mcp --as <label>`).
//!
//! Runs strictly under the harness's own rider token + local sub-agent
//! keypair — it never reads the owner's `api-token` and transparently rotates
//! expiring rider tokens via `POST /rider/refresh`.

use anyhow::Result;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::cli::commands::harness::{send_as, RiderClient};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Static JSON Schema tool descriptors exposed by `x0x mcp`.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "x0x_who",
            "description": "Show this harness's rider identity and enrolled peer harnesses.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "x0x_send",
            "description": "Send a message to a peer harness label, sub_agent_id, or 'all' in a granted group.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Recipient harness label, 'all', or 64-hex sub_agent_id" },
                    "message": { "type": "string", "description": "UTF-8 message text" },
                    "group_id": { "type": "string", "description": "Optional granted group id (defaults to primary harness group)" }
                },
                "required": ["target", "message"],
                "additionalProperties": false
            }
        },
        {
            "name": "x0x_dm_send",
            "description": "Send an attributed rider direct message to a target harness on a daemon.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "daemon_agent_id": { "type": "string", "description": "Destination daemon agent id (64-hex)" },
                    "target_sub_agent_id": { "type": "string", "description": "Destination rider sub_agent_id (64-hex)" },
                    "message": { "type": "string", "description": "UTF-8 message text" }
                },
                "required": ["daemon_agent_id", "target_sub_agent_id", "message"],
                "additionalProperties": false
            }
        },
        {
            "name": "x0x_inbox",
            "description": "Read unread messages from this harness's scoped rider inbox.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "peek": { "type": "boolean", "description": "When true, do not advance the durable inbox cursor" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "x0x_ack",
            "description": "Acknowledge processed inbox messages by high-water row id or message ids.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "up_to_id": { "type": "integer", "minimum": 0 },
                    "msg_ids": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "x0x_veto",
            "description": "Record an advisory anomaly veto pausing auto-refresh for a peer rider token family.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_sub_agent_id": { "type": "string" },
                    "family_id": { "type": "integer", "minimum": 1 },
                    "reason": { "type": "string", "enum": ["anomalous_behavior", "unexpected_scope", "loop_detected", "other"] }
                },
                "required": ["target_sub_agent_id", "family_id", "reason"],
                "additionalProperties": false
            }
        }
    ])
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn err_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_text_result(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

/// Dispatch one JSON-RPC 2.0 request using a rider-only client.
pub async fn handle_rpc(rc: &mut RiderClient, req: &Value) -> Option<Value> {
    let method = req["method"].as_str()?;
    // JSON-RPC notifications (no id) require no response.
    let id = req.get("id").cloned()?;

    match method {
        "initialize" => Some(ok_response(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "x0x-mcp",
                    "version": crate::VERSION,
                }
            }),
        )),
        "ping" => Some(ok_response(id, json!({}))),
        "tools/list" => Some(ok_response(id, json!({ "tools": tool_definitions() }))),
        "tools/call" => {
            let name = req["params"]["name"].as_str().unwrap_or("");
            let args = req["params"].get("arguments").cloned().unwrap_or(json!({}));
            let res = dispatch_tool(rc, name, &args).await;
            match res {
                Ok(val) => Some(ok_response(
                    id,
                    tool_text_result(
                        serde_json::to_string_pretty(&val).unwrap_or_default(),
                        false,
                    ),
                )),
                Err(e) => Some(ok_response(id, tool_text_result(e.to_string(), true))),
            }
        }
        other => Some(err_response(
            id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

async fn dispatch_tool(rc: &mut RiderClient, name: &str, args: &Value) -> Result<Value> {
    match name {
        "x0x_who" => {
            let directory = rc
                .get_json("/rider/directory")
                .await
                .ok()
                .and_then(|v| v["harnesses"].as_array().cloned())
                .unwrap_or_default();
            Ok(json!({
                "label": rc.state.label,
                "sub_agent_id": rc.state.sub_agent_id,
                "daemon_agent_id": rc.state.daemon_agent_id,
                "group_id": rc.state.group_id,
                "token_id": rc.state.token_id,
                "family_id": rc.state.family_id,
                "scopes": rc.state.scopes,
                "expires_at_unix": rc.state.expires_at_unix,
                "directory": directory,
            }))
        }
        "x0x_send" => {
            let target = args["target"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing target"))?;
            let message = args["message"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing message"))?;
            let sent = send_as(rc, args["group_id"].as_str(), false, target, message).await?;
            let mut result = sent.response;
            if !sent.warnings.is_empty() || !sent.notes.is_empty() {
                if !result.is_object() {
                    result = json!({ "response": result });
                }
                if let Some(obj) = result.as_object_mut() {
                    if !sent.warnings.is_empty() {
                        obj.insert("warnings".to_string(), json!(sent.warnings));
                    }
                    if !sent.notes.is_empty() {
                        obj.insert("notes".to_string(), json!(sent.notes));
                    }
                }
            }
            Ok(result)
        }
        "x0x_dm_send" => {
            let daemon_agent_id = args["daemon_agent_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing daemon_agent_id"))?;
            let target_sub_agent_id = args["target_sub_agent_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing target_sub_agent_id"))?;
            let body = args["message"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing message"))?;
            rc.post_json(
                "/rider/dm/send",
                &json!({
                    "daemon_agent_id": daemon_agent_id,
                    "target_sub_agent_id": target_sub_agent_id,
                    "body": body,
                }),
            )
            .await
        }
        "x0x_inbox" => {
            let peek = args["peek"].as_bool().unwrap_or(false);
            let limit = args["limit"].as_u64().unwrap_or(50).clamp(1, 200);
            let mut resp = rc.get_json(&format!("/rider/inbox?limit={limit}")).await?;
            if let Some(items) = resp["items"].as_array_mut() {
                let mut max_id = 0u64;
                for it in items.iter_mut() {
                    if let Some(id) = it["id"].as_u64() {
                        max_id = max_id.max(id);
                    }
                    if let Some(b64) = it["body_b64"].as_str() {
                        if let Ok(bytes) = BASE64.decode(b64) {
                            if let Ok(text) = String::from_utf8(bytes) {
                                if let Some(obj) = it.as_object_mut() {
                                    obj.insert("body".to_string(), json!(text));
                                }
                            }
                        }
                    }
                }
                if !peek && max_id > 0 {
                    let _ = rc
                        .post_json("/rider/inbox/ack", &json!({ "up_to_id": max_id }))
                        .await;
                }
            }
            Ok(resp)
        }
        "x0x_ack" => {
            rc.post_json(
                "/rider/inbox/ack",
                &json!({
                    "up_to_id": args.get("up_to_id").and_then(Value::as_u64),
                    "msg_ids": args.get("msg_ids").cloned().unwrap_or_else(|| json!([])),
                }),
            )
            .await
        }
        "x0x_veto" => {
            let target = args["target_sub_agent_id"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing target_sub_agent_id"))?;
            let family_id = args["family_id"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("missing family_id"))?;
            let reason = args["reason"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing reason"))?;
            rc.post_json(
                "/rider/veto",
                &json!({
                    "target_sub_agent_id": target,
                    "family_id": family_id,
                    "reason": reason,
                }),
            )
            .await
        }
        other => anyhow::bail!("unknown MCP tool: {other}"),
    }
}

/// Run the stdio JSON-RPC 2.0 MCP server loop until EOF.
pub async fn run_stdio(
    instance: Option<&str>,
    api_override: Option<&str>,
    label: &str,
) -> Result<()> {
    let mut rc = RiderClient::open(instance, api_override, label)?;
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_rpc(&mut rc, &req).await,
            Err(e) => Some(err_response(
                Value::Null,
                -32700,
                &format!("parse error: {e}"),
            )),
        };
        if let Some(resp) = response {
            let mut encoded = serde_json::to_string(&resp)?;
            encoded.push('\n');
            stdout.write_all(encoded.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn tool_definitions_expose_core_rider_tools() {
        let defs = tool_definitions();
        let arr = defs.as_array().unwrap();
        let names: Vec<&str> = arr.iter().filter_map(|t| t["name"].as_str()).collect();
        for expected in [
            "x0x_who",
            "x0x_send",
            "x0x_dm_send",
            "x0x_inbox",
            "x0x_ack",
            "x0x_veto",
        ] {
            assert!(names.contains(&expected), "missing MCP tool {expected}");
        }
    }

    #[tokio::test]
    async fn x0x_send_includes_warnings_and_notes_when_non_empty() {
        use x0x_client::rider::{save_local_state, save_rider_token, HarnessLocalState};

        let dir = tempfile::tempdir().unwrap();
        let state = HarnessLocalState {
            label: "claude".to_string(),
            sub_agent_id: "aa".repeat(32),
            daemon_agent_id: "00".repeat(32),
            group_id: "g1".to_string(),
            token_id: 1,
            family_id: 1,
            refresh_seq: 0,
            expires_at_unix: u64::MAX / 2,
            max_refresh_until: None,
            groups: vec!["g1".to_string()],
            scopes: vec!["inbox:read".to_string()],
            bin: "claude".to_string(),
            bin_path: None,
            cwd: None,
        };
        save_local_state(dir.path(), &state).unwrap();
        save_rider_token(dir.path(), "claude", "tok").unwrap();

        let directory_body = json!({
            "ok": true,
            "harnesses": [
                { "label": "gemini", "sub_agent_id": "bb".repeat(32), "group_id": "g1", "local": true },
                { "label": "gemini", "qualified_label": "gemini@remote", "sub_agent_id": "cc".repeat(32), "group_id": "g2", "local": false }
            ]
        });

        let app = axum::Router::new()
            .route(
                "/rider/directory",
                axum::routing::get(move || {
                    let body = directory_body.clone();
                    async move { axum::Json(body) }
                }),
            )
            .route(
                "/groups/:gid/send",
                axum::routing::post(
                    move |axum::extract::Path(gid): axum::extract::Path<String>| async move {
                        axum::Json(json!({ "ok": true, "msg_id": format!("msg-{gid}") }))
                    },
                ),
            );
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

        let mut rc =
            RiderClient::open_in(dir.path().to_path_buf(), format!("http://{addr}"), "claude")
                .unwrap();

        let call_send = |id: u64, target: &str| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "x0x_send",
                    "arguments": { "target": target, "message": "hi" }
                }
            })
        };

        // 1. Reachable target -> no warnings or notes keys.
        let resp_ok = handle_rpc(&mut rc, &call_send(1, "bb".repeat(32).as_str()))
            .await
            .unwrap();
        assert_eq!(resp_ok["result"]["isError"], json!(false));
        let payload_ok: Value =
            serde_json::from_str(resp_ok["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(payload_ok["ok"], json!(true));
        assert!(payload_ok.get("warnings").is_none(), "{payload_ok}");
        assert!(payload_ok.get("notes").is_none(), "{payload_ok}");

        // 2. Partial reachability -> includes non-empty warnings array, omits notes.
        let resp_warn = handle_rpc(&mut rc, &call_send(2, "gemini")).await.unwrap();
        assert_eq!(resp_warn["result"]["isError"], json!(false));
        let payload_warn: Value =
            serde_json::from_str(resp_warn["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let warnings = payload_warn["warnings"].as_array().unwrap();
        assert!(!warnings.is_empty(), "{payload_warn}");
        assert!(
            warnings[0].as_str().unwrap().contains("gemini@remote"),
            "{payload_warn}"
        );
        assert!(payload_warn.get("notes").is_none(), "{payload_warn}");

        // 3. Unknown 64-hex target -> includes non-empty notes array, omits warnings.
        let resp_note = handle_rpc(&mut rc, &call_send(3, &"ee".repeat(32)))
            .await
            .unwrap();
        assert_eq!(resp_note["result"]["isError"], json!(false));
        let payload_note: Value =
            serde_json::from_str(resp_note["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let notes = payload_note["notes"].as_array().unwrap();
        assert!(!notes.is_empty(), "{payload_note}");
        assert!(
            notes[0].as_str().unwrap().contains("unknown"),
            "{payload_note}"
        );
        assert!(payload_note.get("warnings").is_none(), "{payload_note}");

        let _ = tx.send(());
    }
}
