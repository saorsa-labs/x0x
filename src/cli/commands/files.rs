//! File transfer CLI commands (Milestone 2).

use crate::cli::{print_value, DaemonClient};
use anyhow::Result;
use sha2::Digest;
use std::path::Path;

/// `x0x send-file` — POST /files/send
pub async fn send_file(client: &DaemonClient, agent_id: &str, path: &Path) -> Result<()> {
    send_file_with_alias_dir(client, agent_id, path, client.instance_dir()).await
}

/// Variant of [`send_file`] that resolves non-64-hex targets against `alias_dir/aliases.json`.
pub async fn send_file_with_alias_dir(
    client: &DaemonClient,
    agent_id: &str,
    path: &Path,
    alias_dir: Option<&Path>,
) -> Result<()> {
    client.ensure_running().await?;

    if !path.exists() {
        anyhow::bail!("File not found: {}", path.display());
    }

    let (resolved_agent_id, resolved_from_alias) =
        crate::cli::commands::alias::resolve_agent_target_in(alias_dir, agent_id)?;

    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unnamed".to_string());

    let metadata = std::fs::metadata(path)?;
    let size = metadata.len();

    // Compute SHA-256.
    let contents = std::fs::read(path)?;
    let hash = sha2::Digest::finalize(sha2::Sha256::new_with_prefix(&contents));
    let sha256 = hex::encode(hash);

    let canonical = path.canonicalize()?;
    let body = serde_json::json!({
        "agent_id": resolved_agent_id,
        "filename": filename,
        "size": size,
        "sha256": sha256,
        "path": canonical.to_string_lossy(),
    });

    let resp = match client.post("/files/send", &body).await {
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
    print_value(client.format(), &resp);
    Ok(())
}

pub(crate) fn format_pending_transfer_line(t: &serde_json::Value) -> String {
    let id = t.get("transfer_id").and_then(|v| v.as_str()).unwrap_or("?");
    let name = t.get("filename").and_then(|v| v.as_str()).unwrap_or("?");
    let size = t.get("total_size").and_then(|v| v.as_u64()).unwrap_or(0);
    let received_utc = t
        .get("started_at_utc")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            t.get("started_at_unix_ms")
                .and_then(|v| v.as_u64())
                .and_then(x0x_api::timestamp::try_format_utc_rfc3339_ms)
        });
    match received_utc {
        Some(utc) => format!("  {id}  {name}  ({size} bytes)  received {utc}"),
        None => format!("  {id}  {name}  ({size} bytes)"),
    }
}

/// `x0x receive-file` — watch for incoming transfers and list pending ones.
pub async fn receive_file(
    client: &DaemonClient,
    _accept_from: Option<&str>,
    _output_dir: Option<&Path>,
) -> Result<()> {
    client.ensure_running().await?;
    // Show pending incoming transfers.
    let resp = client.get("/files/transfers").await?;
    let transfers = resp
        .get("transfers")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let pending: Vec<_> = transfers
        .iter()
        .filter(|t| {
            t.get("direction")
                .and_then(|v| v.as_str())
                .is_some_and(|d| d == "Receiving")
                && t.get("status")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s == "Pending")
        })
        .collect();

    if pending.is_empty() {
        println!("No pending incoming transfers.");
    } else {
        println!("{} pending incoming transfer(s):", pending.len());
        for t in &pending {
            println!("{}", format_pending_transfer_line(t));
        }
        println!("\nAccept with: x0x accept-file <transfer_id>");
        println!("Reject with: x0x reject-file <transfer_id> [--reason <text>]");
    }
    Ok(())
}

/// `x0x transfers` — GET /files/transfers
pub async fn transfers(client: &DaemonClient) -> Result<()> {
    client.run_get("/files/transfers").await
}

/// `x0x transfer-status` — GET /files/transfers/:id
pub async fn transfer_status(client: &DaemonClient, transfer_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .get(&format!("/files/transfers/{transfer_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x delete-transfer` — DELETE /files/transfers/:id
pub async fn delete_transfer(
    client: &DaemonClient,
    transfer_id: &str,
    delete_file: bool,
) -> Result<()> {
    client.ensure_running().await?;
    let path = if delete_file {
        format!("/files/transfers/{transfer_id}?delete_file=true")
    } else {
        format!("/files/transfers/{transfer_id}")
    };
    let resp = client.delete(&path).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x accept-file` — POST /files/accept/:id
pub async fn accept_file(client: &DaemonClient, transfer_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/files/accept/{transfer_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x reject-file` — POST /files/reject/:id
pub async fn reject_file(
    client: &DaemonClient,
    transfer_id: &str,
    reason: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({
        "reason": reason.unwrap_or("rejected by user"),
    });
    let resp = client
        .post(&format!("/files/reject/{transfer_id}"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x file-requests list` — GET /files/requests
pub async fn file_requests_list(client: &DaemonClient) -> Result<()> {
    client.run_get("/files/requests").await
}

/// `x0x file-requests accept` — POST /files/requests/:id/accept
pub async fn file_requests_accept(client: &DaemonClient, transfer_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/files/requests/{transfer_id}/accept"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x file-requests decline` — DELETE /files/requests/:id
pub async fn file_requests_decline(client: &DaemonClient, transfer_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .delete(&format!("/files/requests/{transfer_id}"))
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
    async fn send_file_posts_metadata_for_existing_file() {
        let mock_resp = serde_json::json!({"transfer_id": "tx-1", "status": "queued"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("hello.txt");
        std::fs::write(&file_path, b"hello world").unwrap();

        let result = send_file(&client, &"aa".repeat(32), &file_path).await;
        assert!(result.is_ok(), "send_file should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn send_file_rejects_missing_file() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.bin");

        let result = send_file(&client, &"aa".repeat(32), &missing).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("File not found"));
    }

    #[tokio::test]
    async fn receive_file_handles_no_pending_transfers() {
        let mock_resp = serde_json::json!({"transfers": []});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let result = receive_file(&client, None, None).await;
        assert!(result.is_ok(), "receive_file should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn receive_file_filters_pending_incoming_transfers() {
        let mock_resp = serde_json::json!({
            "transfers": [
                {"transfer_id": "recv-1", "filename": "in.txt", "total_size": 42, "direction": "Receiving", "status": "Pending"},
                {"transfer_id": "send-1", "filename": "out.txt", "total_size": 7, "direction": "Sending", "status": "Pending"},
                {"transfer_id": "done-1", "filename": "done.txt", "total_size": 9, "direction": "Receiving", "status": "Completed"}
            ]
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let result = receive_file(&client, Some(&"aa".repeat(32)), Some(Path::new("/tmp"))).await;
        assert!(result.is_ok(), "receive_file should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn transfers_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = transfers(&client).await;
        assert!(result.is_ok(), "transfers should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn transfer_status_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = transfer_status(&client, "transfer-123").await;
        assert!(
            result.is_ok(),
            "transfer_status should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn delete_transfer_sends_expected_delete_paths() {
        let captured: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let cap_clone = std::sync::Arc::clone(&captured);
        let app = axum::Router::new()
            .route(
                "/health",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({"ok": true, "status": "ok"}))
                }),
            )
            .route(
                "/files/transfers/:id",
                axum::routing::delete(move |uri: axum::http::Uri| {
                    let cap = std::sync::Arc::clone(&cap_clone);
                    async move {
                        cap.lock().unwrap().push(uri.to_string());
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "transfer_id": "transfer-123",
                            "file_deleted": uri.query() == Some("delete_file=true"),
                        }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        delete_transfer(&client, "transfer-123", false)
            .await
            .expect("delete_transfer default should succeed");
        delete_transfer(&client, "transfer-123", true)
            .await
            .expect("delete_transfer with --delete-file should succeed");
        server.abort();

        let paths = captured.lock().unwrap().clone();
        assert_eq!(
            paths,
            vec![
                "/files/transfers/transfer-123".to_string(),
                "/files/transfers/transfer-123?delete_file=true".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn accept_file_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = accept_file(&client, "transfer-123").await;
        assert!(result.is_ok(), "accept_file should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn reject_file_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = reject_file(&client, "transfer-123", Some("too-large")).await;
        assert!(result.is_ok(), "reject_file should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn send_file_resolves_local_alias_and_hints_on_unknown_non_hex() {
        use crate::cli::commands::alias::AliasStore;

        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("note.txt");
        std::fs::write(&file_path, b"hello alias").unwrap();
        let agent_id = "aa".repeat(32);
        let mut store = AliasStore::default();
        store.add("klaus@olga", &agent_id, None).unwrap();
        store.save(dir.path()).unwrap();

        let (url, _shutdown, captured) =
            crate::cli::commands::test_support::start_capturing_mock_server(
                serde_json::json!({"transfer_id": "tx-alias", "status": "queued"}),
            )
            .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        send_file_with_alias_dir(&client, "klaus@olga", &file_path, Some(dir.path()))
            .await
            .expect("send_file via alias");
        let bodies: Vec<serde_json::Value> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "/files/send")
            .map(|(_, b)| b.clone())
            .collect();
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0]["agent_id"], agent_id);

        let app = axum::Router::new()
            .route(
                "/health",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({"ok": true, "status": "ok"}))
                }),
            )
            .route(
                "/files/send",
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
        let err_client =
            DaemonClient::new(None, Some(&err_url), crate::cli::OutputFormat::Text).unwrap();
        let err = send_file_with_alias_dir(&err_client, "ghost", &file_path, Some(dir.path()))
            .await
            .expect_err("unknown alias should fail with daemon error");
        server.abort();
        let msg = err.to_string();
        assert!(msg.contains("invalid agent_id"), "{msg}");
        assert!(msg.contains("x0x alias list"), "{msg}");
    }

    #[test]
    fn xx318_pending_transfer_text_displays_rfc3339_utc_receive_time() {
        const VECTOR_MS: u64 = 1_798_645_440_123;
        const VECTOR_UTC: &str = "2026-12-30T15:44:00.123Z";

        let with_utc = serde_json::json!({
            "transfer_id": "tx-318",
            "filename": "notes.txt",
            "total_size": 42,
            "started_at_unix_ms": VECTOR_MS,
            "started_at_utc": VECTOR_UTC,
        });
        let line = format_pending_transfer_line(&with_utc);
        assert_eq!(
            line,
            "  tx-318  notes.txt  (42 bytes)  received 2026-12-30T15:44:00.123Z"
        );

        let ms_only = serde_json::json!({
            "transfer_id": "tx-318b",
            "filename": "notes.txt",
            "total_size": 42,
            "started_at_unix_ms": VECTOR_MS,
        });
        let fallback_line = format_pending_transfer_line(&ms_only);
        assert_eq!(
            fallback_line,
            "  tx-318b  notes.txt  (42 bytes)  received 2026-12-30T15:44:00.123Z"
        );

        let out_of_range = serde_json::json!({
            "transfer_id": "tx-318c",
            "filename": "notes.txt",
            "total_size": 42,
            "started_at_unix_ms": x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1,
        });
        let oor_line = format_pending_transfer_line(&out_of_range);
        assert_eq!(oor_line, "  tx-318c  notes.txt  (42 bytes)");
    }
}
