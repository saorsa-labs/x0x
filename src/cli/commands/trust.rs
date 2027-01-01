//! Per-human trust management CLI commands (`x0x trust users ...`).

use crate::cli::{print_value, DaemonClient};
use anyhow::Result;

/// `x0x trust users list` — GET /trust/users
pub async fn users_list(client: &DaemonClient, include_removed: bool) -> Result<()> {
    client.ensure_running().await?;
    let resp = if include_removed {
        client
            .get_query("/trust/users", &[("include_removed", "true")])
            .await?
    } else {
        client.get("/trust/users").await?
    };
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x trust users set` — PUT /trust/users/:user_id
pub async fn users_set(
    client: &DaemonClient,
    user_id: &str,
    state: &str,
    label: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({ "state": state });
    if let Some(label) = label {
        body["label"] = serde_json::Value::String(label.to_string());
    }
    let resp = client
        .put(&format!("/trust/users/{user_id}"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x trust users remove` — DELETE /trust/users/:user_id
pub async fn users_remove(client: &DaemonClient, user_id: &str) -> Result<()> {
    client.run_delete(&format!("/trust/users/{user_id}")).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::commands::test_support::start_mock_server;
    use crate::cli::OutputFormat;

    #[tokio::test]
    async fn users_list_set_remove_roundtrip_mock() {
        let (url, _shutdown) = start_mock_server(serde_json::json!({ "ok": true })).await;
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).unwrap();
        let uid = "11".repeat(32);

        assert!(users_list(&client, false).await.is_ok());
        assert!(users_list(&client, true).await.is_ok());
        assert!(users_set(&client, &uid, "allowed", Some("Alice"))
            .await
            .is_ok());
        assert!(users_remove(&client, &uid).await.is_ok());
    }
}
