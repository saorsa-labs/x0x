//! Contact and trust management CLI commands.

use crate::cli::{print_value, DaemonClient};
use anyhow::Result;

/// `x0x contacts [list]` — GET /contacts
pub async fn list(client: &DaemonClient) -> Result<()> {
    client.run_get("/contacts").await
}

/// `x0x contacts add` — POST /contacts
pub async fn add(
    client: &DaemonClient,
    agent_id: &str,
    trust: Option<&str>,
    label: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    // trust_level omitted = the daemon default ("known").
    let mut body = serde_json::json!({ "agent_id": agent_id });
    if let Some(trust) = trust {
        body["trust_level"] = serde_json::json!(trust);
    }
    if let Some(l) = label {
        body["label"] = serde_json::Value::String(l.to_string());
    }
    let resp = client.post("/contacts", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x contacts update` — PATCH /contacts/:agent_id
pub async fn update(
    client: &DaemonClient,
    agent_id: &str,
    trust: Option<&str>,
    identity_type: Option<&str>,
    label: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::Map::new();
    if let Some(t) = trust {
        body.insert(
            "trust_level".to_string(),
            serde_json::Value::String(t.to_string()),
        );
    }
    if let Some(it) = identity_type {
        body.insert(
            "identity_type".to_string(),
            serde_json::Value::String(it.to_string()),
        );
    }
    if let Some(l) = label {
        body.insert(
            "label".to_string(),
            serde_json::Value::String(l.to_string()),
        );
    }
    let resp = client
        .patch(&format!("/contacts/{agent_id}"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x contacts remove` — DELETE /contacts/:agent_id
pub async fn remove(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.run_delete(&format!("/contacts/{agent_id}")).await
}

/// `x0x contacts revoke` — POST /contacts/:agent_id/revoke
pub async fn revoke(client: &DaemonClient, agent_id: &str, reason: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({ "reason": reason });
    let resp = client
        .post(&format!("/contacts/{agent_id}/revoke"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x contacts revocations` — GET /contacts/:agent_id/revocations
pub async fn revocations(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .get(&format!("/contacts/{agent_id}/revocations"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x contacts allow-dm` — POST /contacts/:agent_id/dm-allow
pub async fn allow_dm(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post(
            &format!("/contacts/{agent_id}/dm-allow"),
            &serde_json::json!({}),
        )
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x contacts revoke-dm` — DELETE /contacts/:agent_id/dm-allow
pub async fn revoke_dm(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client
        .run_delete(&format!("/contacts/{agent_id}/dm-allow"))
        .await
}

/// `x0x contacts requests list` — GET /contact-requests
pub async fn requests_list(client: &DaemonClient) -> Result<()> {
    client.run_get("/contact-requests").await
}

/// `x0x contacts requests outbound` — GET /contact-requests/outbound
pub async fn requests_outbound(client: &DaemonClient) -> Result<()> {
    client.run_get("/contact-requests/outbound").await
}

/// `x0x contacts requests send` — POST /contact-requests
pub async fn requests_send(
    client: &DaemonClient,
    agent_id: &str,
    to_user_id: Option<&str>,
    note: Option<&str>,
    card_link: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({ "agent_id": agent_id });
    for (field, value) in [
        ("to_user_id", to_user_id),
        ("note", note),
        ("card_link", card_link),
    ] {
        if let Some(value) = value {
            body[field] = serde_json::json!(value);
        }
    }
    let resp = client.post("/contact-requests", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x contacts requests accept` — POST /contact-requests/:agent_id/accept
pub async fn requests_accept(
    client: &DaemonClient,
    agent_id: &str,
    request_id: &str,
) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post(
            &format!("/contact-requests/{agent_id}/accept"),
            &serde_json::json!({ "request_id": request_id }),
        )
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x contacts requests dismiss` — DELETE /contact-requests/:agent_id
pub async fn requests_dismiss(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client
        .run_delete(&format!("/contact-requests/{agent_id}"))
        .await
}

/// `x0x contacts prune` — POST /contacts/prune
pub async fn prune(
    client: &DaemonClient,
    dry_run: Option<bool>,
    older_than_secs: Option<u64>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::Map::new();
    if let Some(dry_run) = dry_run {
        body.insert("dry_run".to_string(), serde_json::Value::Bool(dry_run));
    }
    if let Some(secs) = older_than_secs {
        body.insert("older_than_secs".to_string(), serde_json::json!(secs));
    }
    let resp = client.post("/contacts/prune", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x trust set` — POST /contacts/trust
pub async fn trust_set(client: &DaemonClient, agent_id: &str, level: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({
        "agent_id": agent_id,
        "level": level,
    });
    let resp = client.post("/contacts/trust", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x trust evaluate` — POST /trust/evaluate
pub async fn trust_evaluate(client: &DaemonClient, agent_id: &str, machine_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({
        "agent_id": agent_id,
        "machine_id": machine_id,
    });
    let resp = client.post("/trust/evaluate", &body).await?;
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
    async fn list_returns_mock_response() {
        let mock_resp =
            serde_json::json!({"contacts": [{"agent_id": "abc123", "trust_level": "high"}]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = list(&client).await;
        assert!(result.is_ok(), "list should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn revocations_returns_mock_response() {
        let mock_resp =
            serde_json::json!({"contacts": [{"agent_id": "abc123", "trust_level": "high"}]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = revocations(&client, "abc123").await;
        assert!(result.is_ok(), "revocations should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn prune_returns_mock_response() {
        let mock_resp = serde_json::json!({
            "ok": true, "candidates": 3, "removed": 0, "remaining": 5, "dry_run": true,
        });
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        assert!(prune(&client, None, None).await.is_ok());
        assert!(prune(&client, Some(false), Some(86_400)).await.is_ok());
    }

    #[tokio::test]
    async fn trust_evaluate_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = trust_evaluate(&client, "agent-123", "machine-456").await;
        assert!(
            result.is_ok(),
            "trust_evaluate should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn add_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = add(&client, "agent-123", Some("trusted"), Some("my-friend")).await;
        assert!(result.is_ok(), "add should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn update_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = update(&client, "agent-123", Some("known"), None, None).await;
        assert!(result.is_ok(), "update should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn remove_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = remove(&client, "agent-123").await;
        assert!(result.is_ok(), "remove should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn revoke_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = revoke(&client, "agent-123", "no longer needed").await;
        assert!(result.is_ok(), "revoke should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn trust_set_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = trust_set(&client, "agent-123", "trusted").await;
        assert!(result.is_ok(), "trust_set should succeed: {:?}", result);
    }
}
