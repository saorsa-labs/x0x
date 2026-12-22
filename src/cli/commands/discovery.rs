//! Agent discovery CLI commands.

use crate::cli::{print_value, DaemonClient};
use anyhow::Result;

pub(super) fn discovered_agents_slice(resp: &serde_json::Value) -> &[serde_json::Value] {
    resp.get("agents")
        .and_then(serde_json::Value::as_array)
        .or_else(|| resp.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// `x0x agents [list]` — GET /agents/discovered
pub async fn list(client: &DaemonClient, unfiltered: bool) -> Result<()> {
    client.ensure_running().await?;
    let resp = if unfiltered {
        client
            .get_query("/agents/discovered", &[("unfiltered", "true")])
            .await?
    } else {
        client.get("/agents/discovered").await?
    };
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x agents get` — GET /agents/discovered/:agent_id
pub async fn get(
    client: &DaemonClient,
    agent_id: &str,
    wait: bool,
    wait_secs: Option<u64>,
) -> Result<()> {
    client.ensure_running().await?;
    let path = format!("/agents/discovered/{agent_id}");
    let resp = match wait_secs {
        Some(secs) => {
            let secs_str = secs.to_string();
            let mut query: Vec<(&str, &str)> = vec![("wait_secs", &secs_str)];
            if wait {
                query.push(("wait", "true"));
            }
            let timeout = std::time::Duration::from_secs(secs.min(300).saturating_add(15).max(30));
            client
                .get_query_with_timeout(&path, &query, timeout)
                .await?
        }
        None if wait => client.get_query(&path, &[("wait", "true")]).await?,
        None => client.get(&path).await?,
    };
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x agents find` — POST /agents/find/:agent_id
pub async fn find(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/agents/find/{agent_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x agents reachability` — GET /agents/reachability/:agent_id
pub async fn reachability(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .get(&format!("/agents/reachability/{agent_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x agents machine` — GET /agents/:agent_id/machine
pub async fn machine(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.run_get(&format!("/agents/{agent_id}/machine")).await
}

/// `x0x agents by-user` — GET /users/:user_id/agents
pub async fn by_user(client: &DaemonClient, user_id: &str) -> Result<()> {
    client.run_get(&format!("/users/{user_id}/agents")).await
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
            serde_json::json!({"agents": [{"agent_id": "abc123", "addresses": ["1.2.3.4:5483"]}]});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = list(&client, false).await;
        assert!(result.is_ok(), "list should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn get_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = get(&client, "agent-123", false, None).await;
        assert!(result.is_ok(), "get should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn find_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = find(&client, "agent-123").await;
        assert!(result.is_ok(), "find should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn reachability_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = reachability(&client, "agent-123").await;
        assert!(result.is_ok(), "reachability should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn machine_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = machine(&client, "agent-123").await;
        assert!(result.is_ok(), "machine should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn by_user_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = by_user(&client, "user-123").await;
        assert!(result.is_ok(), "by_user should succeed: {:?}", result);
    }
}
