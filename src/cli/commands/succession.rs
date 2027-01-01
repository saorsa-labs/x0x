//! CLI commands for user-key and agent-key succession (#2478 / #2750).

use anyhow::{Context, Result};

use super::print_value;
use crate::cli::client::DaemonClient;

fn parse_json_arg(raw: &str, what: &str) -> Result<serde_json::Value> {
    serde_json::from_str(raw).with_context(|| format!("invalid JSON for {what}"))
}

pub async fn user_key_commit(
    client: &DaemonClient,
    next_public_key_b64: &str,
    seq: u64,
    issued_at: Option<u64>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = serde_json::json!({
        "next_public_key_b64": next_public_key_b64,
        "seq": seq,
    });
    if let Some(ts) = issued_at {
        body["issued_at"] = serde_json::json!(ts);
    }
    let resp = client.post("/identity/user-key/commitment", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

pub async fn user_key_rotate(client: &DaemonClient, body_json: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = parse_json_arg(body_json, "rotate body")?;
    let resp = client.post("/identity/user-key/rotate", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

pub async fn user_key_recover(client: &DaemonClient, body_json: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = parse_json_arg(body_json, "recover body")?;
    let resp = client.post("/identity/user-key/recover", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

pub async fn user_key_revoke(client: &DaemonClient, body_json: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = parse_json_arg(body_json, "revoke body")?;
    let resp = client.post("/identity/user-key/revoke", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

pub async fn user_lineage(client: &DaemonClient, user_id: &str) -> Result<()> {
    client.run_get(&format!("/users/{user_id}/lineage")).await
}

pub async fn owner_agent_succeed(
    client: &DaemonClient,
    agent_id: &str,
    body_json: &str,
) -> Result<()> {
    client.ensure_running().await?;
    let body = parse_json_arg(body_json, "succeed body")?;
    let resp = client
        .post(&format!("/owner/agents/{agent_id}/succeed"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

pub async fn agent_lineage(client: &DaemonClient, agent_id: &str) -> Result<()> {
    client.run_get(&format!("/agents/{agent_id}/lineage")).await
}
