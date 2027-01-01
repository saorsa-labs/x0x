//! CLI commands for user-key and agent-key succession (#2478 / #2750).

use anyhow::{Context, Result};

use crate::cli::{print_value, DaemonClient};

fn parse_json_arg(raw: &str, what: &str) -> Result<serde_json::Value> {
    let text = if raw == "-" {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .with_context(|| format!("stdin read failed for {what}"))?;
        buf
    } else if raw.trim_start().starts_with(['{', '[']) {
        raw.to_string()
    } else {
        let path = raw.strip_prefix('@').unwrap_or(raw);
        std::fs::read_to_string(path).with_context(|| format!("read {path} for {what}"))?
    };
    serde_json::from_str(&text).with_context(|| format!("invalid JSON for {what}"))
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
