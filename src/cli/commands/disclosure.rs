//! `x0x disclosure …` — certificate disclosure prompts and policies (#2477; durable API token only).

use crate::cli::{encode_segment, print_value, DaemonClient};
use anyhow::Result;

/// `x0x disclosure prompts list` — list pending or all disclosure prompts.
pub async fn prompts_list(
    client: &DaemonClient,
    status: Option<&str>,
    peer_agent_id: Option<&str>,
    limit: Option<usize>,
) -> Result<()> {
    let limit_str = limit.map(|n| n.to_string());
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(s) = status {
        query.push(("status", s));
    }
    if let Some(peer) = peer_agent_id {
        query.push(("peer_agent_id", peer));
    }
    if let Some(ref l) = limit_str {
        query.push(("limit", l));
    }
    let resp = client.get_query("/disclosure/prompts", &query).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x disclosure prompts decide ID --decision ... [--scope ...]` — answer a pending prompt.
pub async fn prompts_decide(
    client: &DaemonClient,
    id: &str,
    decision: &str,
    scope: Option<&str>,
) -> Result<()> {
    let path = format!("/disclosure/prompts/{}/decide", encode_segment(id)?);
    let mut body = serde_json::json!({ "decision": decision });
    if let Some(s) = scope {
        body["scope"] = serde_json::Value::String(s.to_string());
    }
    let resp = client.post(&path, &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x disclosure policies list` — list persisted disclosure policies.
pub async fn policies_list(
    client: &DaemonClient,
    target_kind: Option<&str>,
    decision: Option<&str>,
) -> Result<()> {
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(k) = target_kind {
        query.push(("target_kind", k));
    }
    if let Some(d) = decision {
        query.push(("decision", d));
    }
    let resp = client.get_query("/disclosure/policies", &query).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x disclosure policies set TARGET --decision ... [--target-kind ...]` — upsert a policy.
pub async fn policies_set(
    client: &DaemonClient,
    target: &str,
    decision: &str,
    target_kind: Option<&str>,
) -> Result<()> {
    let path = format!("/disclosure/policies/{}", encode_segment(target)?);
    let mut body = serde_json::json!({ "decision": decision });
    if let Some(k) = target_kind {
        body["target_kind"] = serde_json::Value::String(k.to_string());
    }
    let resp = client.put(&path, &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x disclosure policies delete TARGET [--target-kind ...]` — delete a policy.
pub async fn policies_delete(
    client: &DaemonClient,
    target: &str,
    target_kind: Option<&str>,
) -> Result<()> {
    let path = format!("/disclosure/policies/{}", encode_segment(target)?);
    let mut query: Vec<(&str, &str)> = Vec::new();
    if let Some(k) = target_kind {
        query.push(("target_kind", k));
    }
    let resp = client.delete_query(&path, &query).await?;
    print_value(client.format(), &resp);
    Ok(())
}
