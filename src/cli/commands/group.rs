//! `x0x group` subcommands.
//!
//! Thin wrappers around the named-groups REST endpoints registered in
//! `src/api/mod.rs::ENDPOINTS`. When you add a handler here, ensure its
//! `cli_name` in the registry matches the clap subcommand in
//! `src/bin/x0x.rs`. The `parity_cli` integration test guards this.

use crate::cli::{encode_segment, print_value, DaemonClient};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};

// Intentionally isolated as the maintainer-facing verb-swap handle.
pub const DELETE_VERB: &str = "delete";

// ── Core CRUD ───────────────────────────────────────────────────────────

/// `x0x group list` — GET /groups.
pub async fn list(client: &DaemonClient) -> Result<()> {
    client.run_get("/groups").await
}

/// `x0x group create` — POST /groups.
pub async fn create(
    client: &DaemonClient,
    name: &str,
    description: Option<&str>,
    display_name: Option<&str>,
    preset: Option<&str>,
    policy_json: Option<&str>,
    tags: &[String],
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = json!({ "name": name });
    if let Some(desc) = description {
        body["description"] = Value::String(desc.to_string());
    }
    if let Some(dn) = display_name {
        body["display_name"] = Value::String(dn.to_string());
    }
    if let Some(p) = preset {
        body["preset"] = Value::String(p.to_string());
    }
    if let Some(p) = policy_json {
        let parsed: Value = serde_json::from_str(p)
            .map_err(|e| anyhow::anyhow!("--policy must be a JSON GroupPolicy object: {e}"))?;
        body["policy"] = parsed;
    }
    if !tags.is_empty() {
        body["tags"] = json!(tags);
    }
    let resp = client.post("/groups", &body).await?;
    // ADR-0038 round-2 fix 4: when an EXPLICIT policy was sent, the daemon
    // echoes the effective policy back — validate it. A missing echo means
    // an older daemon silently ignored the unknown `policy` field (the
    // mixed-version downgrade); a mismatching echo must never pass quietly.
    if body.get("policy").is_some() {
        match resp.get("policy") {
            Some(echoed) => {
                if echoed != &body["policy"] {
                    anyhow::bail!(
                        "daemon applied a DIFFERENT policy than requested \
                         (requested {}, applied {}) — group NOT created as intended",
                        body["policy"],
                        echoed
                    );
                }
            }
            None => anyhow::bail!(
                "daemon did not echo the effective policy — it is probably an \
                 older version that silently ignored `policy` and applied the \
                 default. The group was created with the WRONG policy; delete \
                 it or upgrade the daemon."
            ),
        }
    }
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group info` — GET /groups/:id.
pub async fn info(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.run_get(&format!("/groups/{group_id}")).await
}

/// Validate `x0x group update` flags before daemon discovery.
pub fn validate_update_args(name: Option<&str>, description: Option<&str>) -> Result<()> {
    ensure!(
        name.is_some() || description.is_some(),
        "group update requires at least one of: --new-name, --description"
    );
    Ok(())
}

/// `x0x group update` — PATCH /groups/:id.
pub async fn update(
    client: &DaemonClient,
    group_id: &str,
    name: Option<&str>,
    description: Option<&str>,
) -> Result<()> {
    validate_update_args(name, description)?;
    client.ensure_running().await?;
    let mut body = json!({});
    if let Some(n) = name {
        body["name"] = Value::String(n.to_string());
    }
    if let Some(d) = description {
        body["description"] = Value::String(d.to_string());
    }
    let resp = client.patch(&format!("/groups/{group_id}"), &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group members` — GET /groups/:id/members.
pub async fn members(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.run_get(&format!("/groups/{group_id}/members")).await
}

/// `x0x group add-member` — POST /groups/:id/members.
pub async fn add_member(
    client: &DaemonClient,
    group_id: &str,
    agent_id: &str,
    display_name: Option<&str>,
    treekem_key_package_b64: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = json!({ "agent_id": agent_id });
    if let Some(dn) = display_name {
        body["display_name"] = Value::String(dn.to_string());
    }
    if let Some(kp) = treekem_key_package_b64 {
        body["treekem_key_package_b64"] = Value::String(kp.to_string());
    }
    let resp = client
        .post(&format!("/groups/{group_id}/members"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group remove-member` — DELETE /groups/:id/members/:agent_id.
pub async fn remove_member(client: &DaemonClient, group_id: &str, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .delete(&format!("/groups/{group_id}/members/{agent_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group invite` — POST /groups/:id/invite.
pub async fn invite(client: &DaemonClient, group_id: &str, expiry_secs: u64) -> Result<()> {
    client.ensure_running().await?;
    let body = json!({ "expiry_secs": expiry_secs });
    let resp = client
        .post(&format!("/groups/{group_id}/invite"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group join` — POST /groups/join.
///
/// `--home` (with its required `--owner` pin) selects Home-join mode
/// (#468/#469): the body carries `"mode": "home"` plus the expected
/// owner's 64-hex user id so the daemon can reject a downgraded or
/// foreign-owner invite (`invite_downgraded` / `owner_mismatch`).
/// Without `--home` both fields are omitted — the daemon's default is
/// plain group mode.
pub async fn join(
    client: &DaemonClient,
    invite_link: &str,
    display_name: Option<&str>,
    home: bool,
    expected_owner_user_id: Option<&str>,
    wait: Option<u64>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = json!({ "invite": invite_link });
    if let Some(dn) = display_name {
        body["display_name"] = Value::String(dn.to_string());
    }
    if home {
        body["mode"] = Value::String("home".to_string());
        if let Some(owner) = expected_owner_user_id {
            body["expected_owner_user_id"] = Value::String(owner.to_string());
        }
    }
    let resp = client.post("/groups/join", &body).await?;
    print_value(client.format(), &resp);
    if let Some(seconds) = wait {
        // #477: --wait polls the typed status; the refusal (or seat /
        // timeout) is printed when it lands.
        if let Some(group_id) = resp.get("group_id").and_then(|v| v.as_str()) {
            join_wait(client, group_id, seconds).await?;
        }
    }
    Ok(())
}

/// `x0x group join-status` — GET /groups/:id/join-status (#477): the
/// pending-join state plus any terminal typed outcome.
pub async fn join_status(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .get_with_error_body(&format!("/groups/{group_id}/join-status"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group join --wait <secs>` — poll join-status until terminal or the
/// window closes; prints the typed refusal when one is recorded (#477).
/// `awaiting_keys` keeps waiting: the seat exists but its TreeKEM Welcome
/// has not been applied yet.
pub async fn join_wait(client: &DaemonClient, group_id: &str, seconds: u64) -> Result<()> {
    client.ensure_running().await?;
    // #477 (r1 review item 11): checked — `Instant + Duration` panics on
    // overflow; cap the wait at one day instead.
    let wait = std::time::Duration::from_secs(seconds.min(86_400));
    let Some(deadline) = std::time::Instant::now().checked_add(wait) else {
        return Ok(());
    };
    loop {
        let resp = client
            .get_with_error_body(&format!("/groups/{group_id}/join-status"))
            .await?;
        if resp.get("last_join_outcome").is_some_and(|v| !v.is_null()) {
            print_value(client.format(), &resp);
            return Ok(());
        }
        let pending = resp
            .get("join_state")
            .and_then(|v| v.as_str())
            .is_some_and(|s| matches!(s, "pending_authority_commit" | "awaiting_keys"));
        if !pending || std::time::Instant::now() >= deadline {
            print_value(client.format(), &resp);
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

/// `x0x group set-name` — PUT /groups/:id/display-name.
pub async fn set_name(client: &DaemonClient, group_id: &str, name: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = json!({ "name": name });
    let resp = client
        .put(&format!("/groups/{group_id}/display-name"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group leave` — DELETE /groups/:id (self-removal; sole-member leave
/// deletes the group, otherwise last admin is blocked).
pub async fn leave(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.run_delete(&format!("/groups/{group_id}")).await
}

// ── Policy / roles / bans ───────────────────────────────────────────────

/// Validate `x0x group policy` flags before daemon discovery.
pub fn validate_policy_args(
    preset: Option<&str>,
    discoverability: Option<&str>,
    admission: Option<&str>,
    confidentiality: Option<&str>,
    read_access: Option<&str>,
    write_access: Option<&str>,
) -> Result<()> {
    ensure!(
        preset.is_some()
            || discoverability.is_some()
            || admission.is_some()
            || confidentiality.is_some()
            || read_access.is_some()
            || write_access.is_some(),
        "group policy requires at least one of: --preset, --discoverability, --admission, --confidentiality, --read-access, --write-access"
    );
    Ok(())
}

/// `x0x group policy` — PATCH /groups/:id/policy.
///
/// Accepts either a preset name via `--preset` or individual axes via the
/// other flags. When both are supplied, the daemon applies the preset
/// first and overlays the individual axes. At least one field must be
/// set; the CLI rejects empty patches before contacting the daemon.
#[allow(clippy::too_many_arguments)]
pub async fn policy(
    client: &DaemonClient,
    group_id: &str,
    preset: Option<&str>,
    discoverability: Option<&str>,
    admission: Option<&str>,
    confidentiality: Option<&str>,
    read_access: Option<&str>,
    write_access: Option<&str>,
) -> Result<()> {
    validate_policy_args(
        preset,
        discoverability,
        admission,
        confidentiality,
        read_access,
        write_access,
    )?;
    client.ensure_running().await?;
    let mut body = json!({});
    if let Some(v) = preset {
        body["preset"] = Value::String(v.to_string());
    }
    if let Some(v) = discoverability {
        body["discoverability"] = Value::String(v.to_string());
    }
    if let Some(v) = admission {
        body["admission"] = Value::String(v.to_string());
    }
    if let Some(v) = confidentiality {
        body["confidentiality"] = Value::String(v.to_string());
    }
    if let Some(v) = read_access {
        body["read_access"] = Value::String(v.to_string());
    }
    if let Some(v) = write_access {
        body["write_access"] = Value::String(v.to_string());
    }
    let resp = client
        .patch(&format!("/groups/{group_id}/policy"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group set-role` — PATCH /groups/:id/members/:agent_id/role.
pub async fn set_role(
    client: &DaemonClient,
    group_id: &str,
    agent_id: &str,
    role: &str,
) -> Result<()> {
    client.ensure_running().await?;
    let body = json!({ "role": role });
    let resp = client
        .patch(
            &format!("/groups/{group_id}/members/{agent_id}/role"),
            &body,
        )
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group rebind-certificate` — POST
/// /groups/:id/members/:agent_id/certificate/rebind (ADR 0110 §4a).
pub async fn rebind_certificate(
    client: &DaemonClient,
    group_id: &str,
    agent_id: &str,
    certificate: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = json!({});
    if let Some(certificate) = certificate {
        body["certificate"] = Value::String(certificate.to_string());
    }
    let resp = client
        .post(
            &format!("/groups/{group_id}/members/{agent_id}/certificate/rebind"),
            &body,
        )
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group ban` — POST /groups/:id/ban/:agent_id.
pub async fn ban(client: &DaemonClient, group_id: &str, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/groups/{group_id}/ban/{agent_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group reseat` — POST /groups/:id/members/:agent_id/reseat
/// (ADR 0109 §3). `basis` is the JSON basis object.
pub async fn reseat(
    client: &DaemonClient,
    group_id: &str,
    agent_id: &str,
    reason: &str,
    basis: &str,
) -> Result<()> {
    client.ensure_running().await?;
    let basis: serde_json::Value = serde_json::from_str(basis)
        .map_err(|e| anyhow::anyhow!("--basis must be a JSON object: {e}"))?;
    let body = serde_json::json!({ "reason": reason, "basis": basis });
    let resp = client
        .post(
            &format!("/groups/{group_id}/members/{agent_id}/reseat"),
            &body,
        )
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group recovery` — GET /groups/:id/recovery (ADR 0109 §8).
pub async fn recovery(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client.get(&format!("/groups/{group_id}/recovery")).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group unban` — DELETE /groups/:id/ban/:agent_id.
pub async fn unban(client: &DaemonClient, group_id: &str, agent_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .delete(&format!("/groups/{group_id}/ban/{agent_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

// ── Join requests ───────────────────────────────────────────────────────

/// `x0x group requests` — GET /groups/:id/requests.
pub async fn requests(client: &DaemonClient, group_id: &str) -> Result<()> {
    client
        .run_get(&format!("/groups/{group_id}/requests"))
        .await
}

/// `x0x group request-access` — POST /groups/:id/requests.
pub async fn request_access(
    client: &DaemonClient,
    group_id: &str,
    message: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let body = match message {
        Some(m) => json!({ "message": m }),
        None => json!({}),
    };
    let resp = client
        .post(&format!("/groups/{group_id}/requests"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group approve-request` — POST /groups/:id/requests/:request_id/approve.
pub async fn approve_request(
    client: &DaemonClient,
    group_id: &str,
    request_id: &str,
) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/groups/{group_id}/requests/{request_id}/approve"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group reject-request` — POST /groups/:id/requests/:request_id/reject.
pub async fn reject_request(client: &DaemonClient, group_id: &str, request_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/groups/{group_id}/requests/{request_id}/reject"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group cancel-request` — DELETE /groups/:id/requests/:request_id.
pub async fn cancel_request(client: &DaemonClient, group_id: &str, request_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .delete(&format!("/groups/{group_id}/requests/{request_id}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

// ── Discovery ───────────────────────────────────────────────────────────

/// `x0x group discover` — GET /groups/discover?q=...&tag=...&limit=...&after=...
pub async fn discover(
    client: &DaemonClient,
    query: Option<&str>,
    tags: &[String],
    limit: Option<usize>,
    after: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut params: Vec<(&str, String)> = Vec::new();
    if let Some(q) = query.filter(|q| !q.is_empty()) {
        params.push(("q", q.to_string()));
    }
    for tag in tags {
        params.push(("tag", tag.clone()));
    }
    if let Some(limit) = limit {
        params.push(("limit", limit.to_string()));
    }
    if let Some(after) = after {
        params.push(("after", after.to_string()));
    }
    let resp = if params.is_empty() {
        client.get("/groups/discover").await?
    } else {
        let refs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
        client.get_query("/groups/discover", &refs).await?
    };
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group discover-nearby` — GET /groups/discover/nearby.
pub async fn discover_nearby(client: &DaemonClient) -> Result<()> {
    client.run_get("/groups/discover/nearby").await
}

/// `x0x group discover-subscriptions` — GET /groups/discover/subscriptions.
pub async fn discover_subscriptions(client: &DaemonClient) -> Result<()> {
    client.run_get("/groups/discover/subscriptions").await
}

/// `x0x group discover-subscribe` — POST /groups/discover/subscribe.
pub async fn discover_subscribe(
    client: &DaemonClient,
    kind: &str,
    key: Option<&str>,
    shard: Option<u32>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = json!({ "kind": kind });
    if let Some(k) = key {
        body["key"] = Value::String(k.to_string());
    }
    if let Some(s) = shard {
        body["shard"] = Value::Number(s.into());
    }
    let resp = client.post("/groups/discover/subscribe", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group discover-unsubscribe` — DELETE /groups/discover/subscribe/:kind/:shard.
pub async fn discover_unsubscribe(client: &DaemonClient, kind: &str, shard: u32) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .delete(&format!("/groups/discover/subscribe/{kind}/{shard}"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group card` — GET /groups/cards/:id.
pub async fn card(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.run_get(&format!("/groups/cards/{group_id}")).await
}

/// `x0x group card-import` — POST /groups/cards/import.
///
/// Takes a path to a JSON file containing a signed `GroupCard`. Stdin
/// support: pass `-` as the path.
pub async fn card_import(client: &DaemonClient, path: &str) -> Result<()> {
    client.ensure_running().await?;
    let raw = if path == "-" {
        use std::io::Read as _;
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .context("read card from stdin")?;
        s
    } else {
        std::fs::read_to_string(path).with_context(|| format!("read card from {path}"))?
    };
    let card: Value = serde_json::from_str(&raw).context("parse card JSON")?;
    let resp = client.post("/groups/cards/import", &card).await?;
    print_value(client.format(), &resp);
    Ok(())
}

// ── Public messaging (Phase E) ──────────────────────────────────────────

/// `x0x group send` — POST /groups/:id/send (or /groups/:id/secure/send for MlsEncrypted).
#[allow(clippy::too_many_arguments)]
pub async fn send(
    client: &DaemonClient,
    group_id: &str,
    body_text: &str,
    kind: Option<&str>,
    thread_root: Option<&str>,
    reply_to: Option<&str>,
    mentions: &[String],
    delegation_digest: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut req = json!({ "body": body_text });
    if let Some(k) = kind {
        req["kind"] = Value::String(k.to_string());
    }
    if let Some(root) = thread_root {
        req["thread_root"] = Value::String(root.to_string());
    }
    if let Some(parent) = reply_to {
        req["thread_parent"] = Value::String(parent.to_string());
    }
    if !mentions.is_empty() {
        req["mentions"] = json!(mentions);
    }
    if let Some(digest) = delegation_digest {
        req["delegation_digest"] = Value::String(digest.to_string());
    }
    let resp = match client.post(&format!("/groups/{group_id}/send"), &req).await {
        Ok(resp) => resp,
        Err(err) if err.to_string().contains("not SignedPublic") => {
            if kind.is_some()
                || thread_root.is_some()
                || reply_to.is_some()
                || delegation_digest.is_some()
            {
                anyhow::bail!(
                    "encrypted Spaces (POST /groups/:id/secure/send) do not support \
                     --kind, --thread-root, --reply-to, or --delegation-digest"
                );
            }
            let mut secure_req = json!({ "body": body_text });
            if !mentions.is_empty() {
                secure_req["mentions"] = json!(mentions);
            }
            client
                .post(&format!("/groups/{group_id}/secure/send"), &secure_req)
                .await?
        }
        Err(err) => return Err(err),
    };
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group delegate` — POST /groups/:id/delegate (ADR-0040).
#[allow(clippy::too_many_arguments)]
pub async fn delegate(
    client: &DaemonClient,
    group_id: &str,
    to_agent: &str,
    scope: &str,
    verbs: &[String],
    task: Option<&str>,
    expiry_ms: u64,
    parent: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut req = json!({
        "to_agent": to_agent,
        "scope": scope,
        "expiry_ms": expiry_ms,
    });
    if !verbs.is_empty() {
        req["verbs"] = json!(verbs);
    }
    if let Some(task) = task {
        req["task"] = Value::String(task.to_string());
    }
    if let Some(parent) = parent {
        req["parent"] = Value::String(parent.to_string());
    }
    let resp = client
        .post(&format!("/groups/{group_id}/delegate"), &req)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group delegations` — GET /groups/:id/delegations (ADR-0040).
pub async fn delegations(client: &DaemonClient, group_id: &str) -> Result<()> {
    client
        .run_get(&format!("/groups/{group_id}/delegations"))
        .await
}

/// `x0x group open-join` — POST /groups/:id/open-join.
pub async fn open_join(
    client: &DaemonClient,
    group_id: &str,
    display_name: Option<&str>,
) -> Result<()> {
    client.ensure_running().await?;
    let mut body = json!({});
    if let Some(dn) = display_name {
        body["display_name"] = Value::String(dn.to_string());
    }
    let resp = client
        .post(&format!("/groups/{group_id}/open-join"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group messages` — GET /groups/:id/messages (or GET /history for MlsEncrypted).
pub async fn messages(
    client: &DaemonClient,
    group_id: &str,
    thread_root: Option<&str>,
    limit: Option<usize>,
    before: Option<u64>,
) -> Result<()> {
    let mut query: Vec<(&str, String)> = Vec::new();
    if let Some(root) = thread_root {
        query.push(("thread_root", root.to_string()));
    }
    if let Some(limit) = limit {
        query.push(("limit", limit.to_string()));
    }
    if let Some(before) = before {
        query.push(("before", before.to_string()));
    }
    let res = if query.is_empty() {
        client
            .run_get(&format!("/groups/{group_id}/messages"))
            .await
    } else {
        let refs: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        client
            .run_get_query(&format!("/groups/{group_id}/messages"), &refs)
            .await
    };
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.to_string().contains("MlsEncrypted") => {
            if thread_root.is_some() {
                anyhow::bail!("encrypted Spaces do not support --thread-root");
            }
            encrypted_messages(client, group_id, limit, before).await
        }
        Err(err) => Err(err),
    }
}

#[derive(serde::Deserialize)]
struct SecureGroupMessageEnvelopeView {
    #[serde(default)]
    version: Option<u8>,
    content_type: String,
    body: String,
    #[serde(default)]
    mentions: Vec<String>,
    #[serde(default)]
    sender_daemon_id: Option<String>,
    #[serde(default)]
    sent_at_ms: Option<u64>,
    #[serde(default)]
    rider_provenance: Option<Value>,
}

fn is_secure_envelope(env: &SecureGroupMessageEnvelopeView) -> bool {
    env.version.is_none_or(|v| v == 1)
        && matches!(
            env.content_type.as_str(),
            "application/x0x-secure-group-msg+json" | "x0x.group.secure.msg.v1"
        )
}

fn transform_history_record(record: &Value) -> (u64, Value) {
    use base64::Engine as _;

    let msg_id = record
        .get("msg_id")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let direction = record.get("direction").cloned().unwrap_or(Value::Null);
    let record_author = record
        .get("author_agent")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());
    let record_ts = record
        .get("sent_at_ms")
        .and_then(|v| v.as_u64())
        .or_else(|| record.get("seen_at_ms").and_then(|v| v.as_u64()))
        .unwrap_or(0);
    let payload_b64 = record
        .get("payload")
        .or_else(|| record.get("payload_b64"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();

    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(payload_b64) {
        if let Ok(env) = serde_json::from_slice::<SecureGroupMessageEnvelopeView>(&bytes) {
            if is_secure_envelope(&env) {
                let author = env
                    .rider_provenance
                    .as_ref()
                    .and_then(|rp| rp.get("sub_agent_id"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| env.sender_daemon_id.filter(|s| !s.is_empty()))
                    .or_else(|| record_author.map(str::to_string));
                let timestamp = env.sent_at_ms.unwrap_or(record_ts);
                return (
                    timestamp,
                    json!({
                        "msg_id": msg_id,
                        "author": author,
                        "body": env.body,
                        "mentions": env.mentions,
                        "timestamp": timestamp,
                        "direction": direction,
                    }),
                );
            }
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            return (
                record_ts,
                json!({
                    "msg_id": msg_id,
                    "author": record_author,
                    "body": text,
                    "timestamp": record_ts,
                    "direction": direction,
                }),
            );
        }
    }

    (
        record_ts,
        json!({
            "msg_id": msg_id,
            "author": record_author,
            "payload_b64": payload_b64,
            "timestamp": record_ts,
            "direction": direction,
        }),
    )
}

fn format_encrypted_history_response(
    stable_group_id: &str,
    history_resp: &Value,
    before: Option<u64>,
) -> Value {
    let records = history_resp
        .get("records")
        .or_else(|| history_resp.get("items"))
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let msgs: Vec<Value> = records
        .iter()
        .filter(|record| {
            record.get("provenance").and_then(Value::as_str) == Some("LocalAppDecrypt")
        })
        .map(transform_history_record)
        .filter(|(ts, _)| before.is_none_or(|b| *ts < b))
        .map(|(_, item)| item)
        .collect();

    json!({
        "ok": true,
        "group_id": stable_group_id,
        "encrypted": true,
        "count": msgs.len(),
        "messages": msgs,
    })
}

async fn encrypted_messages(
    client: &DaemonClient,
    group_id: &str,
    limit: Option<usize>,
    before: Option<u64>,
) -> Result<()> {
    let stable_group_id = match client.get(&format!("/groups/{group_id}")).await {
        Ok(info) => info["stable_group_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| info["group_id"].as_str().filter(|s| !s.is_empty()))
            .unwrap_or(group_id)
            .to_string(),
        Err(_) => group_id.to_string(),
    };

    let scope = format!("group:{stable_group_id}");
    let limit_str = limit.map(|l| l.to_string());
    let until_str = before.map(|b| b.saturating_sub(1).to_string());
    let mut history_query: Vec<(&str, &str)> = vec![("scope", scope.as_str())];
    if let Some(ref l) = limit_str {
        history_query.push(("limit", l.as_str()));
    }
    if let Some(ref u) = until_str {
        history_query.push(("until_ms", u.as_str()));
    }

    let history_resp = client.get_query("/history", &history_query).await?;
    let out = format_encrypted_history_response(&stable_group_id, &history_resp, before);
    print_value(client.format(), &out);
    Ok(())
}

// ── State-commit chain (Phase D.3) ──────────────────────────────────────

/// `x0x group state` — GET /groups/:id/state.
/// `x0x group store create` — POST /groups/:id/stores (#341).
///
/// Opens (creates or re-opens) a group-scoped ENCRYPTED store bound to the
/// named secure group. The daemon gates on active membership and the group
/// being MlsEncrypted on the GSS plane; the store identity is deterministic
/// from (stable group id, name), so every member converges on the same
/// store.
pub async fn group_store_create(client: &DaemonClient, group_id: &str, name: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({ "name": name });
    let resp = client
        .post(
            &format!("/groups/{}/stores", encode_segment(group_id)?),
            &body,
        )
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group store legacy imports` — enumerate exact local migration sources.
pub async fn legacy_store_imports(client: &DaemonClient, group_id: &str, app: &str) -> Result<()> {
    client.run_get(&legacy_imports_path(group_id, app)?).await
}

/// `x0x group store legacy download` — retrieve an unchanged source snapshot.
pub async fn legacy_store_download(
    client: &DaemonClient,
    group_id: &str,
    app: &str,
    source_id: &str,
    idempotency_key: Option<&str>,
) -> Result<()> {
    client
        .run_get(&legacy_download_path(
            group_id,
            app,
            source_id,
            idempotency_key,
        )?)
        .await
}

fn legacy_imports_path(group_id: &str, app: &str) -> Result<String> {
    Ok(format!(
        "/groups/{}/stores/{}/legacy-imports",
        encode_segment(group_id)?,
        encode_segment(app)?
    ))
}

fn legacy_source_path(group_id: &str, app: &str, source_id: &str) -> Result<String> {
    Ok(format!(
        "{}/{}",
        legacy_imports_path(group_id, app)?,
        encode_segment(source_id)?
    ))
}

fn legacy_download_path(
    group_id: &str,
    app: &str,
    source_id: &str,
    idempotency_key: Option<&str>,
) -> Result<String> {
    let mut path = legacy_source_path(group_id, app, source_id)?;
    if let Some(key) = idempotency_key {
        let mut url = reqwest::Url::parse("http://localhost")?;
        url.query_pairs_mut().append_pair("idempotency_key", key);
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
    }
    Ok(path)
}

/// `x0x group store legacy import` — endorse and merge one reviewed source.
pub async fn legacy_store_import(
    client: &DaemonClient,
    group_id: &str,
    app: &str,
    source_id: &str,
    source_digest: &str,
    idempotency_key: &str,
) -> Result<()> {
    client.ensure_running().await?;
    let body = serde_json::json!({
        "source_digest": source_digest,
        "idempotency_key": idempotency_key,
    });
    let response = client
        .post(&legacy_source_path(group_id, app, source_id)?, &body)
        .await?;
    print_value(client.format(), &response);
    Ok(())
}

pub async fn state(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.run_get(&format!("/groups/{group_id}/state")).await
}

/// `x0x group state-commits` — GET /groups/:id/state/commits.
///
/// Reads the retained state-commit history (members only). `from_revision`
/// and `limit` page the result; the daemon caps `limit` at 500.
pub async fn state_commits(
    client: &DaemonClient,
    group_id: &str,
    from_revision: u64,
    limit: Option<usize>,
) -> Result<()> {
    let mut path = format!("/groups/{group_id}/state/commits?from_revision={from_revision}");
    if let Some(limit) = limit {
        path.push_str(&format!("&limit={limit}"));
    }
    client.run_get(&path).await
}

/// `x0x group state-seal` — POST /groups/:id/state/seal.
pub async fn state_seal(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/groups/{group_id}/state/seal"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group delete` — POST /groups/:id/state/withdraw (irreversible terminal withdrawal).
pub async fn delete(client: &DaemonClient, group_id: &str) -> Result<()> {
    post_state_withdraw(client, group_id).await
}

/// Deprecated compatibility alias for `x0x group delete`.
pub async fn state_withdraw(client: &DaemonClient, group_id: &str) -> Result<()> {
    delete(client, group_id).await
}

async fn post_state_withdraw(client: &DaemonClient, group_id: &str) -> Result<()> {
    client.ensure_running().await?;
    let resp = client
        .post_empty(&format!("/groups/{group_id}/state/withdraw"))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

// ── Secure plane (Phase D.2) ────────────────────────────────────────────

/// `x0x group secure-encrypt` — POST /groups/:id/secure/encrypt.
///
/// `payload` is encoded as base64 before being sent.
pub async fn secure_encrypt(client: &DaemonClient, group_id: &str, payload: &[u8]) -> Result<()> {
    use base64::Engine as _;
    client.ensure_running().await?;
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(payload);
    let body = json!({ "payload_b64": payload_b64 });
    let resp = client
        .post(&format!("/groups/{group_id}/secure/encrypt"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group secure-decrypt` — POST /groups/:id/secure/decrypt.
pub async fn secure_decrypt(
    client: &DaemonClient,
    group_id: &str,
    ciphertext_b64: &str,
    nonce_b64: Option<&str>,
    secret_epoch: Option<u64>,
) -> Result<()> {
    client.ensure_running().await?;
    // The daemon defaults nonce_b64 to "" and secret_epoch to 0 (current
    // epoch); shared-secret ciphertexts carry their own nonce, so both are
    // optional here exactly as they are on the wire.
    let mut body = json!({ "ciphertext_b64": ciphertext_b64 });
    if let Some(nonce) = nonce_b64 {
        body["nonce_b64"] = Value::String(nonce.to_string());
    }
    if let Some(epoch) = secret_epoch {
        body["secret_epoch"] = json!(epoch);
    }
    let resp = client
        .post(&format!("/groups/{group_id}/secure/decrypt"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group secure-reseal` — POST /groups/:id/secure/reseal.
pub async fn secure_reseal(client: &DaemonClient, group_id: &str, recipient: &str) -> Result<()> {
    client.ensure_running().await?;
    let body = json!({ "recipient": recipient });
    let resp = client
        .post(&format!("/groups/{group_id}/secure/reseal"), &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x group secure-open-envelope` — POST /groups/secure/open-envelope.
///
/// Reads the envelope JSON from `path` (or stdin if `path == "-"`).
/// Adversarial test endpoint: attempts to decrypt the envelope with this
/// daemon's KEM private key.
pub async fn secure_open_envelope(client: &DaemonClient, path: &str) -> Result<()> {
    client.ensure_running().await?;
    let raw = if path == "-" {
        use std::io::Read as _;
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .context("read envelope from stdin")?;
        s
    } else {
        std::fs::read_to_string(path).with_context(|| format!("read envelope from {path}"))?
    };
    let envelope: Value = serde_json::from_str(&raw).context("parse envelope JSON")?;
    let resp = client
        .post("/groups/secure/open-envelope", &envelope)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    use crate::cli::DaemonClient;

    use crate::cli::commands::test_support::{start_capturing_mock_server, start_mock_server};

    #[tokio::test]
    async fn group_store_create_keeps_a_slash_bearing_group_id_one_segment() {
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true})).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        group_store_create(&client, "a/b c", "wiki").await.unwrap();
        let reqs = captured.lock().unwrap().clone();
        let (path, body) = reqs.iter().find(|(path, _)| path != "/health").unwrap();
        assert_eq!(path, "/groups/a%2Fb%20c/stores");
        assert_eq!(body["name"], "wiki");
        assert_eq!(
            legacy_imports_path("a/b", "app/x").unwrap(),
            "/groups/a%2Fb/stores/app%2Fx/legacy-imports"
        );
    }

    /// WHY (review r2, finding 2): help-text probes cannot prove the
    /// dispatch serializes the ADR-0040 fields — capture the wire body.
    #[tokio::test]
    async fn send_serializes_mentions_and_delegation_digest() {
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true})).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        send(
            &client,
            "g1",
            "hello",
            None,
            None,
            None,
            &["ab".repeat(32)],
            Some("deadbeef"),
        )
        .await
        .unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            body["mentions"],
            serde_json::json!(["ab".repeat(32)]),
            "structured mentions must serialize as an array"
        );
        assert_eq!(body["delegation_digest"], "deadbeef");
    }

    /// WHY (review r2, finding 2): verb-subset grants must serialize.
    #[tokio::test]
    async fn delegate_serializes_verbs() {
        let (url, _shutdown, captured) =
            start_capturing_mock_server(serde_json::json!({"ok": true})).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        delegate(
            &client,
            "g1",
            &"ab".repeat(32),
            "task_execute",
            &["claim".to_string()],
            None,
            1893456000000,
            None,
        )
        .await
        .unwrap();
        let (_, body) = captured.lock().unwrap().last().cloned().unwrap();
        assert_eq!(body["verbs"], serde_json::json!(["claim"]));
    }
    #[tokio::test]
    async fn list_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = list(&client).await;
        assert!(result.is_ok(), "list should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn info_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = info(&client, "group-123").await;
        assert!(result.is_ok(), "info should succeed: {:?}", result);
    }
    #[tokio::test]
    async fn members_returns_mock_response() {
        let mock_resp = serde_json::json!({"status": "ok"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = members(&client, "group-123").await;
        assert!(result.is_ok(), "members should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn leave_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = leave(&client, "group-123").await;
        assert!(result.is_ok(), "leave should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn requests_returns_mock_response() {
        let mock_resp = serde_json::json!([{"request_id": "req-1"}]);
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = requests(&client, "group-123").await;
        assert!(result.is_ok(), "requests should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn cancel_request_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = cancel_request(&client, "group-123", "req-1").await;
        assert!(
            result.is_ok(),
            "cancel_request should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn discover_returns_mock_response() {
        let mock_resp = serde_json::json!([{"id": "group-1"}]);
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = discover(&client, Some("test"), &[], None, None).await;
        assert!(result.is_ok(), "discover should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn discover_nearby_returns_mock_response() {
        let mock_resp = serde_json::json!([{"id": "group-1"}]);
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = discover_nearby(&client).await;
        assert!(
            result.is_ok(),
            "discover_nearby should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn discover_subscriptions_returns_mock_response() {
        let mock_resp = serde_json::json!([{"kind": "tag", "shard": 42}]);
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = discover_subscriptions(&client).await;
        assert!(
            result.is_ok(),
            "discover_subscriptions should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn card_returns_mock_response() {
        let mock_resp = serde_json::json!({"id": "group-1", "name": "test"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = card(&client, "group-123").await;
        assert!(result.is_ok(), "card should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn messages_returns_mock_response() {
        let mock_resp = serde_json::json!([{"id": "msg-1", "text": "hello"}]);
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = messages(&client, "group-123", None, None, None).await;
        assert!(result.is_ok(), "messages should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn state_returns_mock_response() {
        let mock_resp = serde_json::json!({"version": 1, "sealed": false});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = state(&client, "group-123").await;
        assert!(result.is_ok(), "state should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn state_seal_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = state_seal(&client, "group-123").await;
        assert!(result.is_ok(), "state_seal should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn state_withdraw_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = state_withdraw(&client, "group-123").await;
        assert!(
            result.is_ok(),
            "state_withdraw should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn delete_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = delete(&client, "group-123").await;
        assert!(result.is_ok(), "{DELETE_VERB} should succeed: {result:?}");
    }

    #[tokio::test]
    async fn set_name_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = set_name(&client, "group-123", "new-name").await;
        assert!(result.is_ok(), "set_name should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn ban_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = ban(&client, "group-123", "agent-456").await;
        assert!(result.is_ok(), "ban should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn unban_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = unban(&client, "group-123", "agent-456").await;
        assert!(result.is_ok(), "unban should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn reject_request_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = reject_request(&client, "group-123", "req-1").await;
        assert!(
            result.is_ok(),
            "reject_request should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn invite_returns_mock_response() {
        let mock_resp = serde_json::json!({"invite_code": "abc123"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = invite(&client, "group-123", 3600).await;
        assert!(result.is_ok(), "invite should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn create_returns_mock_response() {
        let mock_resp = serde_json::json!({"id": "new-group", "name": "test"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = create(&client, "test-group", None, None, None, None, &[]).await;
        assert!(result.is_ok(), "create should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn add_member_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = add_member(&client, "group-123", "agent-456", None, None).await;
        assert!(result.is_ok(), "add_member should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn remove_member_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = remove_member(&client, "group-123", "agent-456").await;
        assert!(result.is_ok(), "remove_member should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn join_returns_mock_response() {
        let mock_resp = serde_json::json!({"id": "joined-group"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = join(&client, "invite-code-123", None, false, None, None).await;
        assert!(result.is_ok(), "join should succeed: {:?}", result);
    }

    #[tokio::test]
    async fn request_access_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = request_access(&client, "group-123", None).await;
        assert!(
            result.is_ok(),
            "request_access should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn approve_request_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = approve_request(&client, "group-123", "req-1").await;
        assert!(
            result.is_ok(),
            "approve_request should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn discover_subscribe_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = discover_subscribe(&client, "tag", None, None).await;
        assert!(
            result.is_ok(),
            "discover_subscribe should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn discover_unsubscribe_returns_mock_response() {
        let mock_resp = serde_json::json!({"ok": true});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = discover_unsubscribe(&client, "tag", 42).await;
        assert!(
            result.is_ok(),
            "discover_unsubscribe should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn secure_encrypt_returns_mock_response() {
        let mock_resp = serde_json::json!({"ciphertext": "encrypted-data"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = secure_encrypt(&client, "group-123", b"hello").await;
        assert!(
            result.is_ok(),
            "secure_encrypt should succeed: {:?}",
            result
        );
    }

    #[tokio::test]
    async fn secure_reseal_returns_mock_response() {
        let mock_resp = serde_json::json!({"ciphertext": "resealed-data"});
        let (url, _shutdown) = start_mock_server(mock_resp).await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let result = secure_reseal(&client, "group-123", "agent-456").await;
        assert!(result.is_ok(), "secure_reseal should succeed: {:?}", result);
    }

    #[test]
    fn legacy_download_path_preserves_legacy_and_encodes_pending_key() -> anyhow::Result<()> {
        let base = "/groups/group/stores/wiki/legacy-imports/source";
        assert_eq!(legacy_download_path("group", "wiki", "source", None)?, base);
        assert_eq!(
            legacy_download_path("group", "wiki", "source", Some("retry key&digest"))?,
            format!("{base}?idempotency_key=retry+key%26digest")
        );
        Ok(())
    }

    /// Mootstone defect 9: every store path part stays one segment.
    #[test]
    fn group_store_paths_encode_every_segment() -> anyhow::Result<()> {
        assert_eq!(
            legacy_source_path("g", "my app", "a/b")?,
            "/groups/g/stores/my%20app/legacy-imports/a%2Fb"
        );
        assert_eq!(
            legacy_imports_path("g", "w/x")?,
            "/groups/g/stores/w%2Fx/legacy-imports"
        );
        assert!(legacy_imports_path("g", "..").is_err());
        Ok(())
    }

    type CapturedRequests = std::sync::Arc<std::sync::Mutex<Vec<(String, String, Value)>>>;

    async fn start_routing_mock_server<F>(
        handler: F,
    ) -> (String, tokio::sync::oneshot::Sender<()>, CapturedRequests)
    where
        F: Fn(&str, &str, &Value) -> (u16, Value) + Send + Sync + 'static,
    {
        use std::sync::{Arc, Mutex};

        let captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
        let cap = Arc::clone(&captured);
        let handler = Arc::new(handler);
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let cap = Arc::clone(&cap);
            let handler = Arc::clone(&handler);
            async move {
                let method = req.method().as_str().to_string();
                let path_and_query = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| req.uri().path().to_string());
                let bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                    .await
                    .unwrap_or_default();
                let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                if path_and_query != "/health" {
                    cap.lock().unwrap().push((
                        method.clone(),
                        path_and_query.clone(),
                        body.clone(),
                    ));
                }
                let (status, resp) = if path_and_query == "/health" {
                    (200, json!({"ok": true}))
                } else {
                    handler(&method, &path_and_query, &body)
                };
                let resp_bytes = serde_json::to_vec(&resp).unwrap();
                axum::response::Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(resp_bytes))
                    .unwrap()
            }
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

        (format!("http://{addr}"), tx, captured)
    }

    #[tokio::test]
    async fn send_routes_signed_public_without_fallback() {
        let (url, _shutdown, captured) = start_routing_mock_server(|_method, path, _body| {
            assert_eq!(path, "/groups/pub-1/send");
            (200, json!({"ok": true, "msg_id": "m1"}))
        })
        .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        send(
            &client,
            "pub-1",
            "hello public",
            None,
            None,
            None,
            &[],
            None,
        )
        .await
        .unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].0, "POST");
        assert_eq!(reqs[0].1, "/groups/pub-1/send");
        assert_eq!(reqs[0].2, json!({"body": "hello public"}));
    }

    #[tokio::test]
    async fn send_falls_back_to_secure_send_for_mls_encrypted() {
        let (url, _shutdown, captured) = start_routing_mock_server(|_method, path, _body| {
            if path == "/groups/enc-1/send" {
                (
                    400,
                    json!({"ok": false, "error": "group is not SignedPublic — use /groups/:id/secure/encrypt"}),
                )
            } else if path == "/groups/enc-1/secure/send" {
                (200, json!({"ok": true, "group_id": "stable-1", "secret_epoch": 2}))
            } else {
                (404, json!({"error": "unexpected path"}))
            }
        })
        .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        let mentions = vec!["ab".repeat(32)];
        send(
            &client,
            "enc-1",
            "hello encrypted",
            None,
            None,
            None,
            &mentions,
            None,
        )
        .await
        .unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert_eq!(reqs[0].1, "/groups/enc-1/send");
        assert_eq!(reqs[1].0, "POST");
        assert_eq!(reqs[1].1, "/groups/enc-1/secure/send");
        assert_eq!(
            reqs[1].2,
            json!({"body": "hello encrypted", "mentions": mentions})
        );
    }

    #[tokio::test]
    async fn send_mls_encrypted_rejects_public_only_flags() {
        let (url, _shutdown, captured) = start_routing_mock_server(|_method, path, _body| {
            if path == "/groups/enc-1/send" {
                (
                    400,
                    json!({"ok": false, "error": "group is not SignedPublic — use /groups/:id/secure/encrypt"}),
                )
            } else {
                panic!("unexpected fallback request to {path}");
            }
        })
        .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        for (kind, root, reply_to, digest) in [
            (Some("announcement"), None, None, None),
            (None, Some("aa".repeat(32)), None, None),
            (None, None, Some("bb".repeat(32)), None),
            (None, None, None, Some("cc".repeat(32))),
        ] {
            let err = send(
                &client,
                "enc-1",
                "hi",
                kind,
                root.as_deref(),
                reply_to.as_deref(),
                &[],
                digest.as_deref(),
            )
            .await
            .unwrap_err();
            let msg = err.to_string();
            assert!(
                msg.contains("encrypted Spaces") && msg.contains("--thread-root"),
                "unexpected error: {msg}"
            );
        }
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 4);
        assert!(reqs.iter().all(|(_, path, _)| path == "/groups/enc-1/send"));
    }

    #[tokio::test]
    async fn messages_falls_back_to_history_for_mls_encrypted_and_decodes_envelopes() {
        use base64::Engine as _;

        let rider_env = json!({
            "version": 1,
            "content_type": "application/x0x-secure-group-msg+json",
            "body": "secret via rider",
            "mentions": ["11".repeat(32)],
            "sender_daemon_id": "22".repeat(32),
            "sent_at_ms": 1500_u64,
            "rider_provenance": { "sub_agent_id": "33".repeat(32) }
        });
        let daemon_env = json!({
            "version": 1,
            "content_type": "application/x0x-secure-group-msg+json",
            "body": "secret via daemon",
            "mentions": [],
            "sender_daemon_id": "44".repeat(32),
            "sent_at_ms": 1200_u64
        });
        let too_new_env = json!({
            "version": 1,
            "content_type": "application/x0x-secure-group-msg+json",
            "body": "too new for before filter",
            "mentions": [],
            "sender_daemon_id": "44".repeat(32),
            "sent_at_ms": 2000_u64
        });

        let b64 = base64::engine::general_purpose::STANDARD;
        let history_payload = json!({
            "ok": true,
            "count": 6,
            "records": [
                {
                    "msg_id": "m-group-card",
                    "provenance": "VerifiedEnvelope",
                    "replace_key": "group-card:stable-group-99",
                    "author_agent": "44".repeat(32),
                    "sent_at_ms": 1300,
                    "direction": "Inbound",
                    "payload": b64.encode(br#"{"group_id":"stable-group-99","name":"Secret Space"}"#),
                },
                {
                    "msg_id": "m-too-new",
                    "provenance": "LocalAppDecrypt",
                    "author_agent": "44".repeat(32),
                    "sent_at_ms": 2000,
                    "direction": "Inbound",
                    "payload": b64.encode(serde_json::to_vec(&too_new_env).unwrap()),
                },
                {
                    "msg_id": "m-rider",
                    "provenance": "LocalAppDecrypt",
                    "author_agent": "22".repeat(32),
                    "sent_at_ms": 1500,
                    "direction": "Inbound",
                    "payload": b64.encode(serde_json::to_vec(&rider_env).unwrap()),
                },
                {
                    "msg_id": "m-daemon",
                    "provenance": "LocalAppDecrypt",
                    "author_agent": null,
                    "sent_at_ms": 1200,
                    "direction": "Outbound",
                    "payload": b64.encode(serde_json::to_vec(&daemon_env).unwrap()),
                },
                {
                    "msg_id": "m-raw-utf8",
                    "provenance": "LocalAppDecrypt",
                    "author_agent": "55".repeat(32),
                    "sent_at_ms": 1100,
                    "direction": "Inbound",
                    "payload": b64.encode(b"plain encrypted text"),
                },
                {
                    "msg_id": "m-raw-bin",
                    "provenance": "LocalAppDecrypt",
                    "author_agent": "66".repeat(32),
                    "sent_at_ms": 1000,
                    "direction": "Inbound",
                    "payload": b64.encode([0xff_u8, 0x00, 0xfe]),
                },
            ]
        });

        let history_clone = history_payload.clone();
        let (url, _shutdown, captured) = start_routing_mock_server(move |_method, path, _body| {
            if path.starts_with("/groups/alias-1/messages") {
                (
                    400,
                    json!({"ok": false, "error": "MlsEncrypted groups do not publish a plaintext message history"}),
                )
            } else if path == "/groups/alias-1" {
                (
                    200,
                    json!({
                        "ok": true,
                        "group_id": "mls-alias-1",
                        "stable_group_id": "stable-group-99"
                    }),
                )
            } else if path.starts_with("/history") {
                (200, history_clone.clone())
            } else {
                (404, json!({"error": "not found"}))
            }
        })
        .await;

        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();
        messages(&client, "alias-1", None, Some(10), Some(2000))
            .await
            .unwrap();

        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs[0].1, "/groups/alias-1/messages?limit=10&before=2000");
        assert_eq!(reqs[1].1, "/groups/alias-1");
        assert!(reqs[2].1.starts_with("/history?"));
        let parsed_url = reqwest::Url::parse(&format!("http://localhost{}", reqs[2].1)).unwrap();
        let params: std::collections::BTreeMap<String, String> = parsed_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            params.get("scope").map(String::as_str),
            Some("group:stable-group-99")
        );
        assert_eq!(params.get("limit").map(String::as_str), Some("10"));
        assert_eq!(params.get("until_ms").map(String::as_str), Some("1999"));

        let out =
            format_encrypted_history_response("stable-group-99", &history_payload, Some(2000));
        assert_eq!(out["ok"], true);
        assert_eq!(out["group_id"], "stable-group-99");
        assert_eq!(out["encrypted"], true);
        assert_eq!(out["count"], 4);
        let msgs = out["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["msg_id"], "m-rider");
        assert_eq!(msgs[0]["body"], "secret via rider");
        assert_eq!(msgs[0]["author"], "33".repeat(32));
        assert_eq!(msgs[0]["mentions"], json!(["11".repeat(32)]));
        assert_eq!(msgs[0]["timestamp"], 1500);
        assert_eq!(msgs[0]["direction"], "Inbound");

        assert_eq!(msgs[1]["msg_id"], "m-daemon");
        assert_eq!(msgs[1]["body"], "secret via daemon");
        assert_eq!(msgs[1]["author"], "44".repeat(32));
        assert_eq!(msgs[1]["timestamp"], 1200);
        assert_eq!(msgs[1]["direction"], "Outbound");

        assert_eq!(msgs[2]["msg_id"], "m-raw-utf8");
        assert_eq!(msgs[2]["body"], "plain encrypted text");
        assert_eq!(msgs[2]["author"], "55".repeat(32));
        assert_eq!(msgs[2]["timestamp"], 1100);

        assert_eq!(msgs[3]["msg_id"], "m-raw-bin");
        assert_eq!(msgs[3]["payload_b64"], b64.encode([0xff_u8, 0x00, 0xfe]));
        assert_eq!(msgs[3]["author"], "66".repeat(32));
        assert_eq!(msgs[3]["timestamp"], 1000);
    }

    #[tokio::test]
    async fn messages_mls_encrypted_falls_back_to_input_id_and_rejects_thread_root() {
        let (url, _shutdown, captured) = start_routing_mock_server(|_method, path, _body| {
            if path.starts_with("/groups/enc-2/messages") {
                (
                    400,
                    json!({"ok": false, "error": "MlsEncrypted groups do not publish a plaintext message history"}),
                )
            } else if path == "/groups/enc-2" {
                (404, json!({"error": "group not found"}))
            } else if path.starts_with("/history") {
                (200, json!({"ok": true, "count": 0, "records": []}))
            } else {
                (404, json!({"error": "unexpected"}))
            }
        })
        .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        let err = messages(&client, "enc-2", Some(&"aa".repeat(32)), None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--thread-root"));

        messages(&client, "enc-2", None, None, None).await.unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 4);
        assert!(reqs[0].1.starts_with("/groups/enc-2/messages?thread_root="));
        assert_eq!(reqs[1].1, "/groups/enc-2/messages");
        assert_eq!(reqs[2].1, "/groups/enc-2");
        assert_eq!(reqs[3].1, "/history?scope=group%3Aenc-2");
    }

    #[tokio::test]
    async fn messages_mls_encrypted_falls_back_to_group_id_when_stable_group_id_absent() {
        let (url, _shutdown, captured) = start_routing_mock_server(|_method, path, _body| {
            if path.starts_with("/groups/alias-2/messages") {
                (
                    400,
                    json!({"ok": false, "error": "MlsEncrypted groups do not publish a plaintext message history"}),
                )
            } else if path == "/groups/alias-2" {
                (200, json!({"ok": true, "group_id": "legacy-group-2"}))
            } else if path.starts_with("/history") {
                (200, json!({"ok": true, "count": 0, "records": []}))
            } else {
                (404, json!({"error": "unexpected"}))
            }
        })
        .await;
        let client = DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).unwrap();

        messages(&client, "alias-2", None, None, None)
            .await
            .unwrap();
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        assert_eq!(reqs[0].1, "/groups/alias-2/messages");
        assert_eq!(reqs[1].1, "/groups/alias-2");
        assert_eq!(reqs[2].1, "/history?scope=group%3Alegacy-group-2");
    }

    #[test]
    fn format_encrypted_history_response_decodes_and_filters() {
        use base64::Engine as _;

        let b64 = base64::engine::general_purpose::STANDARD;
        let env = json!({
            "version": 1,
            "content_type": "application/x0x-secure-group-msg+json",
            "body": "hello space",
            "mentions": ["aa".repeat(32)],
            "sender_daemon_id": "bb".repeat(32),
            "sent_at_ms": 500_u64,
        });
        let resp = json!({
            "ok": true,
            "records": [
                {
                    "msg_id": "m-card",
                    "provenance": "VerifiedEnvelope",
                    "replace_key": "group-card:stable-1",
                    "author_agent": "cc".repeat(32),
                    "sent_at_ms": 400,
                    "direction": "Inbound",
                    "payload": b64.encode(br#"{"group_id":"stable-1"}"#),
                },
                {
                    "msg_id": "m-skip",
                    "provenance": "LocalAppDecrypt",
                    "author_agent": "cc".repeat(32),
                    "sent_at_ms": 600,
                    "direction": "Inbound",
                    "payload": b64.encode(b"at-cutoff"),
                },
                {
                    "msg_id": "m-keep",
                    "provenance": "LocalAppDecrypt",
                    "author_agent": null,
                    "sent_at_ms": 500,
                    "direction": "Outbound",
                    "payload": b64.encode(serde_json::to_vec(&env).unwrap()),
                }
            ]
        });

        let out = format_encrypted_history_response("stable-1", &resp, Some(600));
        assert_eq!(out["ok"], true);
        assert_eq!(out["group_id"], "stable-1");
        assert_eq!(out["encrypted"], true);
        assert_eq!(out["count"], 1);
        assert_eq!(out["messages"][0]["msg_id"], "m-keep");
        assert_eq!(out["messages"][0]["body"], "hello space");
        assert_eq!(out["messages"][0]["author"], "bb".repeat(32));
        assert_eq!(out["messages"][0]["mentions"], json!(["aa".repeat(32)]));
        assert_eq!(out["messages"][0]["timestamp"], 500);
        assert_eq!(out["messages"][0]["direction"], "Outbound");
    }
}
