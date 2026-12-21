//! `x0x grant issue|list|revoke|received|renew|data` — ADR-0070 §2 share grants.

use crate::cli::{encode_segment, print_value, DaemonClient, OutputFormat};
use anyhow::Result;

/// Default DM grant lifetime (90 days, matching the protocol maximum).
pub const DEFAULT_DM_GRANT_TTL_SECS: u64 = x0x_client::MAX_SHARE_GRANT_LIFETIME_SECS;

/// Exact CLI command for opting a daemon into announcing its user identity.
pub const ANNOUNCE_CONSENT_HINT_CMD: &str = "x0x announce --include-user --consent";

/// `x0x grant issue GRANT_JSON` — GRANT_JSON is the `POST /grants` body
/// (literal, `@path` or a bare path, or `-` for stdin), e.g.
/// `{"grantee_user":"<hex>","agents":["<hex>"],"caps":["dm",{"connect":{"ports":[22]}}],"ttl_secs":86400}`.
pub async fn issue(client: &DaemonClient, grant_json: &str, no_names: bool) -> Result<()> {
    let body = issue_body(grant_json, no_names)?;
    let resp = client.post("/grants", &body).await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x grant dm (--user USER_ID | --agent AGENT_ID) [--ttl-secs N] [--deliver-to AGENT]... [--harness LABEL]... [--announce] [--no-names]`
/// — issue a `dm` ShareGrant covering all of this owner's certified daemons,
/// plus any local harnesses specified via `--harness`.
#[allow(clippy::too_many_arguments)]
pub async fn dm(
    client: &DaemonClient,
    user: Option<&str>,
    agent: Option<&str>,
    ttl_secs: Option<u64>,
    deliver_to: &[String],
    harnesses: &[String],
    announce: bool,
    no_names: bool,
) -> Result<()> {
    let grantee_desc = match (user, agent) {
        (Some(u), None) => format!("user {u}"),
        (None, Some(a)) => format!("agent {a}"),
        _ => anyhow::bail!("set exactly one of --user or --agent"),
    };
    let resolved_harnesses = client.resolve_harnesses(harnesses).await?;
    let harness_ids: Vec<String> = resolved_harnesses
        .iter()
        .map(|h| h.sub_agent_id.clone())
        .collect();
    let body = dm_body(user, agent, ttl_secs, deliver_to, &harness_ids, no_names)?;
    if announce {
        let announce_body = serde_json::json!({
            "include_user_identity": true,
            "human_consent": true,
        });
        client.post("/announce", &announce_body).await?;
    }
    let resp = client.post("/grants", &body).await?;
    print_value(client.format(), &resp);
    if !client.dumping_requests() {
        let (wakeable_line, disabled_line) =
            format_dm_grant_harness_wake_lines(&grantee_desc, &resolved_harnesses);
        let peer_dm_lines = if resolved_harnesses.is_empty() {
            Vec::new()
        } else {
            let daemon_id = client
                .get("/agent")
                .await
                .ok()
                .and_then(|v| {
                    v.get("agent_id")
                        .and_then(|id| id.as_str())
                        .map(str::to_string)
                })
                .or_else(|| resolve_daemon_agent_id_fallback(&resp, &harness_ids));
            format_dm_grant_peer_dm_commands(daemon_id.as_deref(), &resolved_harnesses)
        };
        match client.format() {
            OutputFormat::Text => {
                if let Some(line) = wakeable_line {
                    println!("{line}");
                }
                for line in peer_dm_lines {
                    println!("{line}");
                }
                if let Some(note) = disabled_line {
                    eprintln!("{note}");
                }
                if let Some(released) = resp
                    .get("released_count")
                    .and_then(|v| v.as_u64())
                    .filter(|&n| n > 0)
                {
                    println!(
                        "Released {released} queued DM request(s) from newly admitted sender(s)."
                    );
                }
            }
            OutputFormat::Json => {
                if let Some(line) = wakeable_line {
                    eprintln!("{line}");
                }
                for line in peer_dm_lines {
                    eprintln!("{line}");
                }
                if let Some(note) = disabled_line {
                    eprintln!("{note}");
                }
            }
        }
        if has_rider_excluded(&resp) {
            let mut harness_labels: std::collections::HashMap<String, String> = resolved_harnesses
                .iter()
                .map(|h| (h.sub_agent_id.clone(), h.label.clone()))
                .collect();
            if let Ok(listed) = client.get("/owner/harnesses").await {
                if let Some(entries) = listed.get("harnesses").and_then(|v| v.as_array()) {
                    for entry in entries {
                        if let (Some(sub_id), Some(label)) = (
                            entry
                                .get("sub_agent_id")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty()),
                            entry
                                .get("label")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty()),
                        ) {
                            harness_labels
                                .entry(sub_id.to_string())
                                .or_insert_with(|| label.to_string());
                        }
                    }
                }
            }
            for hint in format_dm_grant_rider_excluded_hints(&resp, user, agent, &harness_labels) {
                eprintln!("{hint}");
            }
        }
    }
    for hint in format_dm_grant_stderr_hints(&resp, user.is_some()) {
        eprintln!("{hint}");
    }
    Ok(())
}

/// Build the `POST /grants` body for `x0x grant dm`.
pub fn dm_body(
    user: Option<&str>,
    agent: Option<&str>,
    ttl_secs: Option<u64>,
    deliver_to: &[String],
    extra_agents: &[String],
    no_names: bool,
) -> Result<serde_json::Value> {
    let mut body = serde_json::Map::new();
    match (user, agent) {
        (Some(u), None) => {
            body.insert("grantee_user".to_string(), serde_json::json!(u));
        }
        (None, Some(a)) => {
            body.insert("grantee_agent".to_string(), serde_json::json!(a));
        }
        _ => anyhow::bail!("set exactly one of --user or --agent"),
    }
    body.insert("all_own_agents".to_string(), serde_json::json!(true));
    if !extra_agents.is_empty() {
        body.insert("agents".to_string(), serde_json::json!(extra_agents));
    }
    body.insert("caps".to_string(), serde_json::json!(["dm"]));
    body.insert(
        "ttl_secs".to_string(),
        serde_json::json!(ttl_secs.unwrap_or(DEFAULT_DM_GRANT_TTL_SECS)),
    );
    if !deliver_to.is_empty() {
        body.insert("deliver_to".to_string(), serde_json::json!(deliver_to));
    }
    if no_names {
        body.insert("include_names".to_string(), serde_json::json!(false));
    }
    Ok(serde_json::Value::Object(body))
}

/// Format wake-eligibility summary lines for local harnesses included in
/// `x0x grant dm --harness`.
pub fn format_dm_grant_harness_wake_lines(
    grantee_desc: &str,
    harnesses: &[x0x_client::ResolvedHarness],
) -> (Option<String>, Option<String>) {
    if harnesses.is_empty() {
        return (None, None);
    }
    let fmt_item = |h: &x0x_client::ResolvedHarness| format!("{} ({})", h.label, h.sub_agent_id);
    let wakeable: Vec<String> = harnesses
        .iter()
        .filter(|h| h.is_foreign_wake_enabled())
        .map(fmt_item)
        .collect();
    let master_off: Vec<String> = harnesses
        .iter()
        .filter(|h| h.allow_foreign_wake == Some(false))
        .map(fmt_item)
        .collect();
    let profile_off: Vec<String> = harnesses
        .iter()
        .filter(|h| {
            h.allow_foreign_wake == Some(true)
                && h.foreign_wake_profile.as_deref() != Some("text_only")
        })
        .map(fmt_item)
        .collect();
    let unknown: Vec<String> = harnesses
        .iter()
        .filter(|h| h.allow_foreign_wake.is_none())
        .map(fmt_item)
        .collect();
    let wakeable_line = (!wakeable.is_empty()).then(|| {
        format!(
            "Harnesses now wakeable by {grantee_desc} via this DM grant: {}",
            wakeable.join(", ")
        )
    });
    let mut notes = Vec::new();
    if !master_off.is_empty() {
        notes.push(format!(
            "note: local harness(es) included in grant but allow_foreign_wake is off: {} (re-enrol with `x0x harness enrol <label> --allow-foreign-wake --foreign-wake-profile text-only`)",
            master_off.join(", ")
        ));
    }
    if !profile_off.is_empty() {
        notes.push(format!(
            "note: local harness(es) included in grant but foreign_wake_profile is not text_only: {} (enable with `x0x harness foreign-wake <label> text-only`)",
            profile_off.join(", ")
        ));
    }
    if !unknown.is_empty() {
        notes.push(format!(
            "note: local harness(es) included in grant but daemon did not report foreign wake status: {} (verify with `x0x harness list`)",
            unknown.join(", ")
        ));
    }
    let disabled_line = (!notes.is_empty()).then(|| notes.join("\n"));
    (wakeable_line, disabled_line)
}

fn has_rider_excluded(resp: &serde_json::Value) -> bool {
    resp.get("skipped_agents")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|entry| entry.get("reason").and_then(|r| r.as_str()) == Some("rider_excluded"))
        })
}

fn resolve_daemon_agent_id_fallback(
    resp: &serde_json::Value,
    harness_ids: &[String],
) -> Option<String> {
    let candidates: Vec<&str> = resp
        .get("grant")
        .and_then(|g| g.get("agents"))
        .and_then(|v| v.as_array())?
        .iter()
        .filter_map(|v| v.as_str())
        .filter(|id| !id.is_empty() && !harness_ids.iter().any(|h| h == id))
        .collect();
    if candidates.len() == 1 {
        Some(candidates[0].to_string())
    } else {
        None
    }
}

/// Format exact `x0x harness dm` commands the grantee should run to DM each
/// granted local harness.
pub fn format_dm_grant_peer_dm_commands(
    daemon_agent_id: Option<&str>,
    harnesses: &[x0x_client::ResolvedHarness],
) -> Vec<String> {
    let daemon_id = daemon_agent_id
        .filter(|s| !s.is_empty())
        .unwrap_or("<daemon_agent_id>");
    harnesses
        .iter()
        .map(|h| {
            let sub_id = if h.sub_agent_id.is_empty() {
                "<sub_agent_id>"
            } else {
                h.sub_agent_id.as_str()
            };
            format!(
                "Peer command to DM harness {}: x0x harness dm --as <their-label> {daemon_id} {sub_id} \"<message>\"",
                h.label
            )
        })
        .collect()
}

/// Format actionable next-step hints when `skipped_agents` contains
/// `rider_excluded` entries (enrolled harnesses excluded from a daemon-only
/// `x0x grant dm`).
pub fn format_dm_grant_rider_excluded_hints(
    resp: &serde_json::Value,
    user: Option<&str>,
    agent: Option<&str>,
    harness_labels: &std::collections::HashMap<String, String>,
) -> Vec<String> {
    let excluded_ids: Vec<&str> = resp
        .get("skipped_agents")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter(|entry| entry.get("reason").and_then(|r| r.as_str()) == Some("rider_excluded"))
        .filter_map(|entry| entry.get("agent_id").and_then(|id| id.as_str()))
        .filter(|id| !id.is_empty())
        .collect();
    if excluded_ids.is_empty() {
        return Vec::new();
    }
    let grantee_flag = match (user, agent) {
        (Some(u), None) if !u.is_empty() => format!("--user {u}"),
        (None, Some(a)) if !a.is_empty() => format!("--agent {a}"),
        _ => {
            if let Some(u) = resp
                .get("grant")
                .and_then(|g| g.get("grantee"))
                .and_then(|g| g.get("user"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                format!("--user {u}")
            } else if let Some(a) = resp
                .get("grant")
                .and_then(|g| g.get("grantee"))
                .and_then(|g| g.get("agent"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                format!("--agent {a}")
            } else {
                "--user <uid>".to_string()
            }
        }
    };
    let mut matched_labels: Vec<String> = Vec::new();
    let mut unmatched_ids: Vec<&str> = Vec::new();
    for id in excluded_ids {
        if let Some(label) = harness_labels.get(id) {
            if !matched_labels.contains(label) {
                matched_labels.push(label.clone());
            }
        } else {
            unmatched_ids.push(id);
        }
    }
    let mut hints = Vec::new();
    if !matched_labels.is_empty() {
        let harness_flags = matched_labels
            .iter()
            .map(|l| format!("--harness {l}"))
            .collect::<Vec<_>>()
            .join(" ");
        hints.push(format!(
            "hint: enrolled harness(es) excluded from this daemon-only DM grant (reason: rider_excluded): {}. The peer can DM the daemon but cannot wake {} until granted; run: x0x grant dm {grantee_flag} {harness_flags} (note: --harness takes the harness label from `x0x harness list`, not the daemon display name)",
            matched_labels.join(", "),
            matched_labels.join(", "),
        ));
    }
    if !unmatched_ids.is_empty() {
        hints.push(format!(
            "hint: rider agent(s) excluded from this daemon-only DM grant (reason: rider_excluded): {}. The peer can DM the daemon but cannot wake a harness until it is granted; run: x0x grant dm {grantee_flag} --harness <label> (find the harness label with `x0x harness list`, not the daemon display name)",
            unmatched_ids.join(", "),
        ));
    }
    hints
}

/// Actionable stderr hints for `x0x grant dm` when the local daemon or any
/// skipped own daemon has not yet announced its user identity, or when a peer
/// grant notice is queued waiting for the recipient's capability advert.
/// Empty `delivery` is never reported as an error because `User` grant
/// enforcement happens on the issuer's side.
pub fn format_dm_grant_stderr_hints(
    resp: &serde_json::Value,
    is_user_grantee: bool,
) -> Vec<String> {
    let mut hints = Vec::new();
    if is_user_grantee && resp.get("user_identity_consented") == Some(&serde_json::json!(false)) {
        hints.push(format!(
            "hint: this daemon has not consented to announce its user identity; run `{ANNOUNCE_CONSENT_HINT_CMD}` on each of your daemons so peers can verify your certificate"
        ));
    }
    let uncached_own: Vec<&str> = resp
        .get("skipped_agents")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.get("reason").and_then(|r| r.as_str()) == Some("certificate_not_in_cache")
        })
        .filter_map(|entry| entry.get("agent_id").and_then(|id| id.as_str()))
        .collect();
    if !uncached_own.is_empty() {
        hints.push(format!(
            "hint: skipped own daemon(s) missing cached certificates ({}); run `{ANNOUNCE_CONSENT_HINT_CMD}` on each of them and re-run `x0x grant dm`",
            uncached_own.join(", ")
        ));
    }
    let pending_cap: Vec<&str> = resp
        .get("delivery")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter(|entry| {
            entry.get("delivered").and_then(|v| v.as_bool()) == Some(false)
                && entry.get("queued").and_then(|v| v.as_bool()) == Some(true)
                && entry
                    .get("error")
                    .and_then(|v| v.as_str())
                    .is_some_and(|e| e.contains("recipient_capability_pending"))
        })
        .filter_map(|entry| entry.get("agent").and_then(|v| v.as_str()))
        .filter(|id| !id.is_empty())
        .collect();
    let has_pending_cap_entry =
        resp.get("delivery")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| {
                arr.iter().any(|entry| {
                    entry.get("delivered").and_then(|v| v.as_bool()) == Some(false)
                        && entry.get("queued").and_then(|v| v.as_bool()) == Some(true)
                        && entry
                            .get("error")
                            .and_then(|v| v.as_str())
                            .is_some_and(|e| e.contains("recipient_capability_pending"))
                })
            });
    if has_pending_cap_entry {
        if pending_cap.is_empty() {
            hints.push(
                "hint: local grant is active now; peer notice is queued for automatic delivery (waiting for the peer's capability advert — no action needed)".to_string(),
            );
        } else {
            hints.push(format!(
                "hint: local grant is active now; peer notice to {} is queued for automatic delivery (waiting for the peer's capability advert — no action needed)",
                pending_cap.join(", ")
            ));
        }
    }
    hints
}

/// `x0x grant list` — grants this install's owner issued, with status.
pub async fn list(client: &DaemonClient) -> Result<()> {
    let resp = client.get("/grants").await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x grant revoke GRANT_ID` — revoke with the owner key.
pub async fn revoke(client: &DaemonClient, grant_id: &str) -> Result<()> {
    let resp = client
        .delete(&format!("/grants/{}", encode_segment(grant_id)?))
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x grant received` — grants that name this install as grantee.
pub async fn received(client: &DaemonClient) -> Result<()> {
    let resp = client.get("/grants/received").await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x grant data AGENT GROUP STORE [KEY]` — read a store on a granted
/// agent through a received `ShareCap::Data` grant (#1094): its keys, or
/// one value when KEY is given.
pub async fn data(
    client: &DaemonClient,
    agent: &str,
    group: &str,
    store: &str,
    key: Option<&str>,
) -> Result<()> {
    let resp = client
        .get(&granted_store_path(agent, group, store, key)?)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x grant data put AGENT GROUP STORE KEY VALUE [--content-type T]` —
/// set one value of a store on a granted agent through a received `rw`
/// `ShareCap::Data` grant (#1094 D2).
pub async fn data_put(
    client: &DaemonClient,
    agent: &str,
    group: &str,
    store: &str,
    key: &str,
    value: &str,
    content_type: Option<&str>,
) -> Result<()> {
    use base64::Engine;
    let mut body = serde_json::json!({
        "value": base64::engine::general_purpose::STANDARD.encode(value.as_bytes()),
    });
    if let Some(ct) = content_type {
        body["content_type"] = serde_json::Value::String(ct.to_string());
    }
    let resp = client
        .put(&granted_store_path(agent, group, store, Some(key))?, &body)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// `x0x grant data rm AGENT GROUP STORE KEY` — remove one key of a store
/// on a granted agent through a received `rw` `ShareCap::Data` grant
/// (#1094 D2).
pub async fn data_rm(
    client: &DaemonClient,
    agent: &str,
    group: &str,
    store: &str,
    key: &str,
) -> Result<()> {
    let resp = client
        .delete(&granted_store_path(agent, group, store, Some(key))?)
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// The `/grants/data/...` path for a store, or for one key of it. Each
/// part is one percent-encoded path segment.
///
/// # Errors
///
/// A part that is empty, `.` or `..` (see [`encode_segment`]).
fn granted_store_path(agent: &str, group: &str, store: &str, key: Option<&str>) -> Result<String> {
    let mut path = String::from("/grants/data");
    for segment in [agent, group, store].into_iter().chain(key) {
        path.push('/');
        path.push_str(&encode_segment(segment)?);
    }
    Ok(path)
}

/// `x0x grant renew GRANT_ID [--ttl-secs N] [--deliver-to AGENT]... [--no-names]` — renew an
/// issued grant (#1350): a new grant, valid from now for at most 90 days.
pub async fn renew(
    client: &DaemonClient,
    grant_id: &str,
    ttl_secs: Option<u64>,
    deliver_to: &[String],
    no_names: bool,
) -> Result<()> {
    let resp = client
        .post(
            &format!("/grants/{}/renew", encode_segment(grant_id)?),
            &renew_body(ttl_secs, deliver_to, no_names),
        )
        .await?;
    print_value(client.format(), &resp);
    Ok(())
}

/// The `POST /grants/:id/renew` body: only the fields the user set, so the
/// daemon's defaults apply to the rest.
fn renew_body(ttl_secs: Option<u64>, deliver_to: &[String], no_names: bool) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    if let Some(ttl) = ttl_secs {
        body.insert("ttl_secs".to_string(), serde_json::json!(ttl));
    }
    if !deliver_to.is_empty() {
        body.insert("deliver_to".to_string(), serde_json::json!(deliver_to));
    }
    if no_names {
        body.insert("include_names".to_string(), serde_json::json!(false));
    }
    serde_json::Value::Object(body)
}

/// The `POST /grants` body for `x0x grant issue`: GRANT_JSON as given, with
/// `include_names: false` added for `--no-names` (ADR 0079).
fn issue_body(grant_json: &str, no_names: bool) -> Result<serde_json::Value> {
    let mut body = read_json_arg(grant_json)?;
    if no_names {
        let obj = body
            .as_object_mut()
            .ok_or_else(|| anyhow::anyhow!("--no-names needs a JSON object grant body"))?;
        obj.insert("include_names".to_string(), serde_json::json!(false));
    }
    Ok(body)
}

fn read_json_arg(spec: &str) -> Result<serde_json::Value> {
    let text = if spec == "-" {
        use std::io::Read;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| anyhow::anyhow!("stdin read failed: {e}"))?;
        buf
    } else if spec.trim_start().starts_with(['{', '[']) {
        spec.to_string()
    } else {
        // `@path` or a bare path: every other `*_JSON` CLI argument is a file.
        let path = spec.strip_prefix('@').unwrap_or(spec);
        std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("read {path}: {e}"))?
    };
    serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("grant JSON parse: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_json_literal_parses_and_garbage_is_rejected() {
        let v = read_json_arg(r#"{"agents":["aa"],"caps":["dm"],"ttl_secs":60}"#)
            .expect("literal parses");
        assert_eq!(v["caps"][0], "dm");
        assert!(read_json_arg("{not json").is_err());
    }

    /// WHY (ADR 0079, #1831 review): `--no-names` sets
    /// `include_names: false` in the body and overrides a `true` in
    /// GRANT_JSON; without the flag the body is sent as given, so the
    /// daemon's default (`true`) applies. A non-object body is refused.
    #[test]
    fn no_names_sets_include_names_false_in_the_body() {
        let grant = r#"{"agents":["aa"],"caps":["dm"],"ttl_secs":60}"#;
        let body = issue_body(grant, true).expect("body");
        assert_eq!(body["include_names"], serde_json::json!(false));
        assert_eq!(body["caps"][0], "dm");
        let body = issue_body(grant, false).expect("body");
        assert!(body.get("include_names").is_none(), "{body}");
        let explicit = r#"{"agents":["aa"],"caps":["dm"],"ttl_secs":60,"include_names":true}"#;
        assert_eq!(
            issue_body(explicit, true).expect("body")["include_names"],
            serde_json::json!(false)
        );
        assert!(issue_body("[1,2]", true).is_err());
    }

    /// WHY (#1350): `grant renew` sends only the fields the user set, so
    /// the daemon's defaults (90 days, names included) apply otherwise.
    #[test]
    fn renew_body_sends_only_set_fields() {
        assert_eq!(renew_body(None, &[], false), serde_json::json!({}));
        assert_eq!(
            renew_body(Some(600), &["aa".to_string()], true),
            serde_json::json!({"ttl_secs": 600, "deliver_to": ["aa"], "include_names": false})
        );
    }

    #[test]
    fn grant_json_bare_path_is_read_like_other_json_file_args() {
        // Scripts pass a file path, as for every other `*_JSON` argument;
        // treating it as literal JSON made `grant issue grant.json` fail.
        let p = std::env::temp_dir().join(format!("x0x-grant-{}.json", std::process::id()));
        std::fs::write(&p, r#"{"caps":["dm"]}"#).expect("write");
        let s = p.display().to_string();
        assert_eq!(read_json_arg(&s).expect("bare path")["caps"][0], "dm");
        assert_eq!(
            read_json_arg(&format!("@{s}")).expect("@path")["caps"][0],
            "dm"
        );
        let _ = std::fs::remove_file(&p);
        assert!(read_json_arg("/nonexistent/x0x-grant.json").is_err());
    }

    /// WHY (#1953 review): each path part is one percent-encoded segment.
    /// A raw `#` or `?` cut the key, so `put`/`rm` changed the wrong key.
    #[test]
    fn granted_store_path_encodes_each_segment() {
        let path = |key| granted_store_path("aa", "g1", "scratch", Some(key)).expect("path");
        assert_eq!(path("note"), "/grants/data/aa/g1/scratch/note");
        assert_eq!(
            path("note#draft"),
            "/grants/data/aa/g1/scratch/note%23draft"
        );
        assert_eq!(path("a?b"), "/grants/data/aa/g1/scratch/a%3Fb");
        assert_eq!(path("a/b"), "/grants/data/aa/g1/scratch/a%2Fb");
        assert_eq!(path("a b"), "/grants/data/aa/g1/scratch/a%20b");
        assert_eq!(path("100%"), "/grants/data/aa/g1/scratch/100%25");
        assert_eq!(path("-._~"), "/grants/data/aa/g1/scratch/-._~");
        assert_eq!(path("é"), "/grants/data/aa/g1/scratch/%C3%A9");
        assert_eq!(
            granted_store_path("a/a", "g?", "s#", None).expect("path"),
            "/grants/data/a%2Fa/g%3F/s%23"
        );
    }

    /// WHY (review of #1966): a URL client resolves dot segments, encoded
    /// or not, so `grant data rm X .. .. ID` reached `DELETE /grants/ID`
    /// and revoked that grant. An empty, `.` or `..` part is refused before
    /// any request; `...` and a dot inside a part are ordinary text.
    #[test]
    fn dot_and_empty_segments_are_refused() {
        for bad in ["", ".", ".."] {
            assert!(encode_segment(bad).is_err(), "{bad:?}");
            assert!(granted_store_path("aa", bad, "s", None).is_err());
            assert!(granted_store_path("aa", "g", bad, None).is_err());
            assert!(granted_store_path("aa", "g", "s", Some(bad)).is_err());
            assert!(granted_store_path(bad, "g", "s", None).is_err());
        }
        assert!(granted_store_path("X", "..", "..", Some("00ff")).is_err());
        assert_eq!(
            granted_store_path("aa", "...", ".x", Some("a.b")).expect("path"),
            "/grants/data/aa/.../.x/a.b"
        );
        assert_eq!(
            granted_store_path("aa", "g", "s", Some("%2e%2e")).expect("path"),
            "/grants/data/aa/g/s/%252e%252e",
            "an encoded dot in user text stays text"
        );
    }

    /// WHY (review of #1966): what reqwest actually sends. The dot-segment
    /// path the old CLI built resolves to another route; the refused parts
    /// never reach a URL, and every accepted path keeps its five segments.
    #[test]
    fn accepted_paths_do_not_collapse_in_the_url_parser() {
        let base = reqwest::Url::parse("http://127.0.0.1:1").expect("base");
        let old = base.join("/grants/data/X/../../00ff").expect("url");
        assert_eq!(old.path(), "/grants/00ff", "the attack the fix closes");
        for key in ["...", "a.b", "%2e%2e", ".hidden", "a/b", "é"] {
            let path = granted_store_path("aa", "g", "s", Some(key)).expect("path");
            let url = base.join(&path).expect("url");
            assert_eq!(url.path(), path, "{key:?}");
            assert_eq!(url.path_segments().expect("segments").count(), 6);
        }
    }

    /// WHY (#1953 review): end to end, the CLI client sends the encoded
    /// path unchanged (no double encoding of `%`), and the daemon's route
    /// pattern with its `Path` extractor decodes each segment back to the
    /// exact text, a `/` included, for get, put and rm.
    #[tokio::test]
    async fn granted_store_keys_reach_the_route_exactly() {
        use axum::extract::Path;
        use std::sync::{Arc, Mutex};

        type Seen = Arc<Mutex<Vec<(String, [String; 4])>>>;
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let record = |method: &'static str, seen: Seen| {
            move |Path((a, g, s, k)): Path<(String, String, String, String)>| async move {
                seen.lock()
                    .expect("lock")
                    .push((method.to_string(), [a, g, s, k]));
                axum::Json(serde_json::json!({"ok": true}))
            }
        };
        let app = axum::Router::new().route(
            "/grants/data/:agent/:group/:store/:key",
            axum::routing::get(record("GET", Arc::clone(&seen)))
                .put(record("PUT", Arc::clone(&seen)))
                .delete(record("DELETE", Arc::clone(&seen))),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client =
            DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).expect("client");

        let keys = ["note#draft", "a?b=c&d", "a/b", "100%25 é", "plain"];
        for key in keys {
            data(&client, "aa", "g/1", "s#1", Some(key))
                .await
                .expect("get");
            data_put(&client, "aa", "g/1", "s#1", key, "v", None)
                .await
                .expect("put");
            data_rm(&client, "aa", "g/1", "s#1", key).await.expect("rm");
        }
        server.abort();
        let seen = seen.lock().expect("lock").clone();
        assert_eq!(seen.len(), keys.len() * 3, "{seen:?}");
        for (i, (method, parts)) in seen.iter().enumerate() {
            assert_eq!(method, ["GET", "PUT", "DELETE"][i % 3]);
            let want = ["aa", "g/1", "s#1", keys[i / 3]];
            assert_eq!(parts, &want.map(String::from), "{method}");
        }
    }

    #[test]
    fn grant_paths_match_the_registry() {
        // The CLI must hit exactly the registered routes.
        for (cli, path) in [
            ("grant list", "/grants"),
            ("grant issue", "/grants"),
            ("grant revoke", "/grants/:id"),
            ("grant received", "/grants/received"),
            ("grant renew", "/grants/:id/renew"),
            ("grant data keys", "/grants/data/:agent/:group/:store"),
            ("grant data get", "/grants/data/:agent/:group/:store/:key"),
            ("grant data put", "/grants/data/:agent/:group/:store/:key"),
            ("grant data rm", "/grants/data/:agent/:group/:store/:key"),
        ] {
            let ep = x0x_api::api::find_by_cli_name(cli).expect("registered");
            assert_eq!(ep.path, path, "{cli}");
        }
    }

    #[test]
    fn grant_dm_posts_all_own_agents_dm_cap_and_90d_ttl() {
        let user_id = "aa".repeat(32);
        let body = dm_body(Some(&user_id), None, None, &[], &[], false).expect("dm body");
        assert_eq!(
            body,
            serde_json::json!({
                "grantee_user": user_id,
                "all_own_agents": true,
                "caps": ["dm"],
                "ttl_secs": DEFAULT_DM_GRANT_TTL_SECS,
            })
        );
        assert_eq!(DEFAULT_DM_GRANT_TTL_SECS, 7_776_000);

        let agent_id = "bb".repeat(32);
        let extra = "cc".repeat(32);
        let harness_id = "dd".repeat(32);
        let custom = dm_body(
            None,
            Some(&agent_id),
            Some(1200),
            std::slice::from_ref(&extra),
            std::slice::from_ref(&harness_id),
            true,
        )
        .expect("custom dm body");
        assert_eq!(
            custom,
            serde_json::json!({
                "grantee_agent": agent_id,
                "all_own_agents": true,
                "agents": [harness_id],
                "caps": ["dm"],
                "ttl_secs": 1200,
                "deliver_to": [extra],
                "include_names": false,
            })
        );
        assert!(dm_body(None, None, None, &[], &[], false).is_err());
        assert!(dm_body(Some("aa"), Some("bb"), None, &[], &[], false).is_err());
    }

    #[tokio::test]
    async fn grant_dm_announce_flag_calls_announce_before_grant() {
        use axum::extract::State;
        use std::sync::{Arc, Mutex};

        type Log = Arc<Mutex<Vec<(String, serde_json::Value)>>>;
        let log: Log = Arc::new(Mutex::new(Vec::new()));

        let app =
            axum::Router::new()
                .route(
                    "/announce",
                    axum::routing::post(
                        |State(log): State<Log>,
                         axum::Json(body): axum::Json<serde_json::Value>| async move {
                            log.lock()
                                .expect("lock")
                                .push(("/announce".to_string(), body));
                            axum::Json(
                                serde_json::json!({"ok": true, "include_user_identity": true}),
                            )
                        },
                    ),
                )
                .route(
                    "/grants",
                    axum::routing::post(
                        |State(log): State<Log>,
                         axum::Json(body): axum::Json<serde_json::Value>| async move {
                            log.lock()
                                .expect("lock")
                                .push(("/grants".to_string(), body));
                            axum::Json(serde_json::json!({
                                "ok": true,
                                "user_identity_consented": true,
                                "delivery": [],
                            }))
                        },
                    ),
                )
                .with_state(Arc::clone(&log));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client =
            DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).expect("client");

        let user_id = "aa".repeat(32);
        dm(&client, Some(&user_id), None, None, &[], &[], true, false)
            .await
            .expect("dm with announce");
        server.abort();

        let entries = log.lock().expect("lock").clone();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0].0, "/announce");
        assert_eq!(
            entries[0].1,
            serde_json::json!({"include_user_identity": true, "human_consent": true})
        );
        assert_eq!(entries[1].0, "/grants");
        assert_eq!(entries[1].1["grantee_user"], user_id);
        assert_eq!(entries[1].1["all_own_agents"], true);
        assert_eq!(entries[1].1["caps"], serde_json::json!(["dm"]));
    }

    #[tokio::test]
    async fn grant_dm_announce_failure_aborts_before_posting_grant() {
        use axum::extract::State;
        use axum::http::StatusCode;
        use std::sync::{Arc, Mutex};

        type Log = Arc<Mutex<Vec<String>>>;
        let log: Log = Arc::new(Mutex::new(Vec::new()));

        let app = axum::Router::new()
            .route(
                "/announce",
                axum::routing::post(|State(log): State<Log>| async move {
                    log.lock().expect("lock").push("/announce".to_string());
                    (
                        StatusCode::FORBIDDEN,
                        axum::Json(
                            serde_json::json!({"ok": false, "error": "durable token required"}),
                        ),
                    )
                }),
            )
            .route(
                "/grants",
                axum::routing::post(|State(log): State<Log>| async move {
                    log.lock().expect("lock").push("/grants".to_string());
                    axum::Json(serde_json::json!({"ok": true}))
                }),
            )
            .with_state(Arc::clone(&log));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client =
            DaemonClient::new(None, Some(&url), crate::cli::OutputFormat::Json).expect("client");

        let user_id = "aa".repeat(32);
        let err = dm(&client, Some(&user_id), None, None, &[], &[], true, false)
            .await
            .expect_err("announce failure must abort before POST /grants");
        server.abort();

        assert!(err.to_string().contains("durable token required"), "{err}");
        let entries = log.lock().expect("lock").clone();
        assert_eq!(entries, vec!["/announce".to_string()]);
    }

    #[test]
    fn grant_dm_stderr_hints_cover_unannounced_local_and_skipped_own_daemons() {
        let skipped_id = "dd".repeat(32);
        let resp = serde_json::json!({
            "ok": true,
            "delivery": [],
            "user_identity_consented": false,
            "skipped_agents": [
                {"agent_id": skipped_id, "reason": "certificate_not_in_cache"},
                {"agent_id": "ee".repeat(32), "reason": "rider_excluded"},
            ],
        });

        let hints = format_dm_grant_stderr_hints(&resp, true);
        assert_eq!(hints.len(), 2, "{hints:?}");
        assert!(hints[0].contains("x0x announce --include-user --consent"));
        assert!(hints[1].contains(&skipped_id));
        assert!(hints[1].contains("x0x announce --include-user --consent"));
        assert!(!hints[1].contains(&"ee".repeat(32)));

        let agent_hints = format_dm_grant_stderr_hints(
            &serde_json::json!({
                "ok": true,
                "delivery": [],
                "user_identity_consented": false,
                "skipped_agents": [],
            }),
            false,
        );
        assert!(agent_hints.is_empty(), "{agent_hints:?}");
    }

    #[tokio::test]
    async fn grant_dm_with_harnesses_resolves_labels_and_posts_all_own_agents_plus_harness_ids() {
        use axum::extract::State;
        use std::sync::{Arc, Mutex};

        type Log = Arc<Mutex<Vec<(String, serde_json::Value)>>>;
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let claude_sub = "44".repeat(32);
        let helper_sub = "55".repeat(32);
        let claude_resp = claude_sub.clone();
        let helper_resp = helper_sub.clone();

        let app = axum::Router::new()
            .route(
                "/owner/harnesses",
                axum::routing::get(move |State(log): State<Log>| {
                    let claude_resp = claude_resp.clone();
                    let helper_resp = helper_resp.clone();
                    async move {
                        log.lock()
                            .expect("lock")
                            .push(("/owner/harnesses".to_string(), serde_json::Value::Null));
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "harnesses": [
                                {"label": "claude", "sub_agent_id": claude_resp, "allow_foreign_wake": true, "foreign_wake_profile": "text_only"},
                                {"label": "helper", "sub_agent_id": helper_resp, "allow_foreign_wake": false, "foreign_wake_profile": "off"},
                            ],
                        }))
                    }
                }),
            )
            .route(
                "/grants",
                axum::routing::post(
                    |State(log): State<Log>,
                     axum::Json(body): axum::Json<serde_json::Value>| async move {
                        log.lock()
                            .expect("lock")
                            .push(("/grants".to_string(), body));
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "user_identity_consented": true,
                            "delivery": [],
                        }))
                    },
                ),
            )
            .with_state(Arc::clone(&log));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Text).expect("client");

        let user_id = "aa".repeat(32);
        let harnesses = vec![
            "claude".to_string(),
            "helper".to_string(),
            "claude".to_string(),
        ];
        dm(
            &client,
            Some(&user_id),
            None,
            None,
            &[],
            &harnesses,
            false,
            false,
        )
        .await
        .expect("dm with harnesses");
        server.abort();

        let entries = log.lock().expect("lock").clone();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0].0, "/owner/harnesses");
        assert_eq!(entries[1].0, "/grants");
        assert_eq!(entries[1].1["grantee_user"], user_id);
        assert_eq!(entries[1].1["all_own_agents"], true);
        assert_eq!(
            entries[1].1["agents"],
            serde_json::json!([claude_sub, helper_sub])
        );
        assert_eq!(entries[1].1["caps"], serde_json::json!(["dm"]));
    }

    #[tokio::test]
    async fn grant_dm_with_unknown_harness_label_errors_before_announce_or_grant() {
        use axum::extract::State;
        use std::sync::{Arc, Mutex};

        type Log = Arc<Mutex<Vec<String>>>;
        let log: Log = Arc::new(Mutex::new(Vec::new()));

        let app = axum::Router::new()
            .route(
                "/owner/harnesses",
                axum::routing::get(|State(log): State<Log>| async move {
                    log.lock().expect("lock").push("/owner/harnesses".to_string());
                    axum::Json(serde_json::json!({
                        "ok": true,
                        "harnesses": [
                            {"label": "claude", "sub_agent_id": "44".repeat(32), "allow_foreign_wake": true, "foreign_wake_profile": "text_only"},
                        ],
                    }))
                }),
            )
            .route(
                "/announce",
                axum::routing::post(|State(log): State<Log>| async move {
                    log.lock().expect("lock").push("/announce".to_string());
                    axum::Json(serde_json::json!({"ok": true}))
                }),
            )
            .route(
                "/grants",
                axum::routing::post(|State(log): State<Log>| async move {
                    log.lock().expect("lock").push("/grants".to_string());
                    axum::Json(serde_json::json!({"ok": true}))
                }),
            )
            .with_state(Arc::clone(&log));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Json).expect("client");

        let err = dm(
            &client,
            Some(&"aa".repeat(32)),
            None,
            None,
            &[],
            &["no-such-harness".to_string()],
            true,
            false,
        )
        .await
        .expect_err("unknown harness must fail before announce or grant");
        server.abort();

        let msg = err.to_string();
        assert!(msg.contains("no-such-harness"), "{msg}");
        assert!(msg.contains("claude"), "{msg}");
        let entries = log.lock().expect("lock").clone();
        assert_eq!(entries, vec!["/owner/harnesses".to_string()]);
    }

    #[test]
    fn grant_dm_harness_wake_output_names_wakeable_and_disabled_harnesses() {
        let claude = x0x_client::ResolvedHarness {
            label: "claude".to_string(),
            sub_agent_id: "44".repeat(32),
            allow_foreign_wake: Some(true),
            foreign_wake_profile: Some("text_only".to_string()),
        };
        let profile_off = x0x_client::ResolvedHarness {
            label: "claude-off".to_string(),
            sub_agent_id: "55".repeat(32),
            allow_foreign_wake: Some(true),
            foreign_wake_profile: Some("off".to_string()),
        };
        let codex = x0x_client::ResolvedHarness {
            label: "codex".to_string(),
            sub_agent_id: "66".repeat(32),
            allow_foreign_wake: Some(false),
            foreign_wake_profile: Some("off".to_string()),
        };
        let master_off_text_only = x0x_client::ResolvedHarness {
            label: "gemini".to_string(),
            sub_agent_id: "77".repeat(32),
            allow_foreign_wake: Some(false),
            foreign_wake_profile: Some("text_only".to_string()),
        };
        let legacy = x0x_client::ResolvedHarness {
            label: "legacy".to_string(),
            sub_agent_id: "88".repeat(32),
            allow_foreign_wake: None,
            foreign_wake_profile: None,
        };
        let legacy_profile_omitted = x0x_client::ResolvedHarness {
            label: "legacy-on".to_string(),
            sub_agent_id: "99".repeat(32),
            allow_foreign_wake: Some(true),
            foreign_wake_profile: None,
        };
        let grantee = format!("user {}", "aa".repeat(32));
        let (wakeable, disabled) = format_dm_grant_harness_wake_lines(
            &grantee,
            &[
                claude.clone(),
                profile_off.clone(),
                codex.clone(),
                master_off_text_only.clone(),
                legacy.clone(),
                legacy_profile_omitted.clone(),
            ],
        );
        let wakeable = wakeable.expect("wakeable line");
        let disabled = disabled.expect("disabled line");

        assert!(wakeable.contains("claude"));
        assert!(wakeable.contains(&"44".repeat(32)));
        assert!(wakeable.contains(&grantee));
        for non_wakeable in [
            "claude-off",
            "codex",
            "gemini",
            "legacy",
            "legacy-on",
            &"55".repeat(32),
            &"66".repeat(32),
            &"77".repeat(32),
            &"88".repeat(32),
            &"99".repeat(32),
        ] {
            assert!(!wakeable.contains(non_wakeable), "{wakeable}");
            assert!(disabled.contains(non_wakeable), "{disabled}");
        }

        // Master switch off must NOT suggest `x0x harness foreign-wake` alone; it must suggest re-enrol.
        let (_, only_master_off) =
            format_dm_grant_harness_wake_lines(&grantee, &[codex, master_off_text_only]);
        let only_master_off = only_master_off.expect("master off note");
        assert!(
            only_master_off.contains(
                "x0x harness enrol <label> --allow-foreign-wake --foreign-wake-profile text-only"
            ),
            "{only_master_off}"
        );
        assert!(
            !only_master_off.contains("x0x harness foreign-wake"),
            "{only_master_off}"
        );

        // Profile off (with allow_foreign_wake == true) suggests `x0x harness foreign-wake <label> text-only`.
        let (_, only_profile_off) =
            format_dm_grant_harness_wake_lines(&grantee, &[profile_off, legacy_profile_omitted]);
        let only_profile_off = only_profile_off.expect("profile off note");
        assert!(
            only_profile_off.contains("x0x harness foreign-wake <label> text-only"),
            "{only_profile_off}"
        );

        // Unknown / omitted fields do not claim wakeability.
        let (legacy_wakeable, legacy_disabled) =
            format_dm_grant_harness_wake_lines(&grantee, &[legacy]);
        assert!(legacy_wakeable.is_none());
        assert!(legacy_disabled
            .expect("unknown note")
            .contains("x0x harness list"));

        for line in [&wakeable, &disabled, &only_master_off, &only_profile_off] {
            let lower = line.to_ascii_lowercase();
            assert!(!lower.contains("pair"), "{line}");
            assert!(!lower.contains("trust"), "{line}");
        }
    }

    #[test]
    fn grant_dm_rider_excluded_hints_name_exact_harness_command_or_fallback() {
        let user_id = "aa".repeat(32);
        let agent_id = "bb".repeat(32);
        let claude_sub = "44".repeat(32);
        let unknown_sub = "55".repeat(32);
        let resp = serde_json::json!({
            "ok": true,
            "skipped_agents": [
                {"agent_id": claude_sub, "reason": "rider_excluded"},
                {"agent_id": "cc".repeat(32), "reason": "certificate_not_in_cache"},
            ],
        });
        let mut labels = std::collections::HashMap::new();
        labels.insert(claude_sub.clone(), "claude".to_string());

        let hints = format_dm_grant_rider_excluded_hints(&resp, Some(&user_id), None, &labels);
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert!(
            hints[0].contains(&format!("x0x grant dm --user {user_id} --harness claude")),
            "{}",
            hints[0]
        );
        assert!(hints[0].contains("cannot wake claude"), "{}", hints[0]);
        assert!(hints[0].contains("x0x harness list"), "{}", hints[0]);
        assert!(
            hints[0].contains("not the daemon display name"),
            "{}",
            hints[0]
        );

        let resp_unknown = serde_json::json!({
            "ok": true,
            "skipped_agents": [
                {"agent_id": unknown_sub, "reason": "rider_excluded"},
            ],
        });
        let fallback_hints =
            format_dm_grant_rider_excluded_hints(&resp_unknown, None, Some(&agent_id), &labels);
        assert_eq!(fallback_hints.len(), 1, "{fallback_hints:?}");
        assert!(
            fallback_hints[0].contains(&format!(
                "x0x grant dm --agent {agent_id} --harness <label>"
            )),
            "{}",
            fallback_hints[0]
        );
        assert!(
            fallback_hints[0].contains("x0x harness list"),
            "{}",
            fallback_hints[0]
        );
        assert!(
            fallback_hints[0].contains("not the daemon display name"),
            "{}",
            fallback_hints[0]
        );

        let no_riders = serde_json::json!({
            "ok": true,
            "skipped_agents": [{"agent_id": "cc".repeat(32), "reason": "certificate_not_in_cache"}],
        });
        assert!(
            format_dm_grant_rider_excluded_hints(&no_riders, Some(&user_id), None, &labels)
                .is_empty()
        );
    }

    #[test]
    fn grant_dm_peer_dm_commands_include_real_ids_or_placeholder() {
        let daemon_id = "11".repeat(32);
        let sub_id = "44".repeat(32);
        let harness = x0x_client::ResolvedHarness {
            label: "claude".to_string(),
            sub_agent_id: sub_id.clone(),
            allow_foreign_wake: Some(true),
            foreign_wake_profile: Some("text_only".to_string()),
        };

        let with_daemon =
            format_dm_grant_peer_dm_commands(Some(&daemon_id), std::slice::from_ref(&harness));
        assert_eq!(with_daemon.len(), 1);
        assert_eq!(
            with_daemon[0],
            format!("Peer command to DM harness claude: x0x harness dm --as <their-label> {daemon_id} {sub_id} \"<message>\"")
        );

        let without_daemon = format_dm_grant_peer_dm_commands(None, &[harness]);
        assert_eq!(without_daemon.len(), 1);
        assert!(
            without_daemon[0].contains(&format!(
                "x0x harness dm --as <their-label> <daemon_agent_id> {sub_id}"
            )),
            "{}",
            without_daemon[0]
        );
    }

    #[test]
    fn grant_dm_stderr_hints_clarify_queued_capability_pending_delivery() {
        let peer_id = "77".repeat(32);
        let queued = serde_json::json!({
            "ok": true,
            "user_identity_consented": true,
            "delivery": [{
                "agent": peer_id,
                "delivered": false,
                "queued": true,
                "error": "recipient_capability_pending: share_grant_v1",
                "envelope": "v1",
            }],
        });
        let hints = format_dm_grant_stderr_hints(&queued, true);
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert!(hints[0].contains("local grant is active"), "{}", hints[0]);
        assert!(
            hints[0].contains("queued for automatic delivery"),
            "{}",
            hints[0]
        );
        assert!(hints[0].contains(&peer_id), "{}", hints[0]);

        let delivered = serde_json::json!({
            "ok": true,
            "user_identity_consented": true,
            "delivery": [{
                "agent": peer_id,
                "delivered": true,
                "queued": false,
                "envelope": "v1",
            }],
        });
        assert!(format_dm_grant_stderr_hints(&delivered, true).is_empty());

        let unqueued = serde_json::json!({
            "ok": true,
            "user_identity_consented": true,
            "delivery": [{
                "agent": peer_id,
                "delivered": false,
                "queued": false,
                "error": "recipient_capability_pending: share_grant_v1",
                "envelope": "v1",
            }],
        });
        assert!(format_dm_grant_stderr_hints(&unqueued, true).is_empty());
    }

    #[tokio::test]
    async fn grant_dm_fetches_harnesses_for_rider_excluded_and_agent_for_peer_dm_command() {
        use axum::extract::State;
        use std::sync::{Arc, Mutex};

        type Log = Arc<Mutex<Vec<String>>>;
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let daemon_id = "11".repeat(32);
        let claude_sub = "44".repeat(32);
        let claude_for_harnesses = claude_sub.clone();
        let claude_for_grant = claude_sub.clone();
        let daemon_for_agent = daemon_id.clone();

        let app = axum::Router::new()
            .route(
                "/agent",
                axum::routing::get(move |State(log): State<Log>| {
                    let daemon_for_agent = daemon_for_agent.clone();
                    async move {
                        log.lock().expect("lock").push("/agent".to_string());
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "agent_id": daemon_for_agent,
                        }))
                    }
                }),
            )
            .route(
                "/owner/harnesses",
                axum::routing::get(move |State(log): State<Log>| {
                    let claude_for_harnesses = claude_for_harnesses.clone();
                    async move {
                        log.lock().expect("lock").push("/owner/harnesses".to_string());
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "harnesses": [{
                                "label": "claude",
                                "sub_agent_id": claude_for_harnesses,
                                "allow_foreign_wake": true,
                                "foreign_wake_profile": "text_only",
                            }],
                        }))
                    }
                }),
            )
            .route(
                "/grants",
                axum::routing::post(move |State(log): State<Log>| {
                    let claude_for_grant = claude_for_grant.clone();
                    async move {
                        log.lock().expect("lock").push("/grants".to_string());
                        axum::Json(serde_json::json!({
                            "ok": true,
                            "user_identity_consented": true,
                            "skipped_agents": [{"agent_id": claude_for_grant, "reason": "rider_excluded"}],
                            "delivery": [{
                                "agent": "77".repeat(32),
                                "delivered": false,
                                "queued": true,
                                "error": "recipient_capability_pending: share_grant_v1",
                                "envelope": "v1",
                            }],
                        }))
                    }
                }),
            )
            .with_state(Arc::clone(&log));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = DaemonClient::new(None, Some(&url), OutputFormat::Text).expect("client");

        let user_id = "aa".repeat(32);
        // Daemon-only grant triggers best-effort GET /owner/harnesses for rider_excluded.
        dm(&client, Some(&user_id), None, None, &[], &[], false, false)
            .await
            .expect("daemon-only dm");
        // Harness grant fetches GET /agent to print exact daemon_id + sub_id command.
        dm(
            &client,
            Some(&user_id),
            None,
            None,
            &[],
            &["claude".to_string()],
            false,
            false,
        )
        .await
        .expect("harness dm");
        server.abort();

        let entries = log.lock().expect("lock").clone();
        assert_eq!(
            entries,
            vec![
                "/grants".to_string(),
                "/owner/harnesses".to_string(),
                "/owner/harnesses".to_string(),
                "/grants".to_string(),
                "/agent".to_string(),
                "/owner/harnesses".to_string(),
            ]
        );
    }
}
