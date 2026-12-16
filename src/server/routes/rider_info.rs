//! Scoped rider node-status and group-listing routes (`GET /rider/node`,
//! `GET /rider/groups`).
//!
//! Both routes require a live rider token carrying `inbox:read`. They never
//! expose owner diagnostics (`api_address`, `external_addrs`, bandwidth,
//! allocator, warning text), group invite links, policies, join requests, bans,
//! or shared secrets.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate as x0x;
use crate::server::rider_auth::{
    scopes_allow_inbox, unix_now_secs, ActorContext, RiderTokenRecord,
};
use crate::server::state::AppState;
use crate::server::{api_error, forbidden, parse_agent_id_hex};

#[derive(Debug, Serialize)]
struct RiderNodeResponse {
    daemon_up: bool,
    version: String,
    uptime_secs: u64,
    daemon_agent_id: String,
    sub_agent_id: String,
    label: Option<String>,
    connectivity: &'static str,
    peer_count: usize,
    send_ready_peers: usize,
    nat: &'static str,
    can_receive_direct: bool,
    scopes: Vec<String>,
    token_expires_at_unix: u64,
    revocation_resync_required: bool,
}

#[derive(Debug, Serialize)]
struct RiderGroupSummary {
    group_id: String,
    name: String,
    description: String,
    kind: &'static str,
    member_count: usize,
    my_role: Option<&'static str>,
    is_home: bool,
}

#[derive(Debug, Serialize)]
struct RiderGroupsResponse {
    groups: Vec<RiderGroupSummary>,
}

#[allow(clippy::result_large_err)]
fn require_rider_actor(actor: &ActorContext) -> Result<(u64, String, Vec<String>), Response> {
    match actor {
        ActorContext::Rider {
            token_id,
            sub_agent_id,
            scopes,
            ..
        } => Ok((*token_id, sub_agent_id.clone(), scopes.clone())),
        ActorContext::Owner { .. } => {
            Err(forbidden("rider endpoints require a scoped rider bearer token").into_response())
        }
    }
}

async fn resolve_live_rider_record(
    state: &AppState,
    token_id: u64,
    sub_agent_id: &str,
) -> Result<RiderTokenRecord, Response> {
    let now = unix_now_secs();
    let live = {
        let store = state.rider_tokens.lock().await;
        store.get_live_record(token_id, now)
    };
    let Some(record) = live else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "rider token is expired, rotated, or revoked",
        )
        .into_response());
    };
    let agent_revoked = state
        .agent
        .revocation_records()
        .await
        .iter()
        .any(|rec| rec.subject_kind() == "agent" && rec.subject_hex() == sub_agent_id)
        || match parse_agent_id_hex(sub_agent_id) {
            Ok(id) => state
                .agent
                .revocation_set()
                .read()
                .await
                .is_agent_revoked(&id),
            Err(_) => false,
        };
    if agent_revoked {
        return Err(
            api_error(StatusCode::UNAUTHORIZED, "rider sub-agent is revoked").into_response(),
        );
    }
    Ok(record)
}

fn classify_nat_summary(
    can_receive_direct: bool,
    has_global_address: bool,
    has_direct_conn: bool,
    has_relayed_conn: bool,
) -> &'static str {
    if can_receive_direct || has_global_address || has_direct_conn {
        "direct"
    } else if has_relayed_conn {
        "relayed"
    } else {
        "unknown"
    }
}

fn role_str(role: x0x::groups::GroupRole) -> Option<&'static str> {
    match role {
        x0x::groups::GroupRole::Owner => Some("owner"),
        x0x::groups::GroupRole::Admin => Some("admin"),
        x0x::groups::GroupRole::Moderator => Some("moderator"),
        x0x::groups::GroupRole::Member => Some("member"),
        x0x::groups::GroupRole::Guest => Some("guest"),
        _ => None,
    }
}

/// `GET /rider/node` — sanitized daemon connectivity, identity, and token view.
pub(in crate::server) async fn rider_node(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
) -> Response {
    let (token_id, sub_agent_id, scopes) = match require_rider_actor(&actor) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !scopes_allow_inbox(&scopes) {
        return forbidden("rider token is missing scope inbox:read").into_response();
    }
    let record = match resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let uptime_secs = state.start_time.elapsed().as_secs();
    let (peer_count, peers_err) = match state.agent.peers().await {
        Ok(peer_list) => (peer_list.len(), false),
        Err(_) => (0, true),
    };
    let send_ready_peers = match state.agent.network() {
        Some(network) => network.send_ready_peers().await.len(),
        None => 0,
    };
    let revocation_resync_required = state
        .agent
        .revocation_set()
        .read()
        .await
        .revocation_resync_required();
    let has_warnings =
        peers_err || revocation_resync_required || state.agent.upload_cap_status().fault.is_some();
    let one_sided_peers = state.health_snapshot.load().2;
    let (connectivity, _) = super::status::classify_runtime_status(
        peer_count,
        send_ready_peers,
        uptime_secs,
        has_warnings,
        one_sided_peers,
    );

    let (nat, can_receive_direct) = match state.agent.network() {
        Some(network) => match network.node_status().await {
            Some(ns) => (
                classify_nat_summary(
                    ns.can_receive_direct,
                    ns.has_global_address,
                    ns.direct_connections > 0,
                    ns.relayed_connections > 0,
                ),
                ns.can_receive_direct,
            ),
            None => ("unknown", false),
        },
        None => ("unknown", false),
    };

    let token_expires_at_unix = record
        .cert_not_after
        .map_or(record.expires_at, |c| record.expires_at.min(c));

    (
        StatusCode::OK,
        Json(RiderNodeResponse {
            daemon_up: true,
            version: x0x::VERSION.to_string(),
            uptime_secs,
            daemon_agent_id: hex::encode(state.agent.agent_id().as_bytes()),
            sub_agent_id: record.sub_agent_id,
            label: record.label,
            connectivity,
            peer_count,
            send_ready_peers,
            nat,
            can_receive_direct,
            scopes: record.scopes,
            token_expires_at_unix,
            revocation_resync_required,
        }),
    )
        .into_response()
}

/// `GET /rider/groups` — list active named groups granted to this rider token.
pub(in crate::server) async fn rider_groups(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
) -> Response {
    let (token_id, sub_agent_id, scopes) = match require_rider_actor(&actor) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !scopes_allow_inbox(&scopes) {
        return forbidden("rider token is missing scope inbox:read").into_response();
    }
    let record = match resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let daemon_agent_hex = hex::encode(state.agent.agent_id().as_bytes());
    let named_groups = state.named_groups.read().await;
    let mut seen: HashSet<String> = HashSet::new();
    let mut groups = Vec::new();

    // Filter strictly by the token's active `record.groups` (matching
    // `ActorContext::rider_allows_group`), not `effective_ceiling_groups()`.
    for gid in &record.groups {
        let Some(info) = named_groups.get(gid).or_else(|| {
            named_groups
                .values()
                .find(|g| g.mls_group_id == *gid || g.stable_group_id() == *gid)
        }) else {
            continue;
        };
        if info.withdrawn {
            continue;
        }
        if !seen.insert(info.mls_group_id.clone()) {
            continue;
        }
        let kind = match info.policy.confidentiality {
            x0x::groups::GroupConfidentiality::SignedPublic => "signed_public",
            x0x::groups::GroupConfidentiality::MlsEncrypted => "mls_encrypted",
            _ => "unknown",
        };
        let member_count = if info.members_v2.is_empty() {
            info.members.len()
        } else {
            info.members_v2.values().filter(|m| !m.is_removed()).count()
        };
        let my_role = info
            .caller_role(&sub_agent_id)
            .or_else(|| info.caller_role(&daemon_agent_hex))
            .and_then(role_str);
        let is_home = info.is_home_scope();
        groups.push(RiderGroupSummary {
            group_id: gid.clone(),
            name: info.name.clone(),
            description: info.description.clone(),
            kind,
            member_count,
            my_role,
            is_home,
        });
    }

    (StatusCode::OK, Json(RiderGroupsResponse { groups })).into_response()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::collections::BTreeSet;

    use super::*;
    use crate::server::rider_auth::INBOX_READ_SCOPE;

    async fn read_json_response(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read response body");
        let body = serde_json::from_slice(&bytes).expect("parse json response");
        (status, body)
    }

    async fn test_state_and_dir() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path();
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_user_key(owner_kp)
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await
        .unwrap();
        (state, dir)
    }

    fn actor_from_record(record: &RiderTokenRecord) -> ActorContext {
        ActorContext::Rider {
            sub_agent_id: record.sub_agent_id.clone(),
            token_id: record.token_id,
            token_hash: record.token_hash.clone(),
            groups: record.groups.clone(),
            scopes: record.scopes.clone(),
        }
    }

    #[tokio::test]
    async fn rider_node_returns_exact_key_set_without_leaked_fields() {
        let (state, _dir) = test_state_and_dir().await;
        let sub_hex = "aa".repeat(32);
        let now = unix_now_secs();
        let (_tok, record) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                vec!["g1".to_string()],
                Some("claude".to_string()),
                3_600,
                "dd".repeat(32),
                Some(now + 1_800),
                None,
                now,
                vec![INBOX_READ_SCOPE.to_string()],
            )
            .await
            .unwrap();

        let resp = rider_node(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor_from_record(&record)),
        )
        .await;
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK);

        let obj = body.as_object().expect("JSON object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        let expected: BTreeSet<&str> = [
            "daemon_up",
            "version",
            "uptime_secs",
            "daemon_agent_id",
            "sub_agent_id",
            "label",
            "connectivity",
            "peer_count",
            "send_ready_peers",
            "nat",
            "can_receive_direct",
            "scopes",
            "token_expires_at_unix",
            "revocation_resync_required",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected);

        for forbidden_key in [
            "ok",
            "api_address",
            "external_addrs",
            "bandwidth",
            "warnings",
            "diagnostics",
            "allocator",
            "upload_cap",
            "egress_budget_warning",
        ] {
            assert!(!obj.contains_key(forbidden_key), "leaked {forbidden_key}");
        }

        assert_eq!(obj["daemon_up"], serde_json::json!(true));
        assert_eq!(obj["sub_agent_id"], serde_json::json!(sub_hex));
        assert_eq!(obj["label"], serde_json::json!("claude"));
        assert_eq!(obj["token_expires_at_unix"], serde_json::json!(now + 1_800));
        let connectivity = obj["connectivity"].as_str().unwrap();
        assert!(
            ["connected", "connecting", "degraded", "isolated"].contains(&connectivity),
            "unexpected connectivity {connectivity:?}"
        );
        let nat = obj["nat"].as_str().unwrap();
        assert!(
            ["direct", "relayed", "unknown"].contains(&nat),
            "unexpected nat {nat:?}"
        );
    }

    #[tokio::test]
    async fn rider_node_rejects_owner_missing_scope_and_revoked_token() {
        let (state, _dir) = test_state_and_dir().await;
        let sub_hex = "ab".repeat(32);
        let now = unix_now_secs();

        // Owner refused with 403.
        let owner_resp = rider_node(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
        )
        .await;
        assert_eq!(owner_resp.status(), StatusCode::FORBIDDEN);

        // Missing inbox:read refused with 403.
        let (_tok_no_scope, rec_no_scope) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                vec![],
                Some("no-scope".to_string()),
                3_600,
                "dd".repeat(32),
                None,
                None,
                now,
                vec!["dm:send".to_string()],
            )
            .await
            .unwrap();
        let no_scope_resp = rider_node(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor_from_record(&rec_no_scope)),
        )
        .await;
        assert_eq!(no_scope_resp.status(), StatusCode::FORBIDDEN);

        // Revoked token gets 401.
        let (_tok_live, rec_live) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex,
                vec![],
                Some("revoked".to_string()),
                3_600,
                "dd".repeat(32),
                None,
                None,
                now,
                vec![INBOX_READ_SCOPE.to_string()],
            )
            .await
            .unwrap();
        assert!(state
            .rider_tokens
            .lock()
            .await
            .revoke(rec_live.token_id, now)
            .await
            .unwrap());
        let revoked_resp = rider_node(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor_from_record(&rec_live)),
        )
        .await;
        assert_eq!(revoked_resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rider_groups_lists_only_active_granted_groups() {
        let (state, _dir) = test_state_and_dir().await;
        let creator = state.agent.agent_id();
        let sub_hex = "ac".repeat(32);

        let mut g_public = x0x::groups::GroupInfo::with_policy(
            "Public Room".to_string(),
            "Visible granted group".to_string(),
            creator,
            "g_public".to_string(),
            x0x::groups::GroupPolicyPreset::PublicOpen.to_policy(),
        );
        g_public.add_member(
            sub_hex.clone(),
            x0x::groups::GroupRole::Member,
            None,
            Some("claude".to_string()),
        );

        let g_secret = x0x::groups::GroupInfo::with_policy(
            "Ceiling Only".to_string(),
            "Rotated out of active grants".to_string(),
            creator,
            "g_secret".to_string(),
            x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy(),
        );

        let mut g_withdrawn = x0x::groups::GroupInfo::with_policy(
            "Withdrawn Room".to_string(),
            "Should not be listed".to_string(),
            creator,
            "g_withdrawn".to_string(),
            x0x::groups::GroupPolicyPreset::PrivateSecure.to_policy(),
        );
        g_withdrawn.withdrawn = true;

        {
            let mut groups = state.named_groups.write().await;
            groups.insert("g_public".to_string(), g_public);
            groups.insert("g_secret".to_string(), g_secret);
            groups.insert("g_withdrawn".to_string(), g_withdrawn);
        }

        let now = unix_now_secs();
        let del = x0x::groups::RiderDelegation {
            cert_b64: "Y2VydA==".to_string(),
            payload_b64: "cGF5".to_string(),
            signature: "11".repeat(32),
        };
        let (_tok1, rec1) = state
            .rider_tokens
            .lock()
            .await
            .issue_with_envelope(
                sub_hex.clone(),
                vec![
                    "g_public".to_string(),
                    "g_secret".to_string(),
                    "g_withdrawn".to_string(),
                    "g_missing".to_string(),
                ],
                Some("claude".to_string()),
                3_600,
                "dd".repeat(32),
                Some(now + 20_000),
                Some(del.clone()),
                now,
                vec![INBOX_READ_SCOPE.to_string()],
                Some(now + 10_000),
            )
            .await
            .unwrap();

        // Narrow active `record.groups` via rotation so `g_secret` stays in
        // `effective_ceiling_groups()` while being absent from active `record.groups`.
        let (_tok2, rec2, _) = state
            .rider_tokens
            .lock()
            .await
            .rotate_family(
                rec1.effective_family_id(),
                rec1.token_id,
                rec1.refresh_seq,
                vec![
                    "g_public".to_string(),
                    "g_withdrawn".to_string(),
                    "g_missing".to_string(),
                ],
                vec![INBOX_READ_SCOPE.to_string()],
                3_600,
                now + 9_000,
                del,
                now + 1,
            )
            .await
            .unwrap();
        assert!(rec2
            .effective_ceiling_groups()
            .iter()
            .any(|g| g == "g_secret"));

        let resp = rider_groups(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor_from_record(&rec2)),
        )
        .await;
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK);
        let arr = body["groups"].as_array().expect("groups array");
        assert_eq!(arr.len(), 1, "expected only g_public, got {arr:?}");
        let entry = arr[0].as_object().unwrap();
        let keys: BTreeSet<&str> = entry.keys().map(String::as_str).collect();
        let expected: BTreeSet<&str> = [
            "group_id",
            "name",
            "description",
            "kind",
            "member_count",
            "my_role",
            "is_home",
        ]
        .into_iter()
        .collect();
        assert_eq!(keys, expected);
        assert_eq!(entry["group_id"], serde_json::json!("g_public"));
        assert_eq!(entry["name"], serde_json::json!("Public Room"));
        assert_eq!(entry["kind"], serde_json::json!("signed_public"));
        assert_eq!(entry["member_count"], serde_json::json!(2));
        assert_eq!(entry["my_role"], serde_json::json!("member"));
        assert_eq!(entry["is_home"], serde_json::json!(false));
    }

    #[tokio::test]
    async fn rider_groups_rejects_owner_missing_scope_and_revoked_token() {
        let (state, _dir) = test_state_and_dir().await;
        let sub_hex = "ad".repeat(32);
        let now = unix_now_secs();

        let owner_resp = rider_groups(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
        )
        .await;
        assert_eq!(owner_resp.status(), StatusCode::FORBIDDEN);

        let (_tok_no_scope, rec_no_scope) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                vec![],
                Some("no-scope".to_string()),
                3_600,
                "dd".repeat(32),
                None,
                None,
                now,
                vec!["dm:send".to_string()],
            )
            .await
            .unwrap();
        let no_scope_resp = rider_groups(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor_from_record(&rec_no_scope)),
        )
        .await;
        assert_eq!(no_scope_resp.status(), StatusCode::FORBIDDEN);

        let (_tok_live, rec_live) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex,
                vec![],
                Some("revoked".to_string()),
                3_600,
                "dd".repeat(32),
                None,
                None,
                now,
                vec![INBOX_READ_SCOPE.to_string()],
            )
            .await
            .unwrap();
        assert!(state
            .rider_tokens
            .lock()
            .await
            .revoke(rec_live.token_id, now)
            .await
            .unwrap());
        let revoked_resp = rider_groups(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor_from_record(&rec_live)),
        )
        .await;
        assert_eq!(revoked_resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn classify_nat_summary_maps_direct_relayed_and_unknown() {
        assert_eq!(classify_nat_summary(true, false, false, false), "direct");
        assert_eq!(classify_nat_summary(false, true, false, false), "direct");
        assert_eq!(classify_nat_summary(false, false, true, true), "direct");
        assert_eq!(classify_nat_summary(false, false, false, true), "relayed");
        assert_eq!(classify_nat_summary(false, false, false, false), "unknown");
    }
}
