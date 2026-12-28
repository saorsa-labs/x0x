//! Route handlers (`category: "discovery"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::state::AppState;
use super::super::{api_error, bad_request, not_found, parse_agent_id_hex};
use crate as x0x;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Discovered identity entry from gossip announcements.
#[derive(Debug, Serialize)]
pub(in crate::server) struct DiscoveredAgentEntry {
    pub(in crate::server) agent_id: String,
    pub(in crate::server) machine_id: String,
    pub(in crate::server) user_id: Option<String>,
    /// `not_after` of the agent's certificate, in Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(in crate::server) cert_not_after: Option<u64>,
    pub(in crate::server) addresses: Vec<String>,
    pub(in crate::server) announced_at: u64,
    pub(in crate::server) last_seen: u64,
    /// ADR-0036 agent self-name from the V3 announce, when the peer set one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(in crate::server) self_name: Option<String>,
}

/// Discovered machine endpoint entry from machine announcements.
#[derive(Debug, Serialize)]
pub(in crate::server) struct DiscoveredMachineEntry {
    pub(in crate::server) machine_id: String,
    pub(in crate::server) addresses: Vec<String>,
    pub(in crate::server) announced_at: u64,
    pub(in crate::server) last_seen: u64,
    pub(in crate::server) nat_type: Option<String>,
    pub(in crate::server) can_receive_direct: Option<bool>,
    pub(in crate::server) is_relay: Option<bool>,
    pub(in crate::server) is_coordinator: Option<bool>,
    pub(in crate::server) agent_ids: Vec<String>,
    pub(in crate::server) user_ids: Vec<String>,
}

/// GET /agents/discovered
/// Query parameters for `GET /agents/discovered`.
#[derive(Deserialize, Default)]
pub(in crate::server) struct DiscoveredAgentsQuery {
    /// When `true`, return all cache entries including stale (TTL-expired).
    #[serde(default)]
    pub(in crate::server) unfiltered: bool,
}

pub(in crate::server) const MAX_DISCOVERY_WAIT_SECS: u64 = 300;

/// Query parameters for `GET /agents/discovered/:agent_id`.
#[derive(Deserialize, Default)]
pub(in crate::server) struct DiscoveredAgentQuery {
    /// When `true`, wait up to 10 s for the agent to announce on its shard
    /// topic before returning `404`. Useful for finding agents that joined
    /// recently and may not be in cache yet.
    #[serde(default)]
    pub(in crate::server) wait: bool,
    /// Optional bounded reactive wait window in seconds (clamped to 300;
    /// 0 disables waiting, also with `wait=true`).
    #[serde(default)]
    pub(in crate::server) wait_secs: Option<u64>,
}

/// Query parameters for `GET /machines/discovered/:machine_id`.
#[derive(Deserialize, Default)]
pub(in crate::server) struct DiscoveredMachineQuery {
    /// Subscribe to the machine's shard and wait for an announcement.
    #[serde(default)]
    pub(in crate::server) wait: bool,
}

pub(in crate::server) fn discovered_agent_entry(
    agent: x0x::DiscoveredAgent,
) -> DiscoveredAgentEntry {
    let now_unix_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    discovered_agent_entry_at(agent, now_unix_secs)
}

fn discovered_agent_entry_at(
    agent: x0x::DiscoveredAgent,
    now_unix_secs: u64,
) -> DiscoveredAgentEntry {
    // The ingest gate drops announces with an expired cert, but a cached
    // entry can expire before TTL eviction; an expired cert links no owner.
    let cert_expired = x0x::identity::is_expired(agent.cert_not_after, now_unix_secs);
    DiscoveredAgentEntry {
        agent_id: hex::encode(agent.agent_id.as_bytes()),
        machine_id: hex::encode(agent.machine_id.as_bytes()),
        user_id: agent
            .user_id
            .filter(|_| !cert_expired)
            .map(|id| hex::encode(id.as_bytes())),
        cert_not_after: agent.cert_not_after,
        addresses: agent.addresses.into_iter().map(|a| a.to_string()).collect(),
        announced_at: agent.announced_at,
        last_seen: agent.last_seen,
        // Some("") is the internal explicit-clear marker — never display it.
        self_name: agent.self_name.filter(|n| !n.is_empty()),
    }
}

pub(in crate::server) fn discovered_machine_entry(
    machine: x0x::DiscoveredMachine,
) -> DiscoveredMachineEntry {
    DiscoveredMachineEntry {
        machine_id: hex::encode(machine.machine_id.as_bytes()),
        addresses: machine
            .addresses
            .into_iter()
            .map(|a| a.to_string())
            .collect(),
        announced_at: machine.announced_at,
        last_seen: machine.last_seen,
        nat_type: machine.nat_type,
        can_receive_direct: machine.can_receive_direct,
        is_relay: machine.is_relay,
        is_coordinator: machine.is_coordinator,
        agent_ids: machine
            .agent_ids
            .into_iter()
            .map(|id| hex::encode(id.as_bytes()))
            .collect(),
        user_ids: machine
            .user_ids
            .into_iter()
            .map(|id| hex::encode(id.as_bytes()))
            .collect(),
    }
}

pub(in crate::server) async fn discovered_agents(
    State(state): State<Arc<AppState>>,
    Query(query): Query<DiscoveredAgentsQuery>,
) -> impl IntoResponse {
    let result = if query.unfiltered {
        state.agent.discovered_agents_unfiltered().await
    } else {
        state.agent.discovered_agents().await
    };
    match result {
        Ok(agents) => {
            let entries: Vec<DiscoveredAgentEntry> =
                agents.into_iter().map(discovered_agent_entry).collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "agents": entries })),
            )
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// GET /agents/discovered/:agent_id[?wait=true]
pub(in crate::server) async fn discovered_agent(
    State(state): State<Arc<AppState>>,
    Path(agent_id_hex): Path<String>,
    Query(params): Query<DiscoveredAgentQuery>,
) -> impl IntoResponse {
    let agent_id = match parse_agent_id_hex(&agent_id_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    let lookup = match params.wait_secs {
        Some(0) => None,
        Some(secs) => {
            let budget = std::time::Duration::from_secs(secs.min(MAX_DISCOVERY_WAIT_SECS));
            Some(state.agent.find_agent_with_timeout(agent_id, budget).await)
        }
        None if params.wait => Some(state.agent.find_agent(agent_id).await),
        None => None,
    };

    if let Some(result) = lookup {
        match result {
            Ok(Some(addrs)) => {
                // Return the full discovered_agent entry if available, else
                // synthesise a minimal response from the address list.
                return match state.agent.discovered_agent(agent_id).await {
                    Ok(Some(agent)) => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "ok": true,
                            "agent": discovered_agent_entry(agent),
                        })),
                    ),
                    _ => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "ok": true,
                            "agent": {
                                "agent_id": agent_id_hex,
                                "addresses": addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
                            }
                        })),
                    ),
                };
            }
            Ok(None) => {
                return not_found("agent not found within timeout");
            }
            Err(e) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}"));
            }
        }
    }

    match state.agent.discovered_agent(agent_id).await {
        Ok(Some(agent)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "agent": discovered_agent_entry(agent),
            })),
        ),
        Ok(None) => not_found("agent not found"),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// GET /agents/:agent_id/machine
pub(in crate::server) async fn machine_for_agent_handler(
    State(state): State<Arc<AppState>>,
    Path(agent_id_hex): Path<String>,
) -> impl IntoResponse {
    let agent_id = match parse_agent_id_hex(&agent_id_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    match state.agent.machine_for_agent(agent_id).await {
        Ok(Some(machine)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "agent_id": agent_id_hex,
                "machine": discovered_machine_entry(machine),
            })),
        ),
        Ok(None) => not_found("agent machine not found"),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// GET /users/:user_id/agents
pub(in crate::server) async fn agents_by_user_handler(
    State(state): State<Arc<AppState>>,
    Path(user_id_hex): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    let user_id_bytes = match hex::decode(&user_id_hex) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            return bad_request("invalid user_id: expected 64 hex characters");
        }
    };
    let user_id = x0x::identity::UserId(user_id_bytes);
    match state.agent.find_agents_by_user(user_id).await {
        Ok(agents) => {
            let entries: Vec<DiscoveredAgentEntry> =
                agents.into_iter().map(discovered_agent_entry).collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "user_id": user_id_hex,
                    "agents": entries,
                })),
            )
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

// ---------------------------------------------------------------------------
// Contact handlers
// ---------------------------------------------------------------------------

/// POST /agents/find/:agent_id — actively search for an agent (3-stage: cache → shard → rendezvous).
pub(in crate::server) async fn find_agent(
    State(state): State<Arc<AppState>>,
    Path(agent_id_hex): Path<String>,
) -> impl IntoResponse {
    let agent_id = match parse_agent_id_hex(&agent_id_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    match state.agent.find_agent(agent_id).await {
        Ok(Some(addrs)) => {
            let addr_strs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "found": true, "addresses": addr_strs })),
            )
        }
        Ok(None) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "found": false })),
        ),
        Err(e) => {
            tracing::error!("find_agent failed: {e}");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "search failed")
        }
    }
}

/// GET /agents/reachability/:agent_id — check reachability before connecting.
pub(in crate::server) async fn agent_reachability(
    State(state): State<Arc<AppState>>,
    Path(agent_id_hex): Path<String>,
) -> impl IntoResponse {
    let agent_id = match parse_agent_id_hex(&agent_id_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    match state.agent.reachability(&agent_id).await {
        Some(info) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "likely_direct": info.likely_direct(),
                "needs_coordination": info.needs_coordination(),
                "is_relay": info.is_relay(),
                "is_coordinator": info.is_coordinator(),
                "addresses": info.addresses.iter().map(|a| a.to_string()).collect::<Vec<_>>()
            })),
        ),
        None => not_found("agent not in discovery cache"),
    }
}

// ---------------------------------------------------------------------------
// Contact trust extension handlers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use x0x::identity::{AgentId, MachineId, UserId, EXPIRY_CLOCK_SKEW_SECS};

    const NOW: u64 = 1_800_000_000;

    fn agent(user_id: Option<UserId>, cert_not_after: Option<u64>) -> x0x::DiscoveredAgent {
        x0x::DiscoveredAgent {
            agent_id: AgentId([0x01; 32]),
            machine_id: MachineId([0x02; 32]),
            user_id,
            addresses: Vec::new(),
            announced_at: NOW,
            last_seen: NOW,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            self_name: None,
            cert_digest: None,
            cert_not_after,
            agent_certificate: None,
            agent_public_key: Vec::new(),
        }
    }

    fn entry_json(agent: x0x::DiscoveredAgent) -> serde_json::Value {
        serde_json::to_value(discovered_agent_entry_at(agent, NOW)).expect("serialize entry")
    }

    #[test]
    fn discovery_entry_valid_cert_exposes_user_id_and_cert_not_after() {
        let not_after = NOW + 3_600;
        let json = entry_json(agent(Some(UserId([0x03; 32])), Some(not_after)));
        assert_eq!(json["user_id"], hex::encode([0x03; 32]));
        assert_eq!(json["cert_not_after"], not_after);
    }

    #[test]
    fn discovery_entry_cert_within_clock_skew_stays_linked() {
        let not_after = NOW - EXPIRY_CLOCK_SKEW_SECS;
        let json = entry_json(agent(Some(UserId([0x03; 32])), Some(not_after)));
        assert_eq!(json["user_id"], hex::encode([0x03; 32]));
        assert_eq!(json["cert_not_after"], not_after);
    }

    #[test]
    fn discovery_entry_expired_cert_drops_user_id_keeps_cert_not_after() {
        let not_after = NOW - EXPIRY_CLOCK_SKEW_SECS - 1;
        let json = entry_json(agent(Some(UserId([0x03; 32])), Some(not_after)));
        assert!(json["user_id"].is_null());
        assert_eq!(json["cert_not_after"], not_after);
    }

    #[test]
    fn discovery_entry_cert_without_expiry_omits_cert_not_after() {
        let json = entry_json(agent(Some(UserId([0x03; 32])), None));
        assert_eq!(json["user_id"], hex::encode([0x03; 32]));
        assert!(json.get("cert_not_after").is_none());
    }

    #[test]
    fn discovery_entry_no_cert_omits_both() {
        let json = entry_json(agent(None, None));
        assert!(json["user_id"].is_null());
        assert!(json.get("cert_not_after").is_none());
    }
}
