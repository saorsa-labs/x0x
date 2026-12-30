//! SSE (Server-Sent Events) handlers for the x0x daemon.
//!
//! Extracted from `server/mod.rs` (#125 / WS1.4) as a mechanical move:
//! the `/events`, `/presence/events`, `/direct/events`, and `/peers/events`
//! stream handlers plus the `SseEvent` broadcast type. Handlers are
//! `pub(super)` — wired into the router by the parent module.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, Sse};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;

use super::api_error;
use super::routes::{discovered_agent_entry, DiscoveredAgentEntry};
use super::state::AppState;

pub(in crate::server) const DIRECT_REQUEST_EVENT: &str = "direct.request";
pub(in crate::server) const GROUP_JOIN_REQUEST_EVENT: &str = "group.join_request";
pub(in crate::server) const GROUP_JOIN_STATUS_EVENT: &str = "group.join_status";
pub(in crate::server) const GROUP_KEYS_READY_EVENT: &str = "group.keys_ready";
pub(in crate::server) const GROUP_EPOCH_CHANGED_EVENT: &str = "group.epoch_changed";
pub(in crate::server) const GROUP_JOIN_REQUEST_OUTCOME_EVENT: &str = "group.join_request_outcome";
pub(in crate::server) const GROUP_MEMBER_CHANGED_EVENT: &str = "group.member_changed";
pub(in crate::server) const GROUP_UPDATED_EVENT: &str = "group.updated";
pub(in crate::server) const GROUP_SECURE_MESSAGE_EVENT: &str = "group.secure_message";
pub(in crate::server) const GROUP_LIFECYCLE_STREAM: &str = "group.lifecycle";
pub(in crate::server) const RESYNC_EVENT: &str = "resync";
/// `resync` stream for a lost event of any broadcast type.
pub(in crate::server) const BROADCAST_RESYNC_STREAM: &str = "broadcast";
/// `resync` stream for direct messages evicted from a slow client's queue.
pub(in crate::server) const DIRECT_MESSAGE_RESYNC_STREAM: &str = "direct_message";
/// `resync` stream of `GET /peers/events`.
const PEER_LIFECYCLE_STREAM: &str = "peer-lifecycle";

fn direct_request_sse_data(summary: &crate::dm_requests::DmRequestSummary) -> String {
    let mut val = serde_json::to_value(summary).unwrap_or_default();
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "type".to_string(),
            serde_json::Value::String(DIRECT_REQUEST_EVENT.to_string()),
        );
    }
    val.to_string()
}

pub(in crate::server) fn resync_sse_event(stream: &str) -> Event {
    let payload = serde_json::json!({
        "type": RESYNC_EVENT,
        "stream": stream,
    });
    Event::default()
        .event(RESYNC_EVENT)
        .data(payload.to_string())
}

/// SSE event broadcast to connected clients.
#[derive(Debug, Clone, Serialize)]
pub(super) struct SseEvent {
    /// Event type: "message", "peer:connected", "peer:disconnected".
    #[serde(rename = "type")]
    pub(super) event_type: String,
    /// Event payload (JSON value).
    pub(super) data: serde_json::Value,
}

pub(in crate::server) fn emit_broadcast(
    state: &AppState,
    event_type: &str,
    data: serde_json::Value,
) {
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: event_type.to_string(),
        data,
    });
}

fn broadcast_sse_event(event: SseEvent) -> Event {
    let data = serde_json::to_string(&event).unwrap_or_default();
    Event::default().event(event.event_type).data(data)
}

/// Query parameters for `GET /events`.
#[derive(Debug, Default, serde::Deserialize)]
pub(super) struct EventsParams {
    /// Replay up to N pending DM requests and pending group join requests
    /// before emitting a `live` marker and switching to the live stream.
    /// Retained A2A pushes are always replayed; N also limits those.
    #[serde(default)]
    backfill: Option<usize>,
}

pub(in crate::server) fn group_join_request_event_data(
    group: &crate::groups::GroupInfo,
    req: &crate::groups::JoinRequest,
) -> serde_json::Value {
    serde_json::json!({
        "request_id": req.request_id,
        "group_id": group.stable_group_id(),
        "group_name": group.name,
        "requester_agent_id": req.requester_agent_id,
        "requester_user_id": req.requester_user_id,
        "requested_role": req.requested_role,
        "message": req.message,
        "created_at": req.created_at,
        "status": req.status,
    })
}

pub(in crate::server) async fn group_join_request_visible_to_actor(
    state: &AppState,
    group_id: &str,
    durable_owner: bool,
) -> bool {
    if durable_owner {
        return true;
    }
    let groups = state.named_groups.read().await;
    let Some((_, info)) = super::resolve_group_entry_locked(&groups, group_id) else {
        return false;
    };
    !super::group_access::is_home_or_owner_certified(info)
}

pub(in crate::server) fn is_group_lifecycle_event(event_type: &str) -> bool {
    matches!(
        event_type,
        GROUP_JOIN_STATUS_EVENT
            | GROUP_KEYS_READY_EVENT
            | GROUP_EPOCH_CHANGED_EVENT
            | GROUP_JOIN_REQUEST_OUTCOME_EVENT
            | GROUP_MEMBER_CHANGED_EVENT
            | GROUP_UPDATED_EVENT
    )
}

/// Visibility and redaction of group lifecycle events, shared by `/events`,
/// `/ws` and `/ws/direct`. Other event types pass through unchanged.
pub(in crate::server) async fn filter_group_lifecycle_event_for_actor(
    state: &AppState,
    mut event: SseEvent,
    durable_owner: bool,
) -> Option<SseEvent> {
    if durable_owner {
        return Some(event);
    }
    let session_actor = super::rider_auth::ActorContext::Owner { durable: false };
    match event.event_type.as_str() {
        GROUP_JOIN_STATUS_EVENT => Some(event),
        GROUP_KEYS_READY_EVENT | GROUP_EPOCH_CHANGED_EVENT => {
            if event
                .data
                .get("secure_plane")
                .and_then(|v| v.as_str())
                .is_some_and(|p| p == "mls")
            {
                return None;
            }
            let gid = event.data.get("group_id").and_then(|v| v.as_str())?;
            let resolved = {
                let groups = state.named_groups.read().await;
                super::resolve_group_entry_locked(&groups, gid)
                    .map(|(k, info)| (k.to_string(), info.clone()))
            }?;
            let (_, _, admission) = super::group_access::admit_named_group_details_of_state(
                state,
                &resolved.0,
                &resolved.1,
                &session_actor,
            )
            .await;
            match admission {
                Ok(super::group_access::AccessLevel::Member(
                    super::group_access::MemberState::Active,
                )) => Some(event),
                Ok(_) if event.event_type == GROUP_KEYS_READY_EVENT => Some(event),
                _ => None,
            }
        }
        GROUP_MEMBER_CHANGED_EVENT => {
            let gid = event.data.get("group_id").and_then(|v| v.as_str())?;
            let target = event
                .data
                .get("agent_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let local_hex = hex::encode(state.agent.agent_id().as_bytes());
            let info = {
                let groups = state.named_groups.read().await;
                super::resolve_group_entry_locked(&groups, gid).map(|(_, info)| info.clone())
            };
            let Some(info) = info else {
                return if target.eq_ignore_ascii_case(&local_hex) {
                    Some(event)
                } else {
                    None
                };
            };
            let admitted = super::group_access::admit_named_group_members_of_state(
                state,
                &info,
                &session_actor,
            )
            .await
            .is_ok();
            if !admitted && !target.eq_ignore_ascii_case(&local_hex) {
                return None;
            }
            if super::group_access::is_home_or_owner_certified(&info) {
                if let Some(obj) = event.data.as_object_mut() {
                    obj.remove("origin");
                    obj.remove("invite_id");
                    obj.remove("inviter");
                }
            }
            Some(event)
        }
        GROUP_JOIN_REQUEST_OUTCOME_EVENT => {
            let gid = event.data.get("group_id").and_then(|v| v.as_str())?;
            let info = {
                let groups = state.named_groups.read().await;
                super::resolve_group_entry_locked(&groups, gid).map(|(_, info)| info.clone())
            };
            if info
                .as_ref()
                .is_some_and(super::group_access::is_home_or_owner_certified)
            {
                None
            } else {
                Some(event)
            }
        }
        GROUP_UPDATED_EVENT => {
            let gid = event.data.get("group_id").and_then(|v| v.as_str())?;
            let info = {
                let groups = state.named_groups.read().await;
                super::resolve_group_entry_locked(&groups, gid).map(|(_, info)| info.clone())
            }?;
            if super::group_access::admit_named_group_members_of_state(state, &info, &session_actor)
                .await
                .is_ok()
            {
                Some(event)
            } else {
                None
            }
        }
        _ => Some(event),
    }
}

/// Session tokens get the types named here plus whatever the `/ws` passthrough
/// rule allows. `/ws` also sends sessions the four `system.*` types named here;
/// any other `system.*` type is for the durable owner only.
async fn events_broadcast_visible_to_actor(
    state: &AppState,
    event: &SseEvent,
    durable_owner: bool,
) -> bool {
    match event.event_type.as_str() {
        "message"
        | "call.incoming"
        | "call.state"
        | "gui.show"
        | super::system_events::HEALTH_VERDICT_EVENT
        | super::system_events::UPGRADE_STATE_EVENT
        | super::system_events::NETWORK_RESUME_EVENT
        | super::report::REPORT_RECEIVED_EVENT
        | super::harness_supervisor::HARNESS_UNREAD_MANUAL_WAKE_EVENT
        | super::harness_supervisor::FOREIGN_WAKE_BLOCKED_EVENT
        | super::harness_supervisor::FOREIGN_WAKE_UNBLOCKED_EVENT => true,
        event_type if is_group_lifecycle_event(event_type) => true,
        _ => super::ws::passthrough_broadcast_visible_to_actor(state, event, durable_owner).await,
    }
}

pub(in crate::server) async fn pending_group_join_requests_for_actor(
    state: &AppState,
    durable_owner: bool,
    group_filter: Option<&str>,
    limit: usize,
) -> Vec<(String, String, serde_json::Value)> {
    if limit == 0 {
        return Vec::new();
    }
    let local_agent_hex = hex::encode(state.agent.agent_id().as_bytes());
    let groups = state.named_groups.read().await;
    let mut items: Vec<(u64, String, String, serde_json::Value)> = Vec::new();
    for (key, info) in groups.iter() {
        let stable_gid = info.stable_group_id().to_string();
        if let Some(filter) = group_filter {
            if stable_gid != filter && key != filter {
                continue;
            }
        }
        if !info
            .caller_role(&local_agent_hex)
            .is_some_and(|role| role.at_least(crate::groups::GroupRole::Admin))
        {
            continue;
        }
        if !durable_owner && super::group_access::is_home_or_owner_certified(info) {
            continue;
        }
        for req in info.join_requests.values() {
            if !req.is_pending() {
                continue;
            }
            items.push((
                req.created_at,
                req.request_id.clone(),
                stable_gid.clone(),
                group_join_request_event_data(info, req),
            ));
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    if items.len() > limit {
        items.drain(0..(items.len() - limit));
    }
    items
        .into_iter()
        .map(|(_, rid, gid, data)| (gid, rid, data))
        .collect()
}

/// GET /events — Server-Sent Events stream.
pub(super) async fn events_sse(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::extract::Extension<super::rider_auth::ActorContext>>,
    axum::extract::Query(params): axum::extract::Query<EventsParams>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    tracing::info!("[6/6 x0xd] SSE client connected to /events");
    let durable_owner = actor.is_some_and(|axum::extract::Extension(a)| a.is_durable_owner());
    // Live taps FIRST (ADR-0023 seam rule) so events racing the backfill query
    // land in the receiver and are deduplicated below.
    let mut rx = state.broadcast_tx.subscribe();
    let mut dm_req_rx = state.dm_requests.subscribe();
    let mut shutdown_rx = state.shutdown_notify.subscribe();

    let (initial_revocation_hold, initial_revocation_status) =
        super::push_bridges::current_revocation_status(&state).await;

    let emit_marker = params.backfill.is_some();
    let mut backfill_dm_requests = Vec::new();
    let mut backfill_join_requests = Vec::new();
    let mut backfill_grant_data_changes = Vec::new();
    if let Some(limit) = params.backfill {
        if limit > 0 {
            let store = Arc::clone(&state.dm_requests);
            let now_ms = crate::dm::now_unix_ms();
            let capped = limit.clamp(1, crate::dm_requests::MAX_TOTAL_REQUESTS);
            match crate::history::run_blocking(move || store.list(None, None, capped, now_ms)).await
            {
                Ok(Ok(mut entries)) => {
                    entries.reverse(); // oldest-first replay
                    backfill_dm_requests = entries
                        .into_iter()
                        .map(|e| e.to_summary())
                        .collect::<Vec<_>>();
                }
                Ok(Err(e)) => tracing::warn!("events SSE dm_requests backfill failed: {e}"),
                Err(e) => tracing::warn!("events SSE dm_requests backfill join failed: {e}"),
            }
            backfill_join_requests =
                pending_group_join_requests_for_actor(&state, durable_owner, None, limit).await;
            if durable_owner {
                backfill_grant_data_changes =
                    super::data_read::active_grant_data_changes_for_backfill(&state, limit).await;
            }
        }
    }

    let mut a2a_pushes = super::a2a_events::A2aPushCursor::default();
    let retained_a2a_pushes = if durable_owner {
        a2a_pushes.catch_up(&state, params.backfill).await
    } else {
        Vec::new()
    };

    let stream = async_stream::stream! {
        let mut seen_dm_request_ids: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut seen_join_requests: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();
        let mut grant_data_gate = super::data_read::GrantDataReplayGate::new(true);
        let mut dm_req_open = true;

        for summary in backfill_dm_requests {
            seen_dm_request_ids.insert(summary.id.clone());
            let event = SseEvent {
                event_type: DIRECT_REQUEST_EVENT.to_string(),
                data: serde_json::to_value(&summary).unwrap_or_default(),
            };
            let data = serde_json::to_string(&event).unwrap_or_default();
            yield Ok(Event::default().event(DIRECT_REQUEST_EVENT).data(data));
        }
        for (gid, rid, payload) in backfill_join_requests {
            seen_join_requests.insert((gid, rid));
            let event = SseEvent {
                event_type: GROUP_JOIN_REQUEST_EVENT.to_string(),
                data: payload,
            };
            let data = serde_json::to_string(&event).unwrap_or_default();
            yield Ok(Event::default().event(GROUP_JOIN_REQUEST_EVENT).data(data));
        }
        for ev in backfill_grant_data_changes {
            grant_data_gate.admit(&ev);
            let event = SseEvent {
                event_type: super::data_read::GRANT_DATA_CHANGED_EVENT.to_string(),
                data: serde_json::to_value(&ev).unwrap_or_default(),
            };
            let data = serde_json::to_string(&event).unwrap_or_default();
            yield Ok(Event::default()
                .event(super::data_read::GRANT_DATA_CHANGED_EVENT)
                .data(data));
        }
        grant_data_gate.finish_replay();
        for event in retained_a2a_pushes {
            yield Ok(broadcast_sse_event(event));
        }
        if emit_marker {
            let live_event = SseEvent {
                event_type: "live".to_string(),
                data: serde_json::json!({}),
            };
            let data = serde_json::to_string(&live_event).unwrap_or_default();
            yield Ok(Event::default().event("live").data(data));
        }
        let mut last_revocation_status = initial_revocation_status;
        if durable_owner && initial_revocation_hold {
            let ev = super::push_bridges::revocation_status_event(last_revocation_status.clone());
            let data = serde_json::to_string(&ev).unwrap_or_default();
            yield Ok(Event::default()
                .event(super::push_bridges::SYSTEM_REVOCATION_STATUS_EVENT)
                .data(data));
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    tracing::info!("[6/6 x0xd] SSE client closing due to daemon shutdown");
                    break;
                }
                result = rx.recv() => {
                    match result {
                        Ok(event) => {
                            if event.event_type == super::push_bridges::SYSTEM_REVOCATION_STATUS_EVENT {
                                if last_revocation_status == event.data {
                                    continue;
                                }
                                last_revocation_status = event.data.clone();
                            }
                            if super::a2a_events::is_a2a_event(&event)
                                && (!super::a2a_events::live_a2a_event_allowed(
                                    &state,
                                    &event,
                                    durable_owner,
                                )
                                .await
                                    || !a2a_pushes.admit_live(&event))
                            {
                                continue;
                            }
                            if event.event_type == GROUP_JOIN_REQUEST_EVENT {
                                let gid = event.data.get("group_id").and_then(|v| v.as_str()).unwrap_or("");
                                let rid = event.data.get("request_id").and_then(|v| v.as_str()).unwrap_or("");
                                if !group_join_request_visible_to_actor(&state, gid, durable_owner).await {
                                    continue;
                                }
                                if !gid.is_empty()
                                    && !rid.is_empty()
                                    && seen_join_requests.remove(&(gid.to_string(), rid.to_string()))
                                {
                                    continue;
                                }
                            } else if event.event_type == super::data_read::GRANT_DATA_CHANGED_EVENT {
                                if !durable_owner || !grant_data_gate.admit_live(&event.data) {
                                    continue;
                                }
                            } else if event.event_type == super::data_read::GRANT_DATA_RESYNC_EVENT {
                                if durable_owner {
                                    yield Ok(resync_sse_event(
                                        super::data_read::GRANT_DATA_CHANGED_EVENT,
                                    ));
                                }
                                continue;
                            } else if event.event_type
                                == super::push_bridges::IDENTITY_REVOKED_RESYNC_EVENT
                            {
                                yield Ok(resync_sse_event(
                                    super::push_bridges::IDENTITY_REVOKED_EVENT,
                                ));
                                continue;
                            }
                            if !events_broadcast_visible_to_actor(&state, &event, durable_owner)
                                .await
                            {
                                continue;
                            }
                            let Some(event) = filter_group_lifecycle_event_for_actor(
                                &state,
                                super::ws::redact_passthrough_for_actor(event, durable_owner),
                                durable_owner,
                            )
                            .await
                            else {
                                continue;
                            };
                            tracing::info!(
                                event_type = %event.event_type,
                                "[6/6 x0xd] SSE delivering event to client"
                            );
                            yield Ok(broadcast_sse_event(event));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "[6/6 x0xd] SSE client lagged behind broadcast stream");
                            yield Ok(resync_sse_event(DIRECT_REQUEST_EVENT));
                            yield Ok(resync_sse_event(GROUP_JOIN_REQUEST_EVENT));
                            if durable_owner {
                                yield Ok(resync_sse_event(
                                    super::data_read::GRANT_DATA_CHANGED_EVENT,
                                ));
                            }
                            yield Ok(resync_sse_event("direct_send"));
                            yield Ok(resync_sse_event(GROUP_LIFECYCLE_STREAM));
                            yield Ok(resync_sse_event(BROADCAST_RESYNC_STREAM));
                            let (_, status) =
                                super::push_bridges::current_revocation_status(&state).await;
                            if durable_owner && status != last_revocation_status {
                                last_revocation_status = status.clone();
                                let ev = super::push_bridges::revocation_status_event(status);
                                let data = serde_json::to_string(&ev).unwrap_or_default();
                                yield Ok(Event::default()
                                    .event(super::push_bridges::SYSTEM_REVOCATION_STATUS_EVENT)
                                    .data(data));
                            }
                            if durable_owner {
                                yield Ok(resync_sse_event(super::routes::EXEC_RESYNC_STREAM));
                                yield Ok(resync_sse_event(super::a2a_events::A2A_RESYNC_STREAM));
                                for event in a2a_pushes.catch_up(&state, None).await {
                                    yield Ok(broadcast_sse_event(event));
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                result = dm_req_rx.recv(), if dm_req_open => {
                    match result {
                        Ok(summary) => {
                            if seen_dm_request_ids.remove(&summary.id) {
                                continue;
                            }
                            let event = SseEvent {
                                event_type: DIRECT_REQUEST_EVENT.to_string(),
                                data: serde_json::to_value(&summary).unwrap_or_default(),
                            };
                            let data = serde_json::to_string(&event).unwrap_or_default();
                            yield Ok(Event::default().event(DIRECT_REQUEST_EVENT).data(data));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "[6/6 x0xd] SSE client lagged behind dm_requests stream");
                            yield Ok(resync_sse_event(DIRECT_REQUEST_EVENT));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            dm_req_open = false;
                        }
                    }
                }
            }
        }
    };
    Sse::new(stream)
}

/// GET /presence/events
///
/// Server-Sent Events stream of presence transitions. Each event is a JSON
/// object: `{"event":"online"|"offline","agent_id":"<hex>"}` or
/// `{"event":"machine_removed","machine_id":"<hex>","reason":"..."}`.
///
/// We derive events from the same discovery cache that powers `/presence/online`
/// so this stream reflects what local callers actually see as "online".
pub(super) async fn presence_events(
    State(state): State<Arc<AppState>>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    let mut rx = state.presence_sse_tx.subscribe();
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    let stream = async_stream::stream! {
        use std::collections::{HashMap, HashSet};

        let mut online_set: HashSet<String> = HashSet::new();
        if let Ok(agents) = state.agent.discovered_agents().await {
            for entry in agents.into_iter().map(discovered_agent_entry) {
                if online_set.insert(entry.agent_id.clone()) {
                    let frame = super::push_bridges::PresenceSseFrame::Online {
                        agent_id: entry.agent_id,
                        reachable: Some(!entry.addresses.is_empty()),
                    };
                    yield Ok::<Event, std::convert::Infallible>(
                        Event::default()
                            .event("presence")
                            .data(frame.to_sse_json_string()),
                    );
                }
            }
        }

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = rx.recv() => {
                    match res {
                        Ok(ref frame @ super::push_bridges::PresenceSseFrame::Online { ref agent_id, .. }) => {
                            if online_set.insert(agent_id.clone()) {
                                yield Ok::<Event, std::convert::Infallible>(
                                    Event::default()
                                        .event("presence")
                                        .data(frame.to_sse_json_string()),
                                );
                            }
                        }
                        Ok(ref frame @ super::push_bridges::PresenceSseFrame::Offline { ref agent_id }) => {
                            if online_set.remove(agent_id) {
                                yield Ok::<Event, std::convert::Infallible>(
                                    Event::default()
                                        .event("presence")
                                        .data(frame.to_sse_json_string()),
                                );
                            }
                        }
                        Ok(ref frame @ super::push_bridges::PresenceSseFrame::MachineRemoved { .. }) => {
                            yield Ok::<Event, std::convert::Infallible>(
                                Event::default()
                                    .event("presence")
                                    .data(frame.to_sse_json_string()),
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            let current: HashMap<String, DiscoveredAgentEntry> =
                                match state.agent.discovered_agents().await {
                                    Ok(agents) => agents
                                        .into_iter()
                                        .map(discovered_agent_entry)
                                        .map(|e| (e.agent_id.clone(), e))
                                        .collect(),
                                    Err(_) => HashMap::new(),
                                };
                            let departed: Vec<String> = online_set
                                .iter()
                                .filter(|id| !current.contains_key(*id))
                                .cloned()
                                .collect();
                            for agent_id in departed {
                                online_set.remove(&agent_id);
                                let frame = super::push_bridges::PresenceSseFrame::Offline { agent_id };
                                yield Ok::<Event, std::convert::Infallible>(
                                    Event::default()
                                        .event("presence")
                                        .data(frame.to_sse_json_string()),
                                );
                            }
                            for (agent_id, entry) in current {
                                if online_set.insert(agent_id.clone()) {
                                    let frame = super::push_bridges::PresenceSseFrame::Online {
                                        agent_id,
                                        reachable: Some(!entry.addresses.is_empty()),
                                    };
                                    yield Ok::<Event, std::convert::Infallible>(
                                        Event::default()
                                            .event("presence")
                                            .data(frame.to_sse_json_string()),
                                    );
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    };
    Sse::new(stream)
}

/// Decide whether a live direct message should be emitted on `/direct/events`
/// or `/ws/direct`, returning its stream `content_type` when accepted.
///
/// Protocol frames are never stored in DM history, so they bypass the backfill
/// dedupe set whether dropped or opted in; otherwise a protocol frame arriving
/// in the backfill overlap window would miss `dedupe`, clear it early, and
/// emit overlapping chat rows twice.
pub(super) fn accept_live_direct_message(
    msg: &crate::direct::DirectMessage,
    include_protocol: bool,
    dedupe: &mut Option<std::collections::HashSet<[u8; 32]>>,
) -> Option<&'static str> {
    let class = crate::history::classify::classify_dm_content(&msg.payload);
    if class.is_protocol {
        return include_protocol.then_some(class.content_type);
    }
    if let Some(set) = dedupe.as_mut() {
        let h = *blake3::hash(&msg.payload).as_bytes();
        if set.remove(&h) {
            if set.is_empty() {
                *dedupe = None;
            }
            return None;
        }
        *dedupe = None;
    }
    Some(class.content_type)
}

fn direct_message_event_data_with_type(
    msg: &crate::direct::DirectMessage,
    content_type: &'static str,
) -> serde_json::Value {
    let mut data = serde_json::json!({
        "sender": hex::encode(msg.sender.as_bytes()),
        "machine_id": hex::encode(msg.machine_id.as_bytes()),
        "payload": BASE64.encode(&msg.payload),
        "content_type": content_type,
        "received_at": msg.received_at,
        "received_at_utc": x0x_api::timestamp::format_utc_rfc3339_ms(msg.received_at),
        "verified": msg.verified,
        "trust_decision": msg.trust_decision.as_ref().map(|d| d.to_string())
    });
    if let Some(obj) = data.as_object_mut() {
        if let Some(origin) = &msg.observed_origin {
            if let Ok(value) = serde_json::to_value(origin) {
                obj.insert("observed_origin".to_string(), value);
            }
        }
        if let Some(request_id) = msg.request_id() {
            obj.insert(
                "request_id".to_string(),
                serde_json::Value::String(request_id.to_string()),
            );
        }
        if let Some(msg_id) = msg.msg_id() {
            obj.insert(
                "msg_id".to_string(),
                serde_json::Value::String(msg_id.to_string()),
            );
        }
    }
    data
}

fn history_direct_message_event_data(
    record: &crate::history::HistoryRecord,
    content_type: &'static str,
) -> serde_json::Value {
    let mut data = serde_json::json!({
        "sender": record.author_agent,
        "machine_id": record.author_machine,
        "payload": BASE64.encode(&record.payload),
        "content_type": content_type,
        "received_at": record.seen_at_ms,
        "received_at_utc": x0x_api::timestamp::try_format_utc_rfc3339_i64_ms(record.seen_at_ms),
        "verified": matches!(
            record.provenance,
            crate::history::Provenance::VerifiedEnvelope
        ),
        "direction": record.direction.as_str(),
        "msg_id": hex::encode(record.msg_id),
    });
    if let (Some(obj), Some(request_id)) = (data.as_object_mut(), record.logical_request_id) {
        obj.insert(
            "request_id".to_string(),
            serde_json::Value::String(hex::encode(request_id)),
        );
    }
    data
}

/// Serialize a received [`crate::direct::DirectMessage`] into the JSON
/// payload carried by the `/direct/events` SSE `direct_message` event.
///
/// `observed_origin` is inserted only when the message carries the opt-in
/// coarsened origin token — when the token is absent the key never appears,
/// not even as `null`. The token never reaches gossip, announcements, or
/// `/peers`.
#[cfg(test)]
fn direct_message_event_data(msg: &crate::direct::DirectMessage) -> serde_json::Value {
    let class = crate::history::classify::classify_dm_content(&msg.payload);
    direct_message_event_data_with_type(msg, class.content_type)
}

/// Query parameters for `GET /direct/events` (ADR-0023 §7 backfill).
#[derive(Debug, serde::Deserialize)]
pub(super) struct DirectEventsParams {
    /// Replay up to N stored DM rows as `history_direct_message` events,
    /// then a `live` event, then the live stream.
    backfill: Option<usize>,
    /// Opt in to daemon-internal protocol frames (`"protocol/*"`).
    /// Defaults to `false`, and is ignored without the durable owner token.
    #[serde(default)]
    include_protocol: bool,
}

fn is_direct_broadcast_event(event_type: &str) -> bool {
    super::routes::direct_outbox::is_direct_send_event(event_type)
        || matches!(
            event_type,
            super::routes::DIRECT_REQUEST_ACCEPTED_EVENT
                | super::routes::DIRECT_REQUEST_DROPPED_EVENT
        )
}

/// GET /direct/events — SSE stream of incoming direct messages and pending DM requests.
pub(super) async fn direct_events_sse(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::extract::Extension<super::rider_auth::ActorContext>>,
    axum::extract::Query(params): axum::extract::Query<DirectEventsParams>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>>> {
    if let Some(axum::extract::Extension(ref actor)) = actor {
        state.record_owner_history_read(actor);
    }
    tracing::info!("[6/6 x0xd] SSE client connected to /direct/events");
    // Live taps FIRST (ADR-0023 seam rule), then the stored backfill.
    let mut rx = state.agent.subscribe_direct();
    let mut dm_req_rx = state.dm_requests.subscribe();
    let mut bcast_rx = state.broadcast_tx.subscribe();
    let mut shutdown_rx = state.shutdown_notify.subscribe();

    // Stored rows are fetched up-front so the live tap above is already
    // established while the blocking query runs. Author refusal is NOT
    // decided here: a slow client can pause between events, and the check
    // must see the revocation state at the moment each event is emitted.
    let mut backfill_records: Option<Vec<crate::history::HistoryRecord>> = None;
    let mut backfill_dm_requests: Vec<crate::dm_requests::DmRequestSummary> = Vec::new();
    if let Some(limit) = params.backfill {
        if let Some(history) = state.agent.history() {
            let store = std::sync::Arc::clone(history.store());
            let q = crate::history::HistoryQuery {
                scope_kind: Some(0), // dm rows
                limit,
                ..Default::default()
            };
            match tokio::task::spawn_blocking(move || store.query(&q)).await {
                Ok(Ok(mut rows)) => {
                    rows.reverse(); // oldest-first replay
                    backfill_records = Some(rows.into_iter().map(|row| row.record).collect());
                }
                Ok(Err(e)) => {
                    tracing::warn!("direct SSE backfill query failed: {e}");
                }
                Err(e) => {
                    tracing::warn!("direct SSE backfill join failed: {e}");
                }
            }
        }
        if limit > 0 {
            let dm_store = Arc::clone(&state.dm_requests);
            let now_ms = crate::dm::now_unix_ms();
            let capped = limit.clamp(1, crate::dm_requests::MAX_TOTAL_REQUESTS);
            match crate::history::run_blocking(move || dm_store.list(None, None, capped, now_ms))
                .await
            {
                Ok(Ok(mut entries)) => {
                    entries.reverse(); // oldest-first replay
                    backfill_dm_requests = entries.into_iter().map(|e| e.to_summary()).collect();
                }
                Ok(Err(e)) => tracing::warn!("direct SSE dm_requests backfill failed: {e}"),
                Err(e) => tracing::warn!("direct SSE dm_requests backfill join failed: {e}"),
            }
        }
    }
    let emit_marker = params.backfill.is_some();
    let durable_owner = actor.is_some_and(|axum::extract::Extension(a)| a.is_durable_owner());
    let include_protocol = params.include_protocol && durable_owner;
    let gate_state = Arc::clone(&state);
    let mut a2a_pushes = super::a2a_events::A2aPushCursor::default();
    let retained_a2a_pushes = if include_protocol {
        a2a_pushes.catch_up(&state, params.backfill).await
    } else {
        Vec::new()
    };

    let stream = async_stream::stream! {
        // Hashes of rows actually emitted. A refused or filtered row is
        // omitted so a later live frame is not dropped if that sender is
        // allowed again.
        let mut dedupe = if backfill_records.is_some() {
            Some(std::collections::HashSet::new())
        } else {
            None
        };
        let mut seen_dm_request_ids: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut dm_req_open = true;
        let mut bcast_open = true;

        if let Some(records) = backfill_records {
            for record in records {
                let class = crate::history::classify::classify_dm_content(&record.payload);
                if class.is_protocol && !include_protocol {
                    continue;
                }
                if super::delivery_gate::stored_dm_delivery_refused(
                    &gate_state,
                    record.author_agent.as_deref(),
                    record.author_machine.as_deref(),
                )
                .await
                {
                    continue;
                }
                if let Some(hashes) = dedupe.as_mut() {
                    hashes.insert(*blake3::hash(&record.payload).as_bytes());
                }
                let data = history_direct_message_event_data(&record, class.content_type);
                yield Ok(Event::default()
                    .event("history_direct_message")
                    .data(data.to_string()));
            }
        }
        for summary in backfill_dm_requests {
            seen_dm_request_ids.insert(summary.id.clone());
            let data = direct_request_sse_data(&summary);
            yield Ok(Event::default().event(DIRECT_REQUEST_EVENT).data(data));
        }
        for event in retained_a2a_pushes {
            yield Ok(broadcast_sse_event(event));
        }
        if emit_marker {
            yield Ok(Event::default().event("live").data("{}"));
        }
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    tracing::info!("[6/6 x0xd] direct SSE client closing due to daemon shutdown");
                    break;
                }
                maybe_msg = rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    let evicted = rx.take_evicted();
                    if evicted > 0 {
                        tracing::warn!(evicted, "[6/6 x0xd] direct SSE client lost queued direct messages");
                        yield Ok(resync_sse_event(DIRECT_MESSAGE_RESYNC_STREAM));
                    }
                    if msg
                        .trust_decision
                        .is_some_and(|d| d != crate::trust::TrustDecision::Accept)
                    {
                        continue;
                    }
                    let Some(content_type) = accept_live_direct_message(
                        &msg,
                        include_protocol,
                        &mut dedupe,
                    ) else {
                        continue;
                    };
                    tracing::debug!(
                        target: "dm.trace",
                        stage = "inbound_sse_yielded",
                        sender = %hex::encode(msg.sender.as_bytes()),
                        machine_id = %hex::encode(msg.machine_id.as_bytes()),
                        bytes = msg.payload.len(),
                        content_type,
                    );
                    let data = direct_message_event_data_with_type(&msg, content_type);
                    let event = Event::default()
                        .event("direct_message")
                        .data(data.to_string());
                    yield Ok(event);
                }
                result = dm_req_rx.recv(), if dm_req_open => {
                    match result {
                        Ok(summary) => {
                            if seen_dm_request_ids.remove(&summary.id) {
                                continue;
                            }
                            let data = direct_request_sse_data(&summary);
                            yield Ok(Event::default().event(DIRECT_REQUEST_EVENT).data(data));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "[6/6 x0xd] direct SSE client lagged behind dm_requests stream");
                            yield Ok(resync_sse_event(DIRECT_REQUEST_EVENT));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            dm_req_open = false;
                        }
                    }
                }
                result = bcast_rx.recv(), if bcast_open => {
                    match result {
                        Ok(event) => {
                            if super::a2a_events::is_a2a_event(&event) {
                                if !super::a2a_events::live_a2a_event_allowed(
                                    &gate_state,
                                    &event,
                                    include_protocol,
                                )
                                .await
                                    || !a2a_pushes.admit_live(&event)
                                {
                                    continue;
                                }
                            } else if !is_direct_broadcast_event(&event.event_type) {
                                continue;
                            }
                            yield Ok(broadcast_sse_event(event));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "[6/6 x0xd] direct SSE client lagged behind broadcast stream");
                            yield Ok(resync_sse_event(DIRECT_REQUEST_EVENT));
                            yield Ok(resync_sse_event("direct_send"));
                            if include_protocol {
                                yield Ok(resync_sse_event(super::a2a_events::A2A_RESYNC_STREAM));
                                for event in a2a_pushes.catch_up(&gate_state, None).await {
                                    yield Ok(broadcast_sse_event(event));
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            bcast_open = false;
                        }
                    }
                }
            }
        }
    };

    Sse::new(stream).keep_alive(
        axum::response::sse::KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

/// GET /peers/events — SSE stream of ant-quic 0.27.1 `PeerLifecycleEvent`s.
///
/// Emits `Established`, `Replaced`, `Closing`, `Closed`, `ReaderExited`
/// transitions for every peer this node has a connection to. Useful for
/// dashboards and the Chrome/Dioxus/Apple harness proof runs.
pub(super) async fn peer_events_handler(
    State(state): State<Arc<AppState>>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Some(network) = state.agent.network() else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network not initialized")
            .into_response();
    };
    let Some(rx) = network.subscribe_all_peer_events().await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "network node not running")
            .into_response();
    };
    Sse::new(peer_event_stream(rx, state.shutdown_notify.subscribe())).into_response()
}

fn peer_event_stream(
    mut rx: tokio::sync::broadcast::Receiver<(ant_quic::PeerId, ant_quic::PeerLifecycleEvent)>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> impl tokio_stream::Stream<Item = Result<Event, std::convert::Infallible>> {
    async_stream::stream! {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                r = rx.recv() => {
                    match r {
                        Ok((peer, ev)) => {
                            let payload = serde_json::json!({
                                "peer_id": hex::encode(peer.0),
                                "event": format!("{ev:?}"),
                                "at_ms": std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis() as u64)
                                    .unwrap_or(0),
                            });
                            let data = serde_json::to_string(&payload).unwrap_or_default();
                            yield Ok::<_, std::convert::Infallible>(
                                Event::default().event(PEER_LIFECYCLE_STREAM).data(data));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "[6/6 x0xd] peer events SSE client lagged");
                            yield Ok(resync_sse_event(PEER_LIFECYCLE_STREAM));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::connectivity::ObservedOrigin;
    use crate::direct::DirectMessage;
    use crate::identity::{AgentId, MachineId};

    fn dm_with_origin(origin: Option<ObservedOrigin>) -> DirectMessage {
        let mut msg = DirectMessage::new(
            AgentId([0x8a; 32]),
            MachineId([0xb2; 32]),
            b"hello".to_vec(),
        );
        msg.received_at = 1_774_860_000;
        msg.verified = true;
        msg.observed_origin = origin;
        msg
    }

    #[test]
    fn direct_message_event_data_is_byte_identical_without_origin() {
        // When the opt-in coarsened origin token is absent, no
        // `observed_origin` key serializes, not even as null.
        let data = direct_message_event_data(&dm_with_origin(None));
        let s = data.to_string();
        assert!(
            !s.contains("observed_origin"),
            "absent token must not serialize: {s}"
        );
        assert_eq!(
            s,
            format!(
                "{{\"content_type\":\"chat\",\"machine_id\":\"{}\",\"payload\":\"aGVsbG8=\",\"received_at\":1774860000,\"received_at_utc\":\"{}\",\"sender\":\"{}\",\"trust_decision\":null,\"verified\":true}}",
                hex::encode([0xb2; 32]),
                x0x_api::timestamp::format_utc_rfc3339_ms(1_774_860_000),
                hex::encode([0x8a; 32]),
            )
        );
    }

    #[test]
    fn direct_message_event_data_inserts_masked_origin_when_present() {
        // Opted-in nodes emit the masked token on the DM-receive event;
        // relayed observation => direct=false, CGNAT => cgnat=true.
        let origin = ObservedOrigin {
            observed_prefix: "203.0.113.0/24".to_string(),
            direct: false,
            cgnat: true,
        };
        let data = direct_message_event_data(&dm_with_origin(Some(origin)));
        assert_eq!(
            data["observed_origin"],
            serde_json::json!({
                "observed_prefix": "203.0.113.0/24",
                "direct": false,
                "cgnat": true
            })
        );
        // The pre-existing fields are untouched by the insertion.
        assert_eq!(data["content_type"], "chat");
        assert_eq!(data["payload"], "aGVsbG8=");
        assert_eq!(data["verified"], true);
        assert_eq!(data["received_at"], 1_774_860_000);
        assert!(data["trust_decision"].is_null());
    }

    #[test]
    fn direct_events_params_defaults_include_protocol_to_false() {
        let axum::extract::Query(default) =
            axum::extract::Query::<DirectEventsParams>::try_from_uri(
                &axum::http::Uri::from_static("/direct/events"),
            )
            .expect("deserialize empty query");
        assert_eq!(default.backfill, None);
        assert!(!default.include_protocol);

        let axum::extract::Query(opted_in) =
            axum::extract::Query::<DirectEventsParams>::try_from_uri(
                &axum::http::Uri::from_static("/direct/events?backfill=25&include_protocol=true"),
            )
            .expect("deserialize query with include_protocol");
        assert_eq!(opted_in.backfill, Some(25));
        assert!(opted_in.include_protocol);
    }

    #[test]
    fn live_direct_filter_drops_protocol_before_backfill_dedupe() {
        let chat_payload = b"hello backfilled".to_vec();
        let mut dedupe = Some(std::collections::HashSet::from([*blake3::hash(
            &chat_payload,
        )
        .as_bytes()]));

        let protocol_msg = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            br#"{"message_type":"treekem_catchup_request","group_id":"g"}"#.to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&protocol_msg, false, &mut dedupe),
            None
        );
        assert!(
            dedupe.is_some(),
            "suppressed protocol frame must not clear backfill dedupe state"
        );

        let overlapping_chat =
            DirectMessage::new(AgentId([0x11; 32]), MachineId([0x22; 32]), chat_payload);
        assert_eq!(
            accept_live_direct_message(&overlapping_chat, false, &mut dedupe),
            None,
            "overlapping chat row must still be deduplicated"
        );
        assert!(dedupe.is_none());

        assert_eq!(
            accept_live_direct_message(&protocol_msg, true, &mut dedupe),
            Some("protocol/treekem_catchup")
        );

        let file_offer = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            br#"{"type":"file-offer","transfer_id":"t1"}"#.to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&file_offer, false, &mut dedupe),
            Some("file_transfer")
        );

        let binary = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            vec![0xff, 0xfe, 0x00],
        );
        assert_eq!(
            accept_live_direct_message(&binary, false, &mut dedupe),
            Some("binary")
        );
    }

    #[test]
    fn live_direct_filter_preserves_backfill_dedupe_when_include_protocol_is_true() {
        let chat_payload = b"hello backfilled".to_vec();
        let mut dedupe = Some(std::collections::HashSet::from([*blake3::hash(
            &chat_payload,
        )
        .as_bytes()]));

        let protocol_msg = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            br#"{"message_type":"treekem_catchup_request","group_id":"g"}"#.to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&protocol_msg, true, &mut dedupe),
            Some("protocol/treekem_catchup"),
            "opted-in protocol frame must be emitted"
        );
        assert!(
            dedupe.is_some(),
            "opted-in protocol frame must not clear backfill dedupe state"
        );

        let overlapping_chat =
            DirectMessage::new(AgentId([0x11; 32]), MachineId([0x22; 32]), chat_payload);
        assert_eq!(
            accept_live_direct_message(&overlapping_chat, true, &mut dedupe),
            None,
            "overlapping chat row after an opted-in protocol frame must still be deduplicated"
        );
        assert!(dedupe.is_none());

        let fresh_chat = DirectMessage::new(
            AgentId([0x11; 32]),
            MachineId([0x22; 32]),
            b"fresh live chat".to_vec(),
        );
        assert_eq!(
            accept_live_direct_message(&fresh_chat, true, &mut dedupe),
            Some("chat")
        );
    }

    pub(in crate::server) async fn read_sse_until(
        stream: &mut axum::body::BodyDataStream,
        needle: &str,
    ) -> String {
        use futures::StreamExt as _;
        let mut buf = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !buf.contains(needle) {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            let chunk = tokio::time::timeout(rem, stream.next())
                .await
                .expect("timed out waiting for SSE frame")
                .expect("SSE stream ended")
                .expect("SSE chunk");
            buf.push_str(&String::from_utf8_lossy(&chunk));
        }
        buf
    }

    fn sample_dm_request(seed: u8, seq: u8, now_ms: u64) -> crate::dm_requests::NewDmRequest {
        let mut req_id = [0u8; 16];
        req_id[0] = seed;
        req_id[1] = seq;
        crate::dm_requests::NewDmRequest {
            request_id: req_id,
            sender_agent_id: hex::encode([seed; 32]),
            sender_machine_id: hex::encode([seed.wrapping_add(1); 32]),
            sender_user_id: hex::encode([seed.wrapping_add(2); 32]),
            origin_authenticated: true,
            sender_pubkey: vec![seed; 16],
            payload: format!("hello-req-{seed}-{seq}").into_bytes(),
            content_type: "text/plain".to_string(),
            received_at_ms: now_ms,
            protocol_version: 1,
        }
    }

    pub(in crate::server) async fn install_request_access_group(
        state: &Arc<AppState>,
        tag: &[u8],
        name: &str,
        home: bool,
    ) -> String {
        let group_id = hex::encode(blake3::hash(tag).as_bytes());
        let mut info = crate::groups::GroupInfo::with_policy(
            name.to_string(),
            String::new(),
            state.agent.agent_id(),
            group_id.clone(),
            crate::groups::GroupPolicyPreset::PublicRequestSecure.to_policy(),
        );
        if home {
            info.home = Some(crate::groups::HomeMetadata {
                primary_agent: hex::encode(state.agent.agent_id().as_bytes()),
                placements: std::collections::BTreeMap::new(),
                provisioned_at_ms: 1,
            });
        }
        let now_ms = crate::dm::now_unix_ms();
        info.seal_commit(state.agent.identity().agent_keypair(), now_ms)
            .expect("seal group");
        let stable_gid = info.stable_group_id().to_string();
        state
            .named_groups
            .write()
            .await
            .insert(stable_gid.clone(), info);
        assert_eq!(
            crate::server::routes::named_groups::save_named_groups_checked(state)
                .await
                .expect("save groups"),
            crate::server::routes::named_groups::AtomicWriteOutcome::Durable
        );
        stable_gid
    }

    pub(in crate::server) async fn apply_join_request(
        state: &Arc<AppState>,
        group_id: &str,
        message: Option<&str>,
    ) -> String {
        let requester_kp = crate::identity::AgentKeypair::generate().expect("requester key");
        let requester_hex = hex::encode(requester_kp.agent_id().as_bytes());
        let now_ms = crate::dm::now_unix_ms();
        let req = crate::groups::JoinRequest::new(
            group_id.to_string(),
            requester_hex.clone(),
            message.map(str::to_string),
            now_ms,
        );
        let req_id = req.request_id.clone();
        let commit = {
            let groups = state.named_groups.read().await;
            let mut copy = groups.get(group_id).expect("group installed").clone();
            copy.join_requests.insert(req_id.clone(), req.clone());
            copy.seal_commit(&requester_kp, now_ms).expect("seal req")
        };
        let event =
            crate::server::routes::named_groups::NamedGroupMetadataEvent::JoinRequestCreated {
                group_id: group_id.to_string(),
                request_id: req_id.clone(),
                requester_agent_id: requester_hex,
                message: message.map(str::to_string),
                ts: now_ms,
                requester_kem_public_key_b64: None,
                treekem_key_package_b64: None,
                commit: Some(commit),
            };
        let applied = Box::pin(
            crate::server::routes::named_groups::apply_named_group_metadata_event(
                state,
                event,
                requester_kp.agent_id(),
                true,
                None,
            ),
        )
        .await;
        assert!(applied.accepted, "JoinRequestCreated must apply cleanly");
        req_id
    }

    pub(in crate::server) async fn isolated_test_state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path();
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate().expect("agent key"))
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_user_key_path(data_dir.join("user.key"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(crate::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..crate::history::HistoryConfig::default()
                })
                .build()
                .await
                .expect("agent"),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await
        .expect("test state");
        (state, dir)
    }

    fn run_with_large_stack<F>(fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_stack_size(16 * 1024 * 1024)
                    .enable_all()
                    .build()
                    .expect("build tokio runtime");
                rt.block_on(fut);
            })
            .expect("spawn test thread")
            .join()
            .expect("join test thread");
    }

    #[test]
    fn events_sse_pushes_live_direct_request_and_group_join_request() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let gid =
                install_request_access_group(&state, b"sse-live-join", "builders", false).await;

            let sse = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(
                    crate::server::rider_auth::ActorContext::Owner { durable: true },
                )),
                axum::extract::Query(EventsParams::default()),
            )
            .await;
            let resp = axum::response::IntoResponse::into_response(sse);
            assert_eq!(resp.status(), StatusCode::OK);
            let mut stream = resp.into_body().into_data_stream();

            let now_ms = crate::dm::now_unix_ms();
            let dm_req = sample_dm_request(0x31, 1, now_ms);
            let crate::dm_requests::EnqueueOutcome::Inserted(dm_id) = state
                .dm_requests
                .enqueue_async(dm_req.clone(), now_ms)
                .await
                .expect("enqueue")
            else {
                panic!("expected Inserted");
            };

            let first = read_sse_until(&mut stream, &dm_id).await;
            assert!(first.contains("event: direct.request"), "{first}");
            assert!(first.contains("\"preview\":\"hello-req-49-1\""), "{first}");

            // Duplicate enqueue must not re-emit on the stream.
            let dup = state
                .dm_requests
                .enqueue_async(dm_req, now_ms + 1)
                .await
                .expect("dup");
            assert_eq!(
                dup,
                crate::dm_requests::EnqueueOutcome::Duplicate(dm_id.clone())
            );

            let join_id = apply_join_request(&state, &gid, Some("please add me")).await;
            let second = read_sse_until(&mut stream, &join_id).await;
            assert!(second.contains("event: group.join_request"), "{second}");
            assert!(second.contains(&gid), "{second}");
            assert!(second.contains("\"group_name\":\"builders\""), "{second}");
            assert!(
                !second.contains(&dm_id),
                "duplicate DM request must not re-emit: {second}"
            );
        });
    }

    #[test]
    fn events_sse_session_token_hides_owner_certified_join_requests() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let home_gid =
                install_request_access_group(&state, b"sse-home", "home-group", true).await;
            let pub_gid =
                install_request_access_group(&state, b"sse-pub", "public-group", false).await;

            let sse = events_sse(
                State(Arc::clone(&state)),
                Some(axum::extract::Extension(
                    crate::server::rider_auth::ActorContext::Owner { durable: false },
                )),
                axum::extract::Query(EventsParams::default()),
            )
            .await;
            let mut stream = axum::response::IntoResponse::into_response(sse)
                .into_body()
                .into_data_stream();

            let home_req_id = apply_join_request(&state, &home_gid, Some("secret-home")).await;
            let pub_req_id = apply_join_request(&state, &pub_gid, Some("public-req")).await;

            let text = read_sse_until(&mut stream, &pub_req_id).await;
            assert!(text.contains(&pub_req_id), "{text}");
            assert!(
                !text.contains(&home_req_id),
                "session token must not receive Home/OwnerCertified join_request: {text}"
            );
        });
    }

    #[tokio::test]
    async fn direct_events_sse_pushes_live_direct_request() {
        let (state, _dir) = isolated_test_state().await;

        let sse = direct_events_sse(
            State(Arc::clone(&state)),
            None,
            axum::extract::Query(DirectEventsParams {
                backfill: None,
                include_protocol: false,
            }),
        )
        .await;
        let mut stream = axum::response::IntoResponse::into_response(sse)
            .into_body()
            .into_data_stream();

        let now_ms = crate::dm::now_unix_ms();
        let crate::dm_requests::EnqueueOutcome::Inserted(dm_id) = state
            .dm_requests
            .enqueue_async(sample_dm_request(0x42, 1, now_ms), now_ms)
            .await
            .expect("enqueue")
        else {
            panic!("expected Inserted");
        };

        let text = read_sse_until(&mut stream, &dm_id).await;
        assert!(text.contains("event: direct.request"), "{text}");
        assert!(text.contains("\"preview\":\"hello-req-66-1\""), "{text}");
    }

    #[test]
    fn direct_events_and_events_reconnect_backfill_recovers_missed_requests() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let gid =
                install_request_access_group(&state, b"sse-reconnect", "reconnect-group", false)
                    .await;

            // Initial connection reaches `live`, then drops (simulated network failure).
            {
                let sse = direct_events_sse(
                    State(Arc::clone(&state)),
                    None,
                    axum::extract::Query(DirectEventsParams {
                        backfill: Some(50),
                        include_protocol: false,
                    }),
                )
                .await;
                let mut stream = axum::response::IntoResponse::into_response(sse)
                    .into_body()
                    .into_data_stream();
                let initial = read_sse_until(&mut stream, "event: live").await;
                assert!(initial.contains("event: live"), "{initial}");
            }

            // While disconnected, a DM request and a group join request arrive.
            let now_ms = crate::dm::now_unix_ms();
            let crate::dm_requests::EnqueueOutcome::Inserted(dm_id) = state
                .dm_requests
                .enqueue_async(sample_dm_request(0x55, 1, now_ms), now_ms)
                .await
                .expect("enqueue while disconnected")
            else {
                panic!("expected Inserted");
            };
            let join_id = apply_join_request(&state, &gid, Some("missed-while-offline")).await;

            // Reconnect `/direct/events?backfill=50` -> recovers missed DM request before `live`.
            {
                let sse = direct_events_sse(
                    State(Arc::clone(&state)),
                    None,
                    axum::extract::Query(DirectEventsParams {
                        backfill: Some(50),
                        include_protocol: false,
                    }),
                )
                .await;
                let mut stream = axum::response::IntoResponse::into_response(sse)
                    .into_body()
                    .into_data_stream();
                let replayed = read_sse_until(&mut stream, "event: live").await;
                let idx_req = replayed.find(&dm_id).expect("missed dm request replayed");
                let idx_live = replayed.find("event: live").expect("live marker");
                assert!(
                    idx_req < idx_live,
                    "missed request must precede live marker: {replayed}"
                );

                // Live request after reconnect arrives cleanly without replaying `dm_id`.
                let crate::dm_requests::EnqueueOutcome::Inserted(dm_id_2) = state
                    .dm_requests
                    .enqueue_async(sample_dm_request(0x55, 2, now_ms + 5), now_ms + 5)
                    .await
                    .expect("enqueue live")
                else {
                    panic!("expected Inserted");
                };
                let live_text = read_sse_until(&mut stream, &dm_id_2).await;
                assert!(!live_text.contains(&dm_id), "{live_text}");
            }

            // Reconnect `/events?backfill=50` -> recovers both DM request and join request before `live`.
            {
                let sse = events_sse(
                    State(Arc::clone(&state)),
                    Some(axum::extract::Extension(
                        crate::server::rider_auth::ActorContext::Owner { durable: true },
                    )),
                    axum::extract::Query(EventsParams { backfill: Some(50) }),
                )
                .await;
                let mut stream = axum::response::IntoResponse::into_response(sse)
                    .into_body()
                    .into_data_stream();
                let replayed = read_sse_until(&mut stream, "event: live").await;
                let idx_dm = replayed
                    .find(&dm_id)
                    .expect("dm request replayed on /events");
                let idx_join = replayed
                    .find(&join_id)
                    .expect("join request replayed on /events");
                let idx_live = replayed.find("event: live").expect("live marker");
                assert!(idx_dm < idx_live && idx_join < idx_live, "{replayed}");
            }

            // Once DM request is resolved (`take_by_id`), reconnect backfill must not replay it.
            assert!(state
                .dm_requests
                .take_by_id(&dm_id, now_ms + 10)
                .unwrap()
                .is_some());
            let sse = direct_events_sse(
                State(Arc::clone(&state)),
                None,
                axum::extract::Query(DirectEventsParams {
                    backfill: Some(50),
                    include_protocol: false,
                }),
            )
            .await;
            let mut stream = axum::response::IntoResponse::into_response(sse)
                .into_body()
                .into_data_stream();
            let after_resolve = read_sse_until(&mut stream, "event: live").await;
            assert!(
                !after_resolve.contains(&dm_id),
                "resolved request must not replay on reconnect: {after_resolve}"
            );
        });
    }

    #[tokio::test]
    async fn direct_events_sse_includes_type_discriminator_for_live_and_backfill_requests() {
        let (state, _dir) = isolated_test_state().await;
        let now_ms = crate::dm::now_unix_ms();

        let crate::dm_requests::EnqueueOutcome::Inserted(backfill_id) = state
            .dm_requests
            .enqueue_async(sample_dm_request(0x61, 1, now_ms), now_ms)
            .await
            .expect("enqueue backfill")
        else {
            panic!("expected Inserted");
        };

        let sse = direct_events_sse(
            State(Arc::clone(&state)),
            None,
            axum::extract::Query(DirectEventsParams {
                backfill: Some(10),
                include_protocol: false,
            }),
        )
        .await;
        let mut stream = axum::response::IntoResponse::into_response(sse)
            .into_body()
            .into_data_stream();

        let backfill_text = read_sse_until(&mut stream, "event: live").await;
        let backfill_data_line = backfill_text
            .lines()
            .find(|line| line.starts_with("data: ") && line.contains(&backfill_id))
            .expect("backfill direct.request data line");
        let backfill_json: serde_json::Value =
            serde_json::from_str(backfill_data_line.strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(backfill_json["type"], "direct.request");
        assert_eq!(backfill_json["id"], backfill_id);
        assert_eq!(backfill_json["preview"], "hello-req-97-1");

        let crate::dm_requests::EnqueueOutcome::Inserted(live_id) = state
            .dm_requests
            .enqueue_async(sample_dm_request(0x62, 1, now_ms + 1), now_ms + 1)
            .await
            .expect("enqueue live")
        else {
            panic!("expected Inserted");
        };
        let live_text = read_sse_until(&mut stream, &live_id).await;
        let live_data_line = live_text
            .lines()
            .find(|line| line.starts_with("data: ") && line.contains(&live_id))
            .expect("live direct.request data line");
        let live_json: serde_json::Value =
            serde_json::from_str(live_data_line.strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(live_json["type"], "direct.request");
        assert_eq!(live_json["id"], live_id);
        assert_eq!(live_json["preview"], "hello-req-98-1");
    }

    #[test]
    fn sse_lagged_dm_requests_emits_resync_frame() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;

            let events_resp = axum::response::IntoResponse::into_response(
                events_sse(
                    State(Arc::clone(&state)),
                    Some(axum::extract::Extension(
                        crate::server::rider_auth::ActorContext::Owner { durable: true },
                    )),
                    axum::extract::Query(EventsParams::default()),
                )
                .await,
            );
            let mut events_stream = events_resp.into_body().into_data_stream();

            let direct_resp = axum::response::IntoResponse::into_response(
                direct_events_sse(
                    State(Arc::clone(&state)),
                    None,
                    axum::extract::Query(DirectEventsParams {
                        backfill: None,
                        include_protocol: false,
                    }),
                )
                .await,
            );
            let mut direct_stream = direct_resp.into_body().into_data_stream();

            for i in 0..270u16 {
                state
                    .dm_requests
                    .notify_inserted_for_test(crate::dm_requests::DmRequestSummary {
                        id: format!("lag-{i:04}"),
                        request_id: format!("{i:032x}"),
                        sender_agent_id: "aa".repeat(32),
                        sender_machine_id: "bb".repeat(32),
                        sender_user_id: "cc".repeat(32),
                        origin_authenticated: true,
                        content_type: "text/plain".to_string(),
                        payload_bytes: 4,
                        preview: Some("lag".to_string()),
                        received_at_ms: 1_700_000_000_000 + u64::from(i),
                        expires_at_ms: 1_700_604_800_000,
                        protocol_version: 1,
                    });
            }

            let events_text = read_sse_until(&mut events_stream, "event: resync").await;
            assert!(
                events_text.contains("\"type\":\"resync\"")
                    && events_text.contains("\"stream\":\"direct.request\""),
                "{events_text}"
            );
            let direct_text = read_sse_until(&mut direct_stream, "event: resync").await;
            assert!(
                direct_text.contains("\"type\":\"resync\"")
                    && direct_text.contains("\"stream\":\"direct.request\""),
                "{direct_text}"
            );
        });
    }

    async fn open_events(
        state: &Arc<AppState>,
        params: EventsParams,
    ) -> axum::body::BodyDataStream {
        axum::response::IntoResponse::into_response(
            events_sse(
                State(Arc::clone(state)),
                Some(axum::extract::Extension(
                    crate::server::rider_auth::ActorContext::Owner { durable: true },
                )),
                axum::extract::Query(params),
            )
            .await,
        )
        .into_body()
        .into_data_stream()
    }

    pub(in crate::server) fn a2a_push_wire_frame(token: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "x0xBinding": crate::a2a::binding::X0X_BINDING_VERSION,
            "corrId": "p1",
            "kind": "push",
            "seq": 1,
            "taskId": "t1",
            "jsonrpc": { "token": token },
        }))
        .expect("serialize a2a push frame")
    }

    pub(in crate::server) fn whitespace_led_a2a_push_wire_frame(token: &str) -> Vec<u8> {
        [b" \n\t\r".as_slice(), &a2a_push_wire_frame(token)].concat()
    }

    #[test]
    fn direct_events_a2a_wire_frames_require_the_durable_token() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let sender = crate::identity::AgentKeypair::generate()
                .expect("sender")
                .agent_id();
            let machine = crate::identity::MachineKeypair::generate()
                .expect("machine")
                .machine_id();
            let sender_hex = hex::encode(sender.as_bytes());
            let stored = [
                a2a_push_wire_frame("stored-token"),
                whitespace_led_a2a_push_wire_frame("stored-token"),
            ];
            let live = [
                a2a_push_wire_frame("live-token"),
                whitespace_led_a2a_push_wire_frame("live-token"),
            ];
            for payload in &stored {
                state
                    .agent
                    .history()
                    .expect("history")
                    .store()
                    .insert(&crate::history::HistoryRecord {
                        msg_id: crate::history::HistoryRecord::compute_msg_id(None, payload),
                        scope: crate::history::Scope::Dm(sender_hex.clone()),
                        author_agent: Some(sender_hex.clone()),
                        author_machine: Some(hex::encode(machine.as_bytes())),
                        author_pubkey: None,
                        sent_at_ms: 1_000,
                        seen_at_ms: 1_000,
                        direction: crate::history::Direction::Inbound,
                        content_type: "text/plain".to_string(),
                        payload: payload.clone(),
                        signed_artifact: None,
                        signature: None,
                        sig_context: None,
                        provenance: crate::history::Provenance::VerifiedEnvelope,
                        replace_key: None,
                        thread_root: None,
                        thread_parent: None,
                        ingress_sender_agent: None,
                        logical_request_id: None,
                    })
                    .expect("insert stored frame");
            }

            let session = state.sessions.issue();
            let durable = state.api_token.clone();
            let opted_in = "/direct/events?include_protocol=true&backfill=10";
            let default = "/direct/events?backfill=10";
            for (label, path, token, delivered) in [
                ("session", opted_in, Some(session.clone()), false),
                ("session, default", default, Some(session), false),
                ("durable", opted_in, Some(durable.clone()), true),
                ("durable, default", default, Some(durable), false),
                ("no actor", opted_in, None, false),
            ] {
                let app = axum::Router::new()
                    .route("/direct/events", axum::routing::get(direct_events_sse));
                let mut request = axum::http::Request::get(path);
                let app = if let Some(token) = token {
                    request = request.header("authorization", format!("Bearer {token}"));
                    app.layer(axum::middleware::from_fn_with_state(
                        Arc::clone(&state),
                        crate::server::auth::auth_middleware,
                    ))
                } else {
                    app
                };
                let response = tower::ServiceExt::oneshot(
                    app.with_state(Arc::clone(&state)),
                    request.body(axum::body::Body::empty()).expect("request"),
                )
                .await
                .expect("response");
                assert_eq!(response.status(), StatusCode::OK, "{label}");
                let mut stream = response.into_body().into_data_stream();

                let mut text = read_sse_until(&mut stream, "event: live").await;
                for payload in live.iter().cloned().chain([b"chat".to_vec()]) {
                    state
                        .agent
                        .direct_messaging()
                        .handle_incoming(
                            machine,
                            sender,
                            payload,
                            true,
                            Some(crate::trust::TrustDecision::Accept),
                            None,
                        )
                        .await;
                }
                text.push_str(&read_sse_until(&mut stream, &BASE64.encode(b"chat")).await);

                for frame in stored.iter().chain(&live) {
                    assert_eq!(
                        text.contains(&BASE64.encode(frame)),
                        delivered,
                        "{label}: {text}"
                    );
                }
                assert_eq!(text.contains("protocol/a2a"), delivered, "{label}: {text}");
            }
        });
    }

    #[test]
    fn live_a2a_events_require_durable_owner_and_pass_delivery_gate() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let allowed_peer = crate::identity::AgentKeypair::generate().expect("allowed");
            let blocked_peer = crate::identity::AgentKeypair::generate().expect("blocked");
            let allowed_hex = hex::encode(allowed_peer.agent_id().0);
            let blocked_hex = hex::encode(blocked_peer.agent_id().0);

            // Block `blocked_peer` in the contact store so delivery_gate refuses it.
            {
                let store = state.agent.contact_store();
                let mut contacts = store.write().await;
                contacts.set_trust(
                    &blocked_peer.agent_id(),
                    crate::contacts::TrustLevel::Blocked,
                );
            }

            // Open one non-durable session token stream and one durable owner stream.
            let mut non_durable = axum::response::IntoResponse::into_response(
                events_sse(
                    State(Arc::clone(&state)),
                    Some(axum::extract::Extension(
                        crate::server::rider_auth::ActorContext::Owner { durable: false },
                    )),
                    axum::extract::Query(EventsParams::default()),
                )
                .await,
            )
            .into_body()
            .into_data_stream();
            let mut durable = open_events(&state, EventsParams::default()).await;

            // Broadcast live a2a.stream from blocked peer, then from allowed peer, then a sentinel.
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: crate::server::a2a_events::A2A_STREAM_EVENT.to_string(),
                data: serde_json::json!({
                    "sender": blocked_hex,
                    "corr_id": "c-blocked",
                    "task_id": "t-blocked",
                    "seq": 0,
                    "jsonrpc": {},
                }),
            });
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: crate::server::a2a_events::A2A_STREAM_EVENT.to_string(),
                data: serde_json::json!({
                    "sender": allowed_hex,
                    "corr_id": "c-allowed",
                    "task_id": "t-allowed",
                    "seq": 0,
                    "jsonrpc": {},
                }),
            });
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: "status".to_string(),
                data: serde_json::json!({ "marker": "done-marker" }),
            });

            let non_durable_text = read_sse_until(&mut non_durable, "done-marker").await;
            assert!(
                !non_durable_text.contains("t-allowed") && !non_durable_text.contains("t-blocked"),
                "non-durable owner must not receive live a2a.* events: {non_durable_text}"
            );

            let durable_text = read_sse_until(&mut durable, "done-marker").await;
            assert!(
                durable_text.contains("t-allowed"),
                "durable owner must receive allowed peer's live a2a.stream: {durable_text}"
            );
            assert!(
                !durable_text.contains("t-blocked"),
                "delivery_gate must block refused peer's live a2a.stream: {durable_text}"
            );
        });
    }

    #[test]
    fn events_sse_session_token_gets_only_the_session_visible_system_events() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let mut session = axum::response::IntoResponse::into_response(
                events_sse(
                    State(Arc::clone(&state)),
                    Some(axum::extract::Extension(
                        crate::server::rider_auth::ActorContext::Owner { durable: false },
                    )),
                    axum::extract::Query(EventsParams::default()),
                )
                .await,
            )
            .into_body()
            .into_data_stream();
            let mut durable = open_events(&state, EventsParams::default()).await;

            let session_visible = [
                crate::server::system_events::HEALTH_VERDICT_EVENT,
                crate::server::system_events::UPGRADE_STATE_EVENT,
                crate::server::system_events::NETWORK_RESUME_EVENT,
                crate::server::report::REPORT_RECEIVED_EVENT,
            ];
            let durable_only = [
                crate::server::push_bridges::SYSTEM_REVOCATION_STATUS_EVENT,
                "system.unknown",
            ];
            for event_type in durable_only
                .into_iter()
                .chain(session_visible)
                .chain(["message"])
            {
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: event_type.to_string(),
                    data: serde_json::json!({}),
                });
            }

            let session_text = read_sse_until(&mut session, "event: message").await;
            let durable_text = read_sse_until(&mut durable, "event: message").await;
            for event_type in session_visible {
                let line = format!("event: {event_type}\n");
                assert!(session_text.contains(&line), "{session_text}");
                assert!(durable_text.contains(&line), "{durable_text}");
            }
            for event_type in durable_only {
                let line = format!("event: {event_type}\n");
                assert!(!session_text.contains(&line), "{session_text}");
                assert!(durable_text.contains(&line), "{durable_text}");
            }
        });
    }

    #[test]
    fn a2a_push_without_a_subscriber_reaches_clients_that_attach_later() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let peer = crate::identity::AgentKeypair::generate().expect("peer");
            let push = |task: &str| {
                crate::server::a2a_events::tests::push_from(
                    &state.broadcast_tx,
                    &state.a2a_tracker,
                    &peer,
                    task,
                    0,
                );
            };
            push("detached-1");
            push("detached-2");

            let mut plain = open_events(&state, EventsParams::default()).await;
            let text = read_sse_until(&mut plain, "detached-2").await;
            assert!(text.contains("event: a2a.push"), "{text}");
            assert!(text.contains("detached-1"), "{text}");

            let limited = EventsParams { backfill: Some(1) };
            let mut limited = open_events(&state, limited).await;
            let text = read_sse_until(&mut limited, "event: live").await;
            assert!(text.contains("detached-2"), "{text}");
            assert!(!text.contains("detached-1"), "{text}");
        });
    }

    #[test]
    fn a2a_push_lost_to_broadcast_lag_is_replayed_after_resync() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let peer = crate::identity::AgentKeypair::generate().expect("peer");
            let mut events = open_events(&state, EventsParams::default()).await;

            crate::server::a2a_events::tests::push_from(
                &state.broadcast_tx,
                &state.a2a_tracker,
                &peer,
                "lagged-task",
                0,
            );
            for i in 0..270u16 {
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: "test.noise".to_string(),
                    data: serde_json::json!({ "seq": i }),
                });
            }

            let text = read_sse_until(&mut events, "lagged-task").await;
            let resync = text.find("\"stream\":\"a2a\"").expect("a2a resync");
            assert!(resync < text.find("lagged-task").expect("push"), "{text}");
        });
    }

    #[tokio::test]
    async fn peer_events_lag_emits_resync() {
        let (tx, rx) = tokio::sync::broadcast::channel(2);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        for generation in 0..5 {
            let _ = tx.send((
                ant_quic::PeerId([7; 32]),
                ant_quic::PeerLifecycleEvent::Established { generation },
            ));
        }
        let response = axum::response::IntoResponse::into_response(Sse::new(peer_event_stream(
            rx,
            shutdown_rx,
        )));
        let mut stream = response.into_body().into_data_stream();
        let text = read_sse_until(&mut stream, "Established").await;
        let resync = text
            .find("\"stream\":\"peer-lifecycle\"")
            .expect("resync frame");
        assert!(resync < text.find("Established").expect("event"), "{text}");
    }

    #[test]
    fn lost_identity_revocations_reach_events_as_a_resync() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let mut events = open_events(&state, EventsParams::default()).await;
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: crate::server::push_bridges::IDENTITY_REVOKED_RESYNC_EVENT.to_string(),
                data: serde_json::json!({}),
            });
            let text = read_sse_until(&mut events, "identity.revoked").await;
            assert!(text.contains("event: resync"), "{text}");
            assert!(!text.contains("identity.revoked.resync"), "{text}");
        });
    }

    async fn open_direct_events(
        state: &Arc<AppState>,
        durable: bool,
        include_protocol: bool,
    ) -> axum::body::BodyDataStream {
        axum::response::IntoResponse::into_response(
            direct_events_sse(
                State(Arc::clone(state)),
                Some(axum::extract::Extension(
                    crate::server::rider_auth::ActorContext::Owner { durable },
                )),
                axum::extract::Query(DirectEventsParams {
                    backfill: None,
                    include_protocol,
                }),
            )
            .await,
        )
        .into_body()
        .into_data_stream()
    }

    #[test]
    fn direct_events_resyncs_when_its_dm_queue_evicts() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let mut stream = open_direct_events(&state, true, false).await;
            for i in 0..8_200u32 {
                state
                    .agent
                    .direct_messaging()
                    .handle_incoming(
                        MachineId([0xb2; 32]),
                        AgentId([0x8a; 32]),
                        format!("dm {i}").into_bytes(),
                        true,
                        Some(crate::trust::TrustDecision::Accept),
                        None,
                    )
                    .await;
            }
            let text = read_sse_until(&mut stream, "event: direct_message").await;
            let resync = text
                .find("\"stream\":\"direct_message\"")
                .expect("resync frame");
            assert!(
                resync < text.find("event: direct_message").expect("message"),
                "{text}"
            );
        });
    }

    #[test]
    fn direct_events_carries_a2a_only_to_an_opted_in_durable_owner() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let peer = crate::identity::AgentKeypair::generate().expect("peer");
            let push = |task: &str| {
                crate::server::a2a_events::tests::push_from(
                    &state.broadcast_tx,
                    &state.a2a_tracker,
                    &peer,
                    task,
                    0,
                );
            };
            push("retained-task");
            let mut opted_in = open_direct_events(&state, true, true).await;
            let text = read_sse_until(&mut opted_in, "retained-task").await;
            assert!(text.contains("event: a2a.push"), "{text}");

            let mut plain = open_direct_events(&state, true, false).await;
            let mut session = open_direct_events(&state, false, true).await;
            push("live-task");
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: super::super::routes::direct_outbox::DIRECT_SEND_EXPIRED_EVENT
                    .to_string(),
                data: serde_json::json!({ "marker": "end" }),
            });
            let text = read_sse_until(&mut opted_in, "\"marker\"").await;
            assert_eq!(text.matches("event: a2a.push").count(), 1, "{text}");
            for stream in [&mut plain, &mut session] {
                let text = read_sse_until(stream, "\"marker\"").await;
                assert!(!text.contains("a2a.push"), "{text}");
            }
        });
    }

    #[test]
    fn direct_events_carries_direct_send_expired() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;
            let resp = axum::response::IntoResponse::into_response(
                direct_events_sse(
                    State(Arc::clone(&state)),
                    None,
                    axum::extract::Query(DirectEventsParams {
                        backfill: None,
                        include_protocol: false,
                    }),
                )
                .await,
            );
            let mut stream = resp.into_body().into_data_stream();
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: super::super::routes::direct_outbox::DIRECT_SEND_EXPIRED_EVENT
                    .to_string(),
                data: serde_json::json!({ "reason": "approval_timeout" }),
            });
            let text = read_sse_until(&mut stream, "approval_timeout").await;
            assert!(text.contains("event: direct_send.expired"), "{text}");
        });
    }

    #[test]
    fn sse_lagged_broadcast_emits_resync_for_every_broadcast_stream_and_group_lifecycle() {
        run_with_large_stack(async {
            let (state, _dir) = isolated_test_state().await;

            let events_resp = axum::response::IntoResponse::into_response(
                events_sse(
                    State(Arc::clone(&state)),
                    Some(axum::extract::Extension(
                        crate::server::rider_auth::ActorContext::Owner { durable: true },
                    )),
                    axum::extract::Query(EventsParams::default()),
                )
                .await,
            );
            let mut events_stream = events_resp.into_body().into_data_stream();
            let direct_resp = axum::response::IntoResponse::into_response(
                direct_events_sse(
                    State(Arc::clone(&state)),
                    None,
                    axum::extract::Query(DirectEventsParams {
                        backfill: None,
                        include_protocol: false,
                    }),
                )
                .await,
            );
            let mut direct_stream = direct_resp.into_body().into_data_stream();

            for i in 0..270u16 {
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: "test.noise".to_string(),
                    data: serde_json::json!({ "seq": i }),
                });
            }

            let events_text = read_sse_until(&mut events_stream, "\"stream\":\"a2a\"").await;
            for stream in [
                "direct.request",
                "group.join_request",
                "direct_send",
                "broadcast",
                "a2a",
            ] {
                assert!(
                    events_text.contains(&format!("\"stream\":\"{stream}\"")),
                    "/events must resync {stream}: {events_text}"
                );
            }
            let direct_text =
                read_sse_until(&mut direct_stream, "\"stream\":\"direct_send\"").await;
            assert!(
                direct_text.contains("\"stream\":\"direct.request\""),
                "/direct/events must resync direct.request: {direct_text}"
            );
            let lifecycle_text = if events_text.contains("group.lifecycle") {
                events_text
            } else {
                read_sse_until(&mut events_stream, "group.lifecycle").await
            };
            assert!(
                lifecycle_text.contains("\"stream\":\"group.lifecycle\""),
                "{lifecycle_text}"
            );
        });
    }

    #[test]
    fn history_direct_message_event_data_includes_direction() {
        let sender = hex::encode([0x11; 32]);
        let machine = hex::encode([0x22; 32]);
        let inbound = crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"inbound"),
            scope: crate::history::Scope::Dm(sender.clone()),
            author_agent: Some(sender.clone()),
            author_machine: Some(machine.clone()),
            author_pubkey: None,
            sent_at_ms: 100,
            seen_at_ms: 100,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: b"inbound".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        let outbound = crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"outbound"),
            scope: crate::history::Scope::Dm(sender.clone()),
            author_agent: Some(sender.clone()),
            author_machine: Some(machine.clone()),
            author_pubkey: None,
            sent_at_ms: 200,
            seen_at_ms: 200,
            direction: crate::history::Direction::Outbound,
            content_type: "text/plain".to_string(),
            payload: b"outbound".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::LocalSend,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };

        let in_json = history_direct_message_event_data(&inbound, "chat");
        assert_eq!(in_json["direction"], "inbound");
        assert_eq!(in_json["verified"], true);
        assert_eq!(in_json["sender"], sender);
        assert_eq!(in_json["machine_id"], machine);
        assert_eq!(in_json["payload"], BASE64.encode(b"inbound"));
        assert_eq!(in_json["content_type"], "chat");
        assert_eq!(in_json["received_at"], 100);

        let out_json = history_direct_message_event_data(&outbound, "chat");
        assert_eq!(out_json["direction"], "outbound");
        assert_eq!(out_json["verified"], false);
        assert_eq!(out_json["payload"], BASE64.encode(b"outbound"));
        assert_eq!(out_json["received_at"], 200);
    }

    #[tokio::test]
    async fn direct_events_sse_backfill_emits_direction_on_rows() -> anyhow::Result<()> {
        use axum::response::IntoResponse;
        use futures::StreamExt;

        let dir = tempfile::tempdir()?;
        let data_dir = dir.path();
        let agent = Arc::new(
            crate::Agent::builder()
                .with_identity_dir(data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(crate::identity::AgentKeypair::generate()?)
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(crate::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    ..crate::history::HistoryConfig::default()
                })
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await?;
        let store = state
            .agent
            .history()
            .ok_or_else(|| anyhow::anyhow!("history missing"))?
            .store();
        let peer = hex::encode([0x33; 32]);
        let machine = hex::encode([0x44; 32]);
        store.insert(&crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"in-msg"),
            scope: crate::history::Scope::Dm(peer.clone()),
            author_agent: Some(peer.clone()),
            author_machine: Some(machine.clone()),
            author_pubkey: None,
            sent_at_ms: 1000,
            seen_at_ms: 1000,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: b"in-msg".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        })?;
        store.insert(&crate::history::HistoryRecord {
            msg_id: crate::history::HistoryRecord::compute_msg_id(None, b"out-msg"),
            scope: crate::history::Scope::Dm(peer.clone()),
            author_agent: Some(hex::encode(state.agent.agent_id().as_bytes())),
            author_machine: Some(machine),
            author_pubkey: None,
            sent_at_ms: 2000,
            seen_at_ms: 2000,
            direction: crate::history::Direction::Outbound,
            content_type: "text/plain".to_string(),
            payload: b"out-msg".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::LocalSend,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        })?;

        let response = direct_events_sse(
            State(Arc::clone(&state)),
            None,
            axum::extract::Query(DirectEventsParams {
                backfill: Some(10),
                include_protocol: false,
            }),
        )
        .await
        .into_response();

        let mut body_stream = response.into_body().into_data_stream();
        let mut raw = String::new();
        while let Some(chunk) = body_stream.next().await {
            let bytes = chunk?;
            raw.push_str(&String::from_utf8_lossy(&bytes));
            if raw.contains("event: live") {
                let _ = state.shutdown_notify.send(true);
                break;
            }
        }

        let mut rows = Vec::new();
        for frame in raw.split("\n\n") {
            let mut event_name = None;
            let mut data_line = None;
            for line in frame.lines() {
                if let Some(ev) = line.strip_prefix("event:") {
                    event_name = Some(ev.trim());
                } else if let Some(data) = line.strip_prefix("data:") {
                    data_line = Some(data.trim());
                }
            }
            if event_name == Some("history_direct_message") {
                if let Some(data) = data_line {
                    rows.push(serde_json::from_str::<serde_json::Value>(data)?);
                }
            }
        }

        assert_eq!(rows.len(), 2, "raw SSE output:\n{raw}");
        assert_eq!(rows[0]["payload"], BASE64.encode(b"in-msg"));
        assert_eq!(rows[0]["direction"], "inbound");
        assert_eq!(rows[0]["verified"], true);
        assert_eq!(rows[1]["payload"], BASE64.encode(b"out-msg"));
        assert_eq!(rows[1]["direction"], "outbound");
        assert_eq!(rows[1]["verified"], false);
        Ok(())
    }

    #[test]
    fn direct_message_event_data_includes_ids_when_present_and_omits_when_absent() {
        let bare = dm_with_origin(None);
        let bare_data = direct_message_event_data(&bare);
        assert!(bare_data.get("request_id").is_none());
        assert!(bare_data.get("msg_id").is_none());

        let req_id = "ab".repeat(16);
        let msg_id = "cd".repeat(32);
        let with_ids = bare.with_ids(Some(req_id.clone()), Some(msg_id.clone()));
        let with_ids_data = direct_message_event_data(&with_ids);
        assert_eq!(with_ids_data["request_id"], req_id);
        assert_eq!(with_ids_data["msg_id"], msg_id);
    }

    #[test]
    fn history_direct_message_event_data_emits_msg_id_and_optional_request_id() {
        let payload = b"backfill body".to_vec();
        let msg_bytes = [0x42; 32];
        let mut record = crate::history::HistoryRecord {
            msg_id: msg_bytes,
            scope: crate::history::Scope::Dm("aa".repeat(32)),
            author_agent: Some("aa".repeat(32)),
            author_machine: Some("bb".repeat(32)),
            author_pubkey: None,
            sent_at_ms: 1_774_860_000,
            seen_at_ms: 1_774_860_001,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        let without_req = history_direct_message_event_data(&record, "chat");
        assert_eq!(without_req["msg_id"], hex::encode(msg_bytes));
        assert!(without_req.get("request_id").is_none());

        record.ingress_sender_agent = Some("aa".repeat(32));
        record.logical_request_id = Some([0x19; 16]);
        let with_req = history_direct_message_event_data(&record, "chat");
        assert_eq!(with_req["msg_id"], hex::encode(msg_bytes));
        assert_eq!(with_req["request_id"], hex::encode([0x19; 16]));
    }

    #[test]
    fn xx318_direct_sse_events_carry_exact_rfc3339_utc_siblings() {
        const VECTOR_MS: u64 = 1_798_645_440_123;
        const VECTOR_UTC: &str = "2026-12-30T15:44:00.123Z";

        let mut msg = DirectMessage::new(
            AgentId([0x8a; 32]),
            MachineId([0xb2; 32]),
            b"hello".to_vec(),
        );
        msg.received_at = VECTOR_MS;
        msg.verified = true;
        let live = direct_message_event_data(&msg);
        assert_eq!(live["received_at"], VECTOR_MS);
        let live_utc = live["received_at_utc"].as_str().expect("received_at_utc");
        assert_eq!(live_utc, VECTOR_UTC);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(live_utc),
            Some(VECTOR_MS)
        );

        let record = crate::history::HistoryRecord {
            msg_id: [0x42; 32],
            scope: crate::history::Scope::Dm("aa".repeat(32)),
            author_agent: Some("aa".repeat(32)),
            author_machine: Some("bb".repeat(32)),
            author_pubkey: None,
            sent_at_ms: 1_798_645_440_000,
            seen_at_ms: VECTOR_MS as i64,
            direction: crate::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: b"hello".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: crate::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        let hist = history_direct_message_event_data(&record, "chat");
        assert_eq!(hist["received_at"], VECTOR_MS as i64);
        let hist_utc = hist["received_at_utc"].as_str().expect("received_at_utc");
        assert_eq!(hist_utc, VECTOR_UTC);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(hist_utc),
            Some(VECTOR_MS)
        );

        let summary = crate::dm_requests::DmRequestSummary {
            id: "req-318".to_string(),
            request_id: "11".repeat(16),
            sender_agent_id: "aa".repeat(32),
            sender_machine_id: "bb".repeat(32),
            sender_user_id: "cc".repeat(32),
            origin_authenticated: true,
            content_type: "text/plain".to_string(),
            payload_bytes: 5,
            preview: Some("hello".to_string()),
            received_at_ms: VECTOR_MS,
            expires_at_ms: VECTOR_MS + 60_000,
            protocol_version: 1,
        };
        let req_val: serde_json::Value =
            serde_json::from_str(&direct_request_sse_data(&summary)).expect("json");
        assert_eq!(req_val["received_at_ms"], VECTOR_MS);
        assert_eq!(req_val["received_at_utc"], VECTOR_UTC);
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(req_val["received_at_utc"].as_str().unwrap()),
            Some(VECTOR_MS)
        );
    }
}
