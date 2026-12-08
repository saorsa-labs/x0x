//! Scoped rider inbox, SSE event stream, self-reported status, PoP token
//! refresh, advisory peer veto, and attributed rider DM routes (A04 / A11 /
//! A03 amendments, 8 Dec 2026).

use std::collections::{BTreeSet, HashSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use x0x::history::{HistoryQuery, Scope, StoredRecord};

use crate as x0x;
use crate::server::rider_auth::{
    scopes_allow_dm_read, scopes_allow_dm_send, scopes_allow_inbox, unix_now_secs, ActorContext,
    RiderAdapterState, RiderTokenRecord, RotateRiderError, RIDER_HISTORY_MAX_LIMIT,
    RIDER_MAX_TTL_SECS,
};
use crate::server::rider_inbox::MAX_ACK_MSG_IDS;
use crate::server::routes::direct::direct_message_send_config;
use crate::server::sse::SseEvent;
use crate::server::state::AppState;
use crate::server::{api_error, api_error_with_reason, forbidden, parse_agent_id_hex};

pub(in crate::server) const MAX_RIDER_SSE_PER_TOKEN: usize = 4;
pub(in crate::server) const RIDER_DM_CONTENT_TYPE: &str = "application/x0x-rider-dm+json";
const RIDER_DM_ENVELOPE_VERSION: u8 = 1;
const ALLOWED_VETO_REASONS: [&str; 4] = [
    "anomalous_behavior",
    "unexpected_scope",
    "loop_detected",
    "other",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::server) struct RiderDmEnvelope {
    pub version: u8,
    pub content_type: String,
    pub target_sub_agent_id: String,
    pub body: String,
    pub rider_provenance: x0x::groups::RiderProvenance,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderInboxParams {
    #[serde(default)]
    after_id: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    include_acked: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderAckRequest {
    #[serde(default)]
    up_to_id: Option<u64>,
    #[serde(default)]
    msg_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderEventsParams {
    #[serde(default)]
    after_id: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderStatusRequest {
    state: RiderAdapterState,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderRefreshRequest {
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    delegation: RiderDelegationWire,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderDelegationWire {
    payload_b64: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderVetoRequest {
    target_sub_agent_id: String,
    family_id: u64,
    reason: String,
}

#[derive(Debug, Deserialize)]
pub(in crate::server) struct RiderDmSendRequest {
    /// Destination daemon agent id (64-hex) hosting the target rider.
    daemon_agent_id: String,
    /// Target rider sub-agent id (64-hex) so the receiving daemon routes this
    /// strictly to that rider's inbox rather than exposing owner DMs.
    target_sub_agent_id: String,
    /// UTF-8 message body.
    body: String,
}

/// Extracted from `ActorContext::Rider` for `/rider/*` routes that refuse owner
/// and session tokens.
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
        .any(|rec| rec.subject_kind() == "agent" && rec.subject_hex() == sub_agent_id);
    if agent_revoked {
        return Err(
            api_error(StatusCode::UNAUTHORIZED, "rider sub-agent is revoked").into_response(),
        );
    }
    Ok(record)
}

#[inline]
fn row_id_u64(id: i64) -> u64 {
    u64::try_from(id).unwrap_or(0)
}

async fn visible_rows_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    after_id: u64,
    limit: usize,
    scope_filter: Option<&str>,
) -> Result<(Vec<StoredRecord>, Option<u64>), String> {
    let Some(history) = state.agent.history() else {
        return Err("history store disabled".to_string());
    };
    let floor_ms =
        i64::try_from(record.effective_granted_at().saturating_mul(1_000)).unwrap_or(i64::MAX);
    let mut scopes: Vec<Scope> = record
        .groups
        .iter()
        .map(|g| Scope::Group(g.clone()))
        .collect();
    if let Some(filter) = scope_filter {
        let parsed = Scope::parse(filter).map_err(|e| format!("invalid scope {filter:?}: {e}"))?;
        match &parsed {
            Scope::Group(gid) if record.groups.iter().any(|g| g == gid) => {
                scopes = vec![parsed];
            }
            Scope::Dm(_) if scopes_allow_dm_read(&record.scopes) => {
                scopes = vec![parsed];
            }
            _ => {
                return Err("requested scope is not granted to this rider token".to_string());
            }
        }
    }

    let dm_allowed = scopes_allow_dm_read(&record.scopes) && scope_filter.is_none();
    let sub_agent_id = record.sub_agent_id.clone();
    let store = Arc::clone(history.store());
    let per_scope_limit = limit.clamp(1, RIDER_HISTORY_MAX_LIMIT);

    let (raw_rows, oldest_seen) = tokio::task::spawn_blocking(move || {
        let mut collected: Vec<StoredRecord> = Vec::new();
        let mut oldest: Option<u64> = None;

        for scope in scopes {
            let q = HistoryQuery {
                scope: Some(scope),
                scope_kind: None,
                since_ms: Some(floor_ms),
                until_ms: None,
                limit: per_scope_limit,
                before_id: None,
            };
            let rows = store.query(&q).map_err(|e| format!("history query: {e}"))?;
            if let Some(last) = rows.last() {
                let last_id = row_id_u64(last.id);
                oldest = Some(oldest.map_or(last_id, |cur| cur.min(last_id)));
            }
            for row in rows {
                if row_id_u64(row.id) > after_id {
                    collected.push(row);
                }
            }
        }

        if dm_allowed {
            let q = HistoryQuery {
                scope: None,
                scope_kind: Some(Scope::Dm(String::new()).kind()),
                since_ms: Some(floor_ms),
                until_ms: None,
                limit: per_scope_limit,
                before_id: None,
            };
            let rows = store
                .query(&q)
                .map_err(|e| format!("dm history query: {e}"))?;
            for row in rows {
                if row_id_u64(row.id) <= after_id {
                    continue;
                }
                if let Some(env) = parse_rider_dm_envelope(&row.record.payload) {
                    if env.target_sub_agent_id == sub_agent_id {
                        collected.push(row);
                    }
                }
            }
        }

        collected.sort_by_key(|r| r.id);
        collected.dedup_by_key(|r| r.id);
        if collected.len() > per_scope_limit {
            collected.truncate(per_scope_limit);
        }
        Ok::<_, String>((collected, oldest))
    })
    .await
    .map_err(|e| format!("join history query: {e}"))??;

    let mut filtered = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        if !crate::server::delivery_gate::history_record_delivery_refused(state, &row.record).await
        {
            filtered.push(row);
        }
    }
    Ok((filtered, oldest_seen))
}

fn parse_rider_dm_envelope(payload: &[u8]) -> Option<RiderDmEnvelope> {
    let env: RiderDmEnvelope = serde_json::from_slice(payload).ok()?;
    if env.version != RIDER_DM_ENVELOPE_VERSION || env.content_type != RIDER_DM_CONTENT_TYPE {
        return None;
    }
    Some(env)
}

async fn compute_same_owner(state: &AppState, author_agent: Option<&str>) -> bool {
    let Some(author_hex) = author_agent else {
        return false;
    };
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    if author_hex.eq_ignore_ascii_case(&local_hex) {
        return true;
    }
    let Some(local_user_id) = state.agent.identity().user_id() else {
        return false;
    };
    let local_user_hex = hex::encode(local_user_id.as_bytes());
    let Ok(author_id) = parse_agent_id_hex(author_hex) else {
        return false;
    };
    if let Ok(Some(discovered)) = state.agent.discovered_agent(author_id).await {
        if let Some(uid) = discovered.user_id {
            return hex::encode(uid.as_bytes()).eq_ignore_ascii_case(&local_user_hex);
        }
    }
    false
}

async fn serialize_inbox_row(
    state: &AppState,
    row: &StoredRecord,
    rider_sub_agent_id: &str,
    cursor: u64,
    acked_ids: &HashSet<String>,
) -> serde_json::Value {
    let r = &row.record;
    let group_msg = match &r.scope {
        Scope::Group(gid) => r
            .signed_artifact
            .as_deref()
            .and_then(|bytes| x0x::groups::GroupPublicMessage::decode_wire(bytes).ok())
            .filter(|m| m.group_id == *gid && m.body.as_bytes() == r.payload),
        _ => None,
    };
    let dm_env = match &r.scope {
        Scope::Dm(_) => parse_rider_dm_envelope(&r.payload),
        _ => None,
    };

    let msg_id = group_msg
        .as_ref()
        .map(x0x::groups::GroupPublicMessage::msg_id)
        .unwrap_or_else(|| hex::encode(r.msg_id));

    let mentions: Vec<String> = group_msg
        .as_ref()
        .map(|m| m.mentions.clone())
        .unwrap_or_default();

    let rider_prov = group_msg
        .as_ref()
        .and_then(|m| m.rider_provenance.as_ref())
        .or_else(|| dm_env.as_ref().map(|e| &e.rider_provenance));

    let sender_sub_agent = rider_prov.map(|rp| rp.sub_agent_id.as_str());
    let is_self = sender_sub_agent.is_some_and(|s| s == rider_sub_agent_id);
    // Strict sub_agent_id matching: a mention of the daemon AgentId never fans
    // out as `addressed_to_me` to every rider hosted on the daemon.
    let addressed_to_me = mentions.iter().any(|m| m == rider_sub_agent_id)
        || dm_env
            .as_ref()
            .is_some_and(|e| e.target_sub_agent_id == rider_sub_agent_id);

    let same_owner = compute_same_owner(state, r.author_agent.as_deref()).await;
    let acked = row_id_u64(row.id) <= cursor || acked_ids.contains(&msg_id);

    let fork_quarantined_at_ingest = match &r.scope {
        Scope::Group(gid) => {
            let groups = state.named_groups.read().await;
            crate::server::resolve_group_entry_locked(&groups, gid)
                .and_then(|(_, info)| info.fork_quarantine.as_ref())
                .is_some_and(|marker| {
                    r.seen_at_ms >= i64::try_from(marker.observed_at_ms).unwrap_or(i64::MAX)
                })
        }
        _ => false,
    };

    let rider_provenance_json = rider_prov.map(|rp| {
        serde_json::json!({
            "sub_agent_id": rp.sub_agent_id,
            "rider_token_id": rp.rider_token_id,
            "scope": rp.scope,
            "verified_at_ingest": true,
        })
    });

    let body_b64 = match &dm_env {
        Some(env) => BASE64.encode(env.body.as_bytes()),
        None => BASE64.encode(&r.payload),
    };

    let mut obj = serde_json::json!({
        "id": row.id,
        "msg_id": msg_id,
        "scope": r.scope.canonical(),
        "author_agent": r.author_agent,
        "sent_at_ms": r.sent_at_ms,
        "seen_at_ms": r.seen_at_ms,
        "content_type": if dm_env.is_some() { RIDER_DM_CONTENT_TYPE } else { &r.content_type },
        "body_b64": body_b64,
        "mentions": mentions,
        "rider_provenance": rider_provenance_json,
        "addressed_to_me": addressed_to_me,
        "is_self": is_self,
        "same_owner": same_owner,
        "acked": acked,
    });
    if fork_quarantined_at_ingest {
        if let Some(map) = obj.as_object_mut() {
            map.insert("fork_quarantined_at_ingest".to_string(), true.into());
        }
    }
    obj
}

/// `GET /rider/inbox` — durable per-rider inbox within live granted scopes.
pub(in crate::server) async fn rider_inbox(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
    Query(params): Query<RiderInboxParams>,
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

    let cursor = match state.rider_inbox.get_cursor(&sub_agent_id) {
        Ok(c) => c,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };
    let include_acked = params.include_acked.unwrap_or(false);
    let after_id = params
        .after_id
        .unwrap_or(if include_acked { 0 } else { cursor });
    let limit = params
        .limit
        .unwrap_or(RIDER_HISTORY_MAX_LIMIT)
        .clamp(1, RIDER_HISTORY_MAX_LIMIT);

    let (rows, oldest_retained) =
        match visible_rows_for_rider(&state, &record, after_id, limit, params.scope.as_deref())
            .await
        {
            Ok(v) => v,
            Err(msg) => {
                let status = if msg.contains("not granted") {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                return api_error(status, msg).into_response();
            }
        };

    let acked_ids = match (rows.first(), rows.last()) {
        (Some(first), Some(last)) => state
            .rider_inbox
            .acked_msg_ids_in_range(&sub_agent_id, row_id_u64(first.id), row_id_u64(last.id))
            .unwrap_or_default(),
        _ => HashSet::new(),
    };

    let resync_required =
        cursor > 0 && oldest_retained.is_some_and(|old| old > cursor.saturating_add(1));

    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let item = serialize_inbox_row(&state, row, &sub_agent_id, cursor, &acked_ids).await;
        if !include_acked && item["acked"].as_bool() == Some(true) {
            continue;
        }
        items.push(item);
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "sub_agent_id": sub_agent_id,
            "cursor": cursor,
            "resync_required": resync_required,
            "count": items.len(),
            "items": items,
        })),
    )
        .into_response()
}

/// `POST /rider/inbox/ack` — monotonically acknowledge processed inbox rows.
pub(in crate::server) async fn rider_inbox_ack(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
    Json(req): Json<RiderAckRequest>,
) -> Response {
    let (token_id, sub_agent_id, scopes) = match require_rider_actor(&actor) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !scopes_allow_inbox(&scopes) {
        return forbidden("rider token is missing scope inbox:read").into_response();
    }
    if req.msg_ids.len() > MAX_ACK_MSG_IDS {
        return api_error(
            StatusCode::BAD_REQUEST,
            format!("msg_ids exceeds maximum batch size of {MAX_ACK_MSG_IDS}"),
        )
        .into_response();
    }
    let record = match resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let now_ms = x0x::dm::now_unix_ms();
    let (visible, _) =
        match visible_rows_for_rider(&state, &record, 0, RIDER_HISTORY_MAX_LIMIT, None).await {
            Ok(v) => v,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        };
    let max_visible_id = visible.iter().map(|r| row_id_u64(r.id)).max().unwrap_or(0);

    let mut cursor = match state.rider_inbox.get_cursor(&sub_agent_id) {
        Ok(c) => c,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };
    if let Some(requested_up_to) = req.up_to_id {
        // Clamp to the highest id visible inside this rider's grants so callers
        // cannot probe or skip past ungranted history ids.
        let clamped = requested_up_to.min(max_visible_id);
        match state.rider_inbox.ack_up_to(&sub_agent_id, clamped, now_ms) {
            Ok(updated) => cursor = updated,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        }
    }

    let mut acked_count = 0usize;
    if !req.msg_ids.is_empty() {
        let wanted: HashSet<&str> = req.msg_ids.iter().map(String::as_str).collect();
        let mut matched: Vec<(String, u64)> = Vec::new();
        for row in &visible {
            let canonical = match &row.record.scope {
                Scope::Group(gid) => row
                    .record
                    .signed_artifact
                    .as_deref()
                    .and_then(|bytes| x0x::groups::GroupPublicMessage::decode_wire(bytes).ok())
                    .filter(|m| m.group_id == *gid && m.body.as_bytes() == row.record.payload)
                    .map(|m| m.msg_id())
                    .unwrap_or_else(|| hex::encode(row.record.msg_id)),
                _ => hex::encode(row.record.msg_id),
            };
            if wanted.contains(canonical.as_str()) {
                matched.push((canonical, row_id_u64(row.id)));
            }
        }
        match state
            .rider_inbox
            .ack_msg_ids(&sub_agent_id, &matched, now_ms)
        {
            Ok(n) => acked_count = n,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        }
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "cursor": cursor,
            "acked_msg_ids": acked_count,
        })),
    )
        .into_response()
}

/// RAII guard that releases a rider SSE connection slot when the stream ends.
struct RiderSseSlotGuard {
    counts: Arc<std::sync::Mutex<std::collections::HashMap<u64, usize>>>,
    token_id: u64,
}

impl Drop for RiderSseSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.lock() {
            if let Some(count) = map.get_mut(&self.token_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.token_id);
                }
            }
        }
    }
}

/// `GET /rider/events` — scoped SSE stream for one rider token with bounded
/// replay, live revocation termination, and mid-stream grant pruning.
pub(in crate::server) async fn rider_events_sse(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
    Query(params): Query<RiderEventsParams>,
) -> Response {
    let (token_id, sub_agent_id, scopes) = match require_rider_actor(&actor) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !scopes_allow_inbox(&scopes) {
        return forbidden("rider token is missing scope inbox:read").into_response();
    }
    let initial_record = match resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    // Enforce per-token active SSE stream cap.
    {
        let mut map = match state.rider_sse_counts.lock() {
            Ok(m) => m,
            Err(_) => {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, "sse slot lock poisoned")
                    .into_response();
            }
        };
        let entry = map.entry(token_id).or_insert(0);
        if *entry >= MAX_RIDER_SSE_PER_TOKEN {
            return api_error_with_reason(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "rider token exceeded max {MAX_RIDER_SSE_PER_TOKEN} concurrent SSE streams"
                ),
                "rider_sse_limit",
            )
            .into_response();
        }
        *entry += 1;
    }
    let slot_guard = RiderSseSlotGuard {
        counts: Arc::clone(&state.rider_sse_counts),
        token_id,
    };

    let initial_cursor = state.rider_inbox.get_cursor(&sub_agent_id).unwrap_or(0);
    let mut high_water = params.after_id.unwrap_or(initial_cursor);
    let mut token_changes = state.rider_tokens.lock().await.subscribe_changes();
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    let mut wake_rx = state.rider_wake_tx.subscribe();
    let state_clone = Arc::clone(&state);

    let stream = async_stream::stream! {
        let _guard = slot_guard;
        // Bounded initial replay strictly within granted scopes.
        if let Ok((rows, _)) = visible_rows_for_rider(
            &state_clone,
            &initial_record,
            high_water,
            RIDER_HISTORY_MAX_LIMIT,
            None,
        ).await {
            let acked = match (rows.first(), rows.last()) {
                (Some(first), Some(last)) => state_clone
                    .rider_inbox
                    .acked_msg_ids_in_range(&sub_agent_id, row_id_u64(first.id), row_id_u64(last.id))
                    .unwrap_or_default(),
                _ => HashSet::new(),
            };
            for row in rows {
                high_water = high_water.max(row_id_u64(row.id));
                let payload = serialize_inbox_row(
                    &state_clone,
                    &row,
                    &sub_agent_id,
                    initial_cursor,
                    &acked,
                ).await;
                let data = serde_json::to_string(&payload).unwrap_or_default();
                yield Ok::<Event, Infallible>(Event::default().id(row.id.to_string()).event("inbox").data(data));
            }
        }

        let mut poll_tick = tokio::time::interval(Duration::from_secs(2));
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                changed = token_changes.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    if resolve_live_rider_record(&state_clone, token_id, &sub_agent_id).await.is_err() {
                        break;
                    }
                }
                _ = wake_rx.recv() => {}
                _ = poll_tick.tick() => {}
            }

            let Ok(live_record) = resolve_live_rider_record(&state_clone, token_id, &sub_agent_id).await else {
                break;
            };
            let cursor = state_clone.rider_inbox.get_cursor(&sub_agent_id).unwrap_or(0);
            if let Ok((rows, _)) = visible_rows_for_rider(
                &state_clone,
                &live_record,
                high_water,
                RIDER_HISTORY_MAX_LIMIT,
                None,
            ).await {
                let acked = match (rows.first(), rows.last()) {
                    (Some(first), Some(last)) => state_clone
                        .rider_inbox
                        .acked_msg_ids_in_range(&sub_agent_id, row_id_u64(first.id), row_id_u64(last.id))
                        .unwrap_or_default(),
                    _ => HashSet::new(),
                };
                for row in rows {
                    high_water = high_water.max(row_id_u64(row.id));
                    let payload = serialize_inbox_row(
                        &state_clone,
                        &row,
                        &sub_agent_id,
                        cursor,
                        &acked,
                    ).await;
                    let data = serde_json::to_string(&payload).unwrap_or_default();
                    yield Ok::<Event, Infallible>(Event::default().id(row.id.to_string()).event("inbox").data(data));
                }
            }
        }
    };

    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

/// `POST /rider/status` — rate-limited, closed-enum self-reported adapter state.
pub(in crate::server) async fn rider_status_update(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
    Json(req): Json<RiderStatusRequest>,
) -> Response {
    let (token_id, sub_agent_id, scopes) = match require_rider_actor(&actor) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !scopes_allow_inbox(&scopes) {
        return forbidden("rider token is missing scope inbox:read").into_response();
    }
    if let Err(resp) = resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        return resp;
    }
    let now = unix_now_secs();
    let res = state
        .rider_tokens
        .lock()
        .await
        .set_self_status(token_id, req.state, now);
    match res {
        Ok(status) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "token_id": token_id,
                "adapter_status": status,
            })),
        )
            .into_response(),
        Err(retry_after) => api_error_with_reason(
            StatusCode::TOO_MANY_REQUESTS,
            format!("status update rate-limited; retry after {retry_after}s"),
            "rate_limited",
        )
        .into_response(),
    }
}

/// `POST /rider/veto` — peer-agent advisory anomaly veto pausing auto-refresh
/// for a target family and alerting the human owner.
pub(in crate::server) async fn rider_veto(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
    Json(req): Json<RiderVetoRequest>,
) -> Response {
    let (token_id, sub_agent_id, scopes) = match require_rider_actor(&actor) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !scopes_allow_inbox(&scopes) {
        return forbidden("rider token is missing scope inbox:read").into_response();
    }
    if let Err(resp) = resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        return resp;
    }
    if parse_agent_id_hex(&req.target_sub_agent_id).is_err() {
        return api_error(StatusCode::BAD_REQUEST, "invalid target_sub_agent_id").into_response();
    }
    if !ALLOWED_VETO_REASONS.contains(&req.reason.as_str()) {
        return api_error(
            StatusCode::BAD_REQUEST,
            format!(
                "invalid veto reason; expected one of {:?}",
                ALLOWED_VETO_REASONS
            ),
        )
        .into_response();
    }
    let now = unix_now_secs();
    if let Err(e) = state.rider_inbox.record_veto(
        &req.target_sub_agent_id,
        req.family_id,
        &sub_agent_id,
        &req.reason,
        now,
    ) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response();
    }
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: "rider:refresh_vetoed".to_string(),
        data: serde_json::json!({
            "target_sub_agent_id": req.target_sub_agent_id,
            "family_id": req.family_id,
            "vetoed_by": sub_agent_id,
            "reason": req.reason,
            "at_unix": now,
        }),
    });
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "vetoed": true,
            "target_sub_agent_id": req.target_sub_agent_id,
            "family_id": req.family_id,
        })),
    )
        .into_response()
}

/// `POST /rider/refresh` — proof-of-possession token rotation using a fresh
/// sub-agent ML-DSA-65 `x0x.rider-delegation.v2` signature.
pub(in crate::server) async fn rider_refresh(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RiderRefreshRequest>,
) -> Response {
    let Some(bearer) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
    else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "missing Authorization: Bearer token",
        )
        .into_response();
    };

    let now = unix_now_secs();
    let lookup = {
        let store = state.rider_tokens.lock().await;
        store.lookup_for_refresh(bearer, now)
    };
    let Some(lookup) = lookup else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "rider token cannot be refreshed (unknown, expired, or family revoked)",
        )
        .into_response();
    };
    let head = lookup.family_head;
    let family_id = head.effective_family_id();
    if !scopes_allow_inbox(&head.scopes) {
        return forbidden("rider token is missing scope inbox:read").into_response();
    }

    // ADR-0018 sub-agent revocation gate.
    let agent_revoked = state
        .agent
        .revocation_records()
        .await
        .iter()
        .any(|rec| rec.subject_kind() == "agent" && rec.subject_hex() == head.sub_agent_id);
    if agent_revoked {
        let _ = state
            .rider_tokens
            .lock()
            .await
            .revoke_family(family_id, now)
            .await;
        return api_error(StatusCode::UNAUTHORIZED, "sub-agent is revoked").into_response();
    }

    // Advisory peer-veto check: escalate to human owner if vetoed.
    if state
        .rider_inbox
        .has_veto(&head.sub_agent_id, family_id)
        .unwrap_or(false)
    {
        return api_error_with_reason(
            StatusCode::FORBIDDEN,
            "auto-refresh paused by peer anomaly veto; owner review required",
            "refresh_vetoed",
        )
        .into_response();
    }

    // Verify fresh v2 ML-DSA-65 proof-of-possession against the bound certificate.
    let cert_b64 = match head.delegation.as_ref() {
        Some(d) => d.cert_b64.clone(),
        None => {
            return api_error_with_reason(
                StatusCode::FORBIDDEN,
                "legacy rider token lacks a certified delegation; re-issue via owner",
                "missing_delegation",
            )
            .into_response();
        }
    };
    let requested_groups = req.groups.unwrap_or_else(|| head.groups.clone());
    let requested_scopes = req.scopes.unwrap_or_else(|| head.scopes.clone());
    let local_daemon_hex = hex::encode(state.agent.agent_id().as_bytes());

    let pop_result = verify_refresh_v2_pop(
        &cert_b64,
        &head.cert_digest,
        &head.sub_agent_id,
        &local_daemon_hex,
        family_id,
        lookup.presented.token_id,
        head.refresh_seq,
        &requested_groups,
        &requested_scopes,
        &req.delegation,
        now,
    );
    let delegation = match pop_result {
        Ok(del) => del,
        Err(reason) => {
            // A rotated token presented with an invalid PoP triggers immediate
            // family revocation and owner alert.
            if lookup.was_rotated {
                let _ = state
                    .rider_tokens
                    .lock()
                    .await
                    .revoke_family(family_id, now)
                    .await;
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: "rider:token_reuse_revoked".to_string(),
                    data: serde_json::json!({
                        "family_id": family_id,
                        "sub_agent_id": head.sub_agent_id,
                        "presented_token_id": lookup.presented.token_id,
                        "at_unix": now,
                    }),
                });
            }
            return api_error_with_reason(StatusCode::UNAUTHORIZED, reason, "invalid_pop")
                .into_response();
        }
    };

    // Re-check live group membership on every requested MembersOnly group.
    {
        let groups_map = state.named_groups.read().await;
        for gid in &requested_groups {
            if let Some((_, info)) = crate::server::resolve_group_entry_locked(&groups_map, gid) {
                if info.is_banned(&head.sub_agent_id) {
                    return forbidden("sub-agent is banned in granted group").into_response();
                }
                if info.policy.write_access == x0x::groups::GroupWriteAccess::MembersOnly
                    && info.caller_role(&head.sub_agent_id).is_none()
                {
                    return api_error_with_reason(
                        StatusCode::FORBIDDEN,
                        format!("sub-agent is no longer a member of group {gid}"),
                        "membership_lost",
                    )
                    .into_response();
                }
            }
        }
    }

    let ttl_secs = req
        .ttl_secs
        .unwrap_or(crate::server::rider_auth::RIDER_DEFAULT_TTL_SECS)
        .clamp(1, RIDER_MAX_TTL_SECS);
    let rotated = state
        .rider_tokens
        .lock()
        .await
        .rotate_family(
            family_id,
            requested_groups,
            requested_scopes,
            ttl_secs,
            delegation,
            now,
        )
        .await;

    match rotated {
        Ok((new_token, new_rec, prev_id)) => {
            tracing::info!(
                sub_agent_id = %new_rec.sub_agent_id,
                family_id = family_id,
                prev_token_id = prev_id,
                new_token_id = new_rec.token_id,
                refresh_seq = new_rec.refresh_seq,
                "rider token auto-refreshed via PoP"
            );
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: "rider:refreshed".to_string(),
                data: serde_json::json!({
                    "sub_agent_id": new_rec.sub_agent_id,
                    "label": new_rec.label,
                    "family_id": family_id,
                    "prev_token_id": prev_id,
                    "token_id": new_rec.token_id,
                    "refresh_seq": new_rec.refresh_seq,
                    "expires_at_unix": new_rec.expires_at,
                    "one_click_revoke_path": format!("/owner/riders/{}", new_rec.token_id),
                }),
            });
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "token": new_token,
                    "token_id": new_rec.token_id,
                    "family_id": family_id,
                    "refresh_seq": new_rec.refresh_seq,
                    "sub_agent_id": new_rec.sub_agent_id,
                    "groups": new_rec.groups,
                    "scopes": new_rec.scopes,
                    "issued_at_unix": new_rec.issued_at,
                    "expires_at_unix": new_rec.expires_at,
                    "max_refresh_until": new_rec.max_refresh_until,
                })),
            )
                .into_response()
        }
        Err(RotateRiderError::FamilyRevoked) => api_error_with_reason(
            StatusCode::UNAUTHORIZED,
            "token family is revoked",
            "family_revoked",
        )
        .into_response(),
        Err(RotateRiderError::EnvelopeExhausted) => api_error_with_reason(
            StatusCode::FORBIDDEN,
            "refresh envelope exhausted; owner re-issuance required",
            "refresh_envelope_exhausted",
        )
        .into_response(),
        Err(RotateRiderError::GroupWidening(g)) => api_error_with_reason(
            StatusCode::FORBIDDEN,
            format!("cannot widen rider group grant: {g}"),
            "group_widening",
        )
        .into_response(),
        Err(RotateRiderError::ScopeWidening(s)) => api_error_with_reason(
            StatusCode::FORBIDDEN,
            format!("cannot widen rider scope grant: {s}"),
            "scope_widening",
        )
        .into_response(),
        Err(RotateRiderError::UnknownScope(s)) => api_error_with_reason(
            StatusCode::BAD_REQUEST,
            format!("unknown rider scope: {s}"),
            "unknown_scope",
        )
        .into_response(),
        Err(RotateRiderError::RateLimited) => api_error_with_reason(
            StatusCode::TOO_MANY_REQUESTS,
            "rider token family refresh rate limit exceeded",
            "rate_limited",
        )
        .into_response(),
        Err(RotateRiderError::Persist(e)) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to persist rotated rider token: {e}"),
        )
        .into_response(),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_refresh_v2_pop(
    cert_b64: &str,
    expected_cert_digest: &str,
    sub_agent_id: &str,
    daemon_agent_id: &str,
    family_id: u64,
    presented_token_id: u64,
    current_refresh_seq: u64,
    requested_groups: &[String],
    requested_scopes: &[String],
    wire: &RiderDelegationWire,
    now_unix: u64,
) -> Result<x0x::groups::RiderDelegation, String> {
    let cert_bytes = BASE64
        .decode(cert_b64)
        .map_err(|_| "stored certificate is invalid base64".to_string())?;
    let actual_digest = hex::encode(blake3::hash(&cert_bytes).as_bytes());
    if actual_digest != expected_cert_digest {
        return Err("certificate digest mismatch".to_string());
    }
    let cert = x0x::identity::AgentCertificate::from_storage_bytes(&cert_bytes)
        .map_err(|e| format!("stored certificate failed to decode: {e}"))?;
    cert.verify()
        .map_err(|_| "stored certificate failed verification".to_string())?;
    if cert.is_expired(now_unix) {
        return Err("sub-agent certificate has expired".to_string());
    }

    let payload = BASE64
        .decode(&wire.payload_b64)
        .map_err(|_| "delegation payload is invalid base64".to_string())?;
    let claim = x0x::groups::parse_rider_delegation_v2(&payload)
        .ok_or_else(|| "refresh requires a valid x0x.rider-delegation.v2 payload".to_string())?;
    if claim.sub_agent_id != sub_agent_id {
        return Err("delegation sub_agent_id mismatch".to_string());
    }
    if claim.daemon_agent_id != daemon_agent_id {
        return Err("delegation daemon_agent_id mismatch".to_string());
    }
    if claim.family_id != family_id {
        return Err("delegation family_id mismatch".to_string());
    }
    if claim.prev_token_id != presented_token_id {
        return Err("delegation prev_token_id does not match presented token".to_string());
    }
    if claim.refresh_seq <= current_refresh_seq {
        return Err("delegation refresh_seq must advance monotonically".to_string());
    }
    if now_unix >= claim.not_after {
        return Err("delegation not_after is already expired".to_string());
    }

    let claimed_groups: BTreeSet<&str> = claim.groups.iter().map(String::as_str).collect();
    let req_groups: BTreeSet<&str> = requested_groups.iter().map(String::as_str).collect();
    if claimed_groups != req_groups {
        return Err("delegation groups must equal requested groups".to_string());
    }
    let claimed_scopes: BTreeSet<&str> = claim.token_scopes.iter().map(String::as_str).collect();
    let req_scopes: BTreeSet<&str> = requested_scopes.iter().map(String::as_str).collect();
    if claimed_scopes != req_scopes {
        return Err("delegation token_scopes must equal requested scopes".to_string());
    }

    let sig_bytes = hex::decode(&wire.signature)
        .map_err(|_| "delegation signature is invalid hex".to_string())?;
    let sig = ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&sig_bytes)
        .map_err(|e| format!("delegation signature decode: {e:?}"))?;
    let pub_key = ant_quic::MlDsaPublicKey::from_bytes(cert.agent_public_key())
        .map_err(|_| "certificate public key parse failed".to_string())?;
    ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(&pub_key, &payload, &sig)
        .map_err(|_| "delegation v2 signature verification failed".to_string())?;

    Ok(x0x::groups::RiderDelegation {
        cert_b64: cert_b64.to_string(),
        payload_b64: wire.payload_b64.clone(),
        signature: wire.signature.clone(),
    })
}

/// `POST /rider/dm/send` — scoped rider direct message carrying verified
/// `RiderProvenance` inside the envelope so a rider never impersonates the owner.
pub(in crate::server) async fn rider_dm_send(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<ActorContext>,
    Json(req): Json<RiderDmSendRequest>,
) -> Response {
    let (token_id, sub_agent_id, scopes) = match require_rider_actor(&actor) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !scopes_allow_dm_send(&scopes) {
        return forbidden("rider token is missing scope dm:send").into_response();
    }
    if req.body.is_empty() || req.body.len() > x0x::groups::MAX_PUBLIC_MESSAGE_BYTES {
        return api_error(
            StatusCode::BAD_REQUEST,
            "DM body must be non-empty and within MAX_PUBLIC_MESSAGE_BYTES",
        )
        .into_response();
    }
    let target_daemon = match parse_agent_id_hex(&req.daemon_agent_id) {
        Ok(id) => id,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e).into_response(),
    };
    if parse_agent_id_hex(&req.target_sub_agent_id).is_err() {
        return api_error(StatusCode::BAD_REQUEST, "invalid target_sub_agent_id").into_response();
    }
    let record = match resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(delegation) = record.delegation.clone() else {
        return forbidden("rider token lacks a sub-agent-signed delegation").into_response();
    };
    let provenance = x0x::groups::RiderProvenance {
        sub_agent_id: sub_agent_id.clone(),
        rider_token_id: token_id,
        rider_token_hash: record.token_hash.clone(),
        scope: format!("dm:{}", req.target_sub_agent_id),
        delegation,
    };
    let envelope = RiderDmEnvelope {
        version: RIDER_DM_ENVELOPE_VERSION,
        content_type: RIDER_DM_CONTENT_TYPE.to_string(),
        target_sub_agent_id: req.target_sub_agent_id.clone(),
        body: req.body,
        rider_provenance: provenance,
    };
    let payload = match serde_json::to_vec(&envelope) {
        Ok(bytes) => bytes,
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("serialize rider dm: {e}"),
            )
            .into_response();
        }
    };

    let config = direct_message_send_config();
    match state
        .agent
        .send_direct_with_config(&target_daemon, payload, config)
        .await
    {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "from_sub_agent_id": sub_agent_id,
                "daemon_agent_id": req.daemon_agent_id,
                "target_sub_agent_id": req.target_sub_agent_id,
            })),
        )
            .into_response(),
        Err(e) => api_error(
            StatusCode::BAD_GATEWAY,
            format!("rider DM delivery failed: {e}"),
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn verify_refresh_v2_pop_enforces_sequence_binding_and_signature() {
        let owner = x0x::identity::UserKeypair::generate().unwrap();
        let sub = x0x::identity::AgentKeypair::generate().unwrap();
        let daemon = x0x::identity::AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub.agent_id().as_bytes());
        let daemon_hex = hex::encode(daemon.agent_id().as_bytes());
        let cert = x0x::identity::AgentCertificate::issue(&owner, &sub).unwrap();
        let cert_bytes = cert.to_storage_bytes().unwrap();
        let cert_b64 = BASE64.encode(&cert_bytes);
        let cert_digest = hex::encode(blake3::hash(&cert_bytes).as_bytes());
        let now = unix_now_secs();

        let groups = vec!["g1".to_string()];
        let scopes = vec!["inbox:read".to_string()];
        let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
            &sub,
            &daemon_hex,
            &groups,
            &scopes,
            10,
            10,
            1,
            now + 3_600,
        )
        .unwrap();
        let wire = RiderDelegationWire {
            payload_b64: payload_b64.clone(),
            signature: signature.clone(),
        };

        // Valid PoP passes.
        assert!(verify_refresh_v2_pop(
            &cert_b64,
            &cert_digest,
            &sub_hex,
            &daemon_hex,
            10,
            10,
            0,
            &groups,
            &scopes,
            &wire,
            now,
        )
        .is_ok());

        // Non-advancing refresh_seq is rejected.
        assert!(verify_refresh_v2_pop(
            &cert_b64,
            &cert_digest,
            &sub_hex,
            &daemon_hex,
            10,
            10,
            1,
            &groups,
            &scopes,
            &wire,
            now,
        )
        .is_err());

        // Wrong prev_token_id is rejected.
        assert!(verify_refresh_v2_pop(
            &cert_b64,
            &cert_digest,
            &sub_hex,
            &daemon_hex,
            10,
            99,
            0,
            &groups,
            &scopes,
            &wire,
            now,
        )
        .is_err());

        // Scope mismatch is rejected.
        assert!(verify_refresh_v2_pop(
            &cert_b64,
            &cert_digest,
            &sub_hex,
            &daemon_hex,
            10,
            10,
            0,
            &groups,
            &["inbox:read".to_string(), "dm:send".to_string()],
            &wire,
            now,
        )
        .is_err());
    }

    #[test]
    fn rider_dm_envelope_roundtrips_and_rejects_plain_text() {
        let env = RiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: "aa".repeat(32),
            body: "hello rider".to_string(),
            rider_provenance: x0x::groups::RiderProvenance {
                sub_agent_id: "bb".repeat(32),
                rider_token_id: 4,
                rider_token_hash: "cc".repeat(32),
                scope: format!("dm:{}", "aa".repeat(32)),
                delegation: x0x::groups::RiderDelegation {
                    cert_b64: "Y2VydA==".to_string(),
                    payload_b64: "cGF5".to_string(),
                    signature: "dd".repeat(32),
                },
            },
        };
        let bytes = serde_json::to_vec(&env).unwrap();
        let parsed = parse_rider_dm_envelope(&bytes).unwrap();
        assert_eq!(parsed.target_sub_agent_id, "aa".repeat(32));
        assert_eq!(parsed.body, "hello rider");
        assert!(parse_rider_dm_envelope(b"owner private dm text").is_none());
    }
}
