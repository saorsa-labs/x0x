//! Scoped rider inbox, SSE event stream, self-reported status, PoP token
//! refresh, advisory peer veto, and attributed rider DM routes (A04 / A11 /
//! A03 amendments, 8 Dec 2026).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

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
    scopes_allow_dm_read, scopes_allow_dm_send, scopes_allow_inbox, scopes_allow_tasks,
    store_grants_json, unix_now_secs, ActorContext, RiderAdapterState, RiderStoreGrant,
    RiderTokenRecord, RotateRiderError, RIDER_HISTORY_MAX_LIMIT, RIDER_MAX_TTL_SECS,
};
use crate::server::rider_inbox::MAX_ACK_MSG_IDS;
use crate::server::routes::direct::direct_message_send_config;
use crate::server::routes::direct_outbox::{
    now_unix_ms, outcome_key, prune_outcome_keys, OutcomeKey,
};
use crate::server::sse::SseEvent;
use crate::server::standing_cache::StandingCache;
use crate::server::state::AppState;
use crate::server::{
    api_error, api_error_with_reason, forbidden, parse_agent_id_hex, parse_machine_id_hex,
};

pub(in crate::server) const MAX_RIDER_SSE_PER_TOKEN: usize = 16;
const MAX_PENDING_UNVERIFIED_ROWS: usize = 256;
const PENDING_UNVERIFIED_MAX_AGE: Duration = Duration::from_secs(10 * 60);
const PENDING_UNVERIFIED_RECHECK_INTERVAL: Duration = Duration::from_secs(30);
const HELD_ROW_RECHECK_INTERVAL: Duration = Duration::from_millis(500);
pub(crate) const RIDER_DM_CONTENT_TYPE: &str = "application/x0x-rider-dm+json";
pub(crate) const RIDER_DM_ENVELOPE_VERSION: u8 = 1;
const ALLOWED_VETO_REASONS: [&str; 4] = [
    "anomalous_behavior",
    "unexpected_scope",
    "loop_detected",
    "other",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RiderDmEnvelope {
    pub version: u8,
    pub content_type: String,
    pub target_sub_agent_id: String,
    pub body: String,
    pub rider_provenance: x0x::groups::RiderProvenance,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "x0x::dm::deserialize_optional_sent_at_ms"
    )]
    pub sent_at_ms: Option<u64>,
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

#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct RiderEventsParams {
    #[serde(default)]
    pub(in crate::server) after_id: Option<u64>,
    #[serde(default)]
    pub(in crate::server) cursor: Option<String>,
}

fn parse_canonical_u64(raw: &str) -> Option<u64> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return None;
    }
    raw.parse().ok()
}

/// Format an opaque monotonic cursor for `/rider/events` SSE `id:` fields.
pub(crate) fn format_rider_sse_cursor(high_water: u64, seq: u64) -> String {
    format!("r1:{high_water}:{seq}")
}

/// Parse an opaque `/rider/events` SSE cursor (`r1:<high_water>:<seq>`).
pub(crate) fn parse_rider_sse_cursor(raw: &str) -> Option<(u64, u64)> {
    let rest = raw.strip_prefix("r1:")?;
    let (hw, seq) = rest.split_once(':')?;
    Some((parse_canonical_u64(hw)?, parse_canonical_u64(seq)?))
}

fn next_rider_sse_cursor(emitted_hw: &mut u64, row_hw: Option<u64>, event_seq: &mut u64) -> String {
    if let Some(hw) = row_hw {
        *emitted_hw = (*emitted_hw).max(hw);
    }
    *event_seq = event_seq.saturating_add(1);
    format_rider_sse_cursor(*emitted_hw, *event_seq)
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
    /// Omitted keeps the current store grants of the requested groups.
    #[serde(default)]
    stores: Option<Vec<RiderStoreGrant>>,
    delegation: RiderDelegationWire,
    /// v3 signature over the same claim as `delegation` plus `stores`.
    /// Required when the family has or had a store grant.
    #[serde(default)]
    store_proof: Option<RiderDelegationWire>,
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

#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct RiderDmSendRequest {
    /// Destination daemon agent id (64-hex) hosting the target rider.
    pub(in crate::server) daemon_agent_id: String,
    /// Target rider sub-agent id (64-hex) so the receiving daemon routes this
    /// strictly to that rider's inbox rather than exposing owner DMs.
    pub(in crate::server) target_sub_agent_id: String,
    /// UTF-8 message body.
    pub(in crate::server) body: String,
    /// Optional caller-supplied idempotency key (`ADR 0030 §4`).
    #[serde(default)]
    pub(in crate::server) logical_id: Option<String>,
    /// Optional unix-ms deadline (up to 24 h ahead; requires `logical_id`) to
    /// enqueue immediately into `DirectSendOutbox` (`202 queued`).
    #[serde(default)]
    pub(in crate::server) deliver_until_ms: Option<u64>,
    /// Optional queue horizon (ms, clamped to 24 h) after a retryable failure;
    /// omitted defaults to 24 h (`DIRECT_SEND_MAX_HORIZON_MS`), `0` opts out.
    #[serde(default)]
    pub(in crate::server) queue_on_ack_timeout_ms: Option<u64>,
}

/// Extracted from `ActorContext::Rider` for `/rider/*` routes that refuse owner
/// and session tokens.
#[allow(clippy::result_large_err)]
pub(super) fn require_rider_actor(
    actor: &ActorContext,
) -> Result<(u64, String, Vec<String>), Response> {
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

pub(super) async fn resolve_live_rider_record(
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

#[inline]
fn row_id_u64(id: i64) -> u64 {
    u64::try_from(id).unwrap_or(0)
}

const MAX_VETOES_PER_CALLER_PER_HOUR: usize = 10;
const MAX_SCAN_PAGES_PER_SCOPE: usize = 20;

struct CandidateBatch {
    rows: Vec<StoredRecord>,
    oldest: Option<u64>,
    batch_max_id: u64,
    all_visible_max_id: u64,
    global_frontier: Option<u64>,
    has_more: bool,
    dm_budget_spent: bool,
}

struct DmScanResult {
    oldest: Option<u64>,
    frontier: Option<u64>,
    budget_spent: bool,
}

#[allow(clippy::too_many_arguments)]
fn scan_dm_source(
    store: &x0x::history::Store,
    scope: Option<&Scope>,
    scope_kind: Option<i64>,
    after_i64: i64,
    floor_ms: i64,
    per_scope_limit: Option<usize>,
    sub_agent_id: &str,
    local_daemon_hex: &str,
    local_owner_user_hex: Option<&str>,
    known_rider_subs: &HashSet<String>,
    collected: &mut Vec<StoredRecord>,
    err_prefix: &str,
) -> Result<DmScanResult, String> {
    let oldest = store
        .min_id(scope, scope_kind, Some(floor_ms))
        .map_err(|e| format!("{err_prefix} min_id: {e}"))?
        .map(row_id_u64);
    let mut scan_after = after_i64;
    let mut matched_in_source = 0usize;
    let mut frontier: Option<u64> = None;
    let mut budget_spent = false;

    for page_idx in 0..MAX_SCAN_PAGES_PER_SCOPE {
        let rows = store
            .query_after(
                scope,
                scope_kind,
                scan_after,
                Some(floor_ms),
                RIDER_HISTORY_MAX_LIMIT,
            )
            .map_err(|e| format!("{err_prefix}: {e}"))?;
        let Some(page_last_raw) = rows.last().map(|r| r.id) else {
            break;
        };
        let reached_end = rows.len() < RIDER_HISTORY_MAX_LIMIT;
        let page_last_u64 = row_id_u64(page_last_raw);
        let mut stopped_early_at: Option<u64> = None;

        for row in rows {
            let row_u64 = row_id_u64(row.id);
            match parse_and_verify_inbox_dm_envelope_classified(
                &row,
                sub_agent_id,
                local_daemon_hex,
                local_owner_user_hex,
                known_rider_subs,
            ) {
                Ok(_) => {
                    collected.push(row);
                    matched_in_source += 1;
                    if per_scope_limit.is_some_and(|cap| matched_in_source >= cap) {
                        stopped_early_at = Some(row_u64);
                        break;
                    }
                }
                Err(reason) => log_rider_dm_hidden(&row, reason),
            }
        }

        if let Some(stop_id) = stopped_early_at {
            if !(reached_end && stop_id == page_last_u64) {
                frontier = Some(stop_id);
            }
            break;
        }
        if reached_end {
            break;
        }
        scan_after = page_last_raw;
        if page_idx + 1 == MAX_SCAN_PAGES_PER_SCOPE {
            frontier = Some(page_last_u64);
            budget_spent = true;
        }
    }

    Ok(DmScanResult {
        oldest,
        frontier,
        budget_spent,
    })
}

async fn collect_candidate_rows_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    after_id: u64,
    limit: Option<usize>,
    scope_filter: Option<&str>,
) -> Result<CandidateBatch, String> {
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
    let has_dm_scan = dm_allowed || scopes.iter().any(|s| matches!(s, Scope::Dm(_)));
    let known_rider_subs: HashSet<String> = if has_dm_scan {
        state
            .rider_tokens
            .lock()
            .await
            .list()
            .into_iter()
            .map(|r| r.sub_agent_id.to_ascii_lowercase())
            .collect()
    } else {
        HashSet::new()
    };
    let sub_agent_id = record.sub_agent_id.clone();
    let (local_daemon_hex, local_owner_user_hex) = local_owner_identity_hex(state);
    let local_daemon_for_task = local_daemon_hex.clone();
    let local_owner_for_task = local_owner_user_hex.clone();
    let store = Arc::clone(history.store());
    let per_scope_limit = limit.map(|l| l.clamp(1, RIDER_HISTORY_MAX_LIMIT));
    let after_i64 = i64::try_from(after_id).unwrap_or(i64::MAX);

    tokio::task::spawn_blocking(move || {
        let mut collected: Vec<StoredRecord> = Vec::new();
        let mut oldest: Option<u64> = None;
        let mut non_exhausted_frontiers: Vec<u64> = Vec::new();
        let mut dm_budget_spent = false;

        let mut merge_oldest = |candidate: Option<u64>| {
            if let Some(id) = candidate {
                oldest = Some(oldest.map_or(id, |cur| cur.min(id)));
            }
        };

        for scope in scopes {
            if matches!(scope, Scope::Dm(_)) {
                let res = scan_dm_source(
                    &store,
                    Some(&scope),
                    None,
                    after_i64,
                    floor_ms,
                    per_scope_limit,
                    &sub_agent_id,
                    &local_daemon_for_task,
                    local_owner_for_task.as_deref(),
                    &known_rider_subs,
                    &mut collected,
                    "history query",
                )?;
                merge_oldest(res.oldest);
                if let Some(f) = res.frontier {
                    non_exhausted_frontiers.push(f);
                }
                dm_budget_spent |= res.budget_spent;
                continue;
            }

            let scope_min = store
                .min_id(Some(&scope), None, Some(floor_ms))
                .map_err(|e| format!("history min_id: {e}"))?
                .map(row_id_u64);
            merge_oldest(scope_min);

            if let Some(cap) = per_scope_limit {
                let mut rows = store
                    .query_after(Some(&scope), None, after_i64, Some(floor_ms), cap + 1)
                    .map_err(|e| format!("history query: {e}"))?;
                if rows.len() > cap {
                    rows.truncate(cap);
                    if let Some(last) = rows.last() {
                        non_exhausted_frontiers.push(row_id_u64(last.id));
                    }
                }
                collected.extend(rows);
            } else {
                let mut scan_after = after_i64;
                for page_idx in 0..MAX_SCAN_PAGES_PER_SCOPE {
                    let rows = store
                        .query_after(
                            Some(&scope),
                            None,
                            scan_after,
                            Some(floor_ms),
                            RIDER_HISTORY_MAX_LIMIT,
                        )
                        .map_err(|e| format!("history query: {e}"))?;
                    let Some(page_last_raw) = rows.last().map(|r| r.id) else {
                        break;
                    };
                    let reached_end = rows.len() < RIDER_HISTORY_MAX_LIMIT;
                    collected.extend(rows);
                    if reached_end {
                        break;
                    }
                    scan_after = page_last_raw;
                    if page_idx + 1 == MAX_SCAN_PAGES_PER_SCOPE {
                        non_exhausted_frontiers.push(row_id_u64(page_last_raw));
                    }
                }
            }
        }

        if dm_allowed {
            let res = scan_dm_source(
                &store,
                None,
                Some(Scope::Dm(String::new()).kind()),
                after_i64,
                floor_ms,
                per_scope_limit,
                &sub_agent_id,
                &local_daemon_for_task,
                local_owner_for_task.as_deref(),
                &known_rider_subs,
                &mut collected,
                "dm history query",
            )?;
            merge_oldest(res.oldest);
            if let Some(f) = res.frontier {
                non_exhausted_frontiers.push(f);
            }
            dm_budget_spent |= res.budget_spent;
        }

        let mut global_frontier: Option<u64> = non_exhausted_frontiers.into_iter().min();
        let any_source_not_exhausted = global_frontier.is_some();

        collected.sort_by_key(|r| r.id);
        collected.dedup_by_key(|r| r.id);

        let mut truncated = false;
        if let Some(f) = global_frontier {
            let before_len = collected.len();
            collected.retain(|r| row_id_u64(r.id) <= f);
            if collected.len() < before_len {
                truncated = true;
            }
        }

        let all_visible_max_id = collected.last().map(|r| row_id_u64(r.id)).unwrap_or(0);
        if let Some(cap) = per_scope_limit {
            if collected.len() > cap {
                collected.truncate(cap);
                truncated = true;
                if let Some(last) = collected.last() {
                    let last_u64 = row_id_u64(last.id);
                    global_frontier = Some(global_frontier.map_or(last_u64, |f| f.min(last_u64)));
                }
            }
        }

        let has_more = any_source_not_exhausted || truncated;
        let batch_max_id = collected
            .last()
            .map(|r| row_id_u64(r.id))
            .unwrap_or_else(|| {
                if dm_budget_spent {
                    global_frontier.unwrap_or(0)
                } else {
                    0
                }
            });

        Ok::<_, String>(CandidateBatch {
            rows: collected,
            oldest,
            batch_max_id,
            all_visible_max_id,
            global_frontier,
            has_more,
            dm_budget_spent,
        })
    })
    .await
    .map_err(|e| format!("join history query: {e}"))?
}

const RIDER_DM_HIDE_LOG_INTERVAL: Duration = Duration::from_secs(60);
const RIDER_DM_HIDE_LOG_MAX_ENTRIES: usize = 256;

pub(in crate::server) fn is_rider_dm_payload(payload: &[u8]) -> bool {
    let Ok(env) = serde_json::from_slice::<RiderDmEnvelope>(payload) else {
        return false;
    };
    env.version == RIDER_DM_ENVELOPE_VERSION && env.content_type == RIDER_DM_CONTENT_TYPE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(in crate::server) enum RiderDmHideReason {
    SenderOwnerUnverified,
    SenderOwnerMismatch,
    UnknownTargetSubAgent,
    OtherRiderTarget,
    ScopeMismatch,
    OwnerRiderOwnerMismatch,
    InvalidEnvelopeOrProvenance,
    SenderRevoked,
    LocalRevoked,
}

impl RiderDmHideReason {
    fn code(self) -> &'static str {
        match self {
            Self::SenderOwnerUnverified => "sender_owner_unverified",
            Self::SenderOwnerMismatch => "sender_owner_mismatch",
            Self::UnknownTargetSubAgent => "target_sub_agent_mismatch",
            Self::OtherRiderTarget => "other_rider_target",
            Self::ScopeMismatch => "scope_mismatch",
            Self::OwnerRiderOwnerMismatch => "owner_rider_owner_mismatch",
            Self::InvalidEnvelopeOrProvenance => "invalid_envelope_or_provenance",
            Self::SenderRevoked => "sender_revoked",
            Self::LocalRevoked => "local_revoked",
        }
    }

    fn remedy(self) -> Option<&'static str> {
        match self {
            Self::SenderOwnerUnverified => {
                Some("run 'x0x announce --include-user --consent' on the sending machine")
            }
            Self::SenderOwnerMismatch => {
                Some("ensure the sending rider's certificate and sending daemon share the same verified owner")
            }
            Self::UnknownTargetSubAgent | Self::ScopeMismatch => {
                Some("target_sub_agent_id does not match any rider on this daemon")
            }
            Self::OwnerRiderOwnerMismatch => Some(
                "owner-to-rider DMs (--to-rider) require the same owner; for another owner use 'x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>'",
            ),
            Self::OtherRiderTarget
            | Self::InvalidEnvelopeOrProvenance
            | Self::SenderRevoked
            | Self::LocalRevoked => None,
        }
    }
}

enum RiderDmVisibility {
    Visible,
    DeferredUnverified { sender_sub_agent_id: String },
    Hidden(RiderDmHideReason),
    Busy,
}

static RIDER_DM_HIDE_LOG_LIMITER: LazyLock<Mutex<HashMap<(String, RiderDmHideReason), Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn should_log_rider_dm_hide(author: &str, reason: RiderDmHideReason, now: Instant) -> bool {
    let Ok(mut map) = RIDER_DM_HIDE_LOG_LIMITER.lock() else {
        return false;
    };
    if map.len() >= RIDER_DM_HIDE_LOG_MAX_ENTRIES {
        map.retain(|_, last| now.saturating_duration_since(*last) < RIDER_DM_HIDE_LOG_INTERVAL);
    }
    let key = (author.to_ascii_lowercase(), reason);
    match map.get_mut(&key) {
        Some(last) => {
            if now.saturating_duration_since(*last) < RIDER_DM_HIDE_LOG_INTERVAL {
                false
            } else {
                *last = now;
                true
            }
        }
        None => {
            map.insert(key, now);
            true
        }
    }
}

fn log_rider_dm_hidden(row: &StoredRecord, reason: RiderDmHideReason) {
    let Some(remedy) = reason.remedy() else {
        return;
    };
    let author = row.record.author_agent.as_deref().unwrap_or("");
    if should_log_rider_dm_hide(author, reason, Instant::now()) {
        tracing::info!(
            row_id = row.id,
            author,
            reason = reason.code(),
            remedy,
            "rider DM hidden from inbox"
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn classify_rider_dm_row(
    state: &AppState,
    row: &StoredRecord,
    target_sub_agent_id: &str,
    local_daemon_hex: &str,
    local_owner_user_hex: Option<&str>,
    revocations: &[x0x::revocation::RevocationRecord],
    revocation_set: &Arc<tokio::sync::RwLock<x0x::revocation::RevocationSet>>,
    known_rider_subs: &HashSet<String>,
) -> RiderDmVisibility {
    match parse_and_verify_inbox_dm_envelope_classified(
        row,
        target_sub_agent_id,
        local_daemon_hex,
        local_owner_user_hex,
        known_rider_subs,
    ) {
        Ok(VerifiedRiderInboxDm::Rider(env, rider_owner)) => {
            let sender_revoked = revocations.iter().any(|rec| {
                rec.subject_kind() == "agent"
                    && rec
                        .subject_hex()
                        .eq_ignore_ascii_case(&env.rider_provenance.sub_agent_id)
            });
            if sender_revoked {
                return RiderDmVisibility::Hidden(RiderDmHideReason::SenderRevoked);
            }
            match sending_daemon_owner(state, &row.record).await {
                SenderOwner::Verified(owner) if owner == rider_owner => RiderDmVisibility::Visible,
                SenderOwner::Verified(_) => {
                    RiderDmVisibility::Hidden(RiderDmHideReason::SenderOwnerMismatch)
                }
                SenderOwner::Unverified => RiderDmVisibility::DeferredUnverified {
                    sender_sub_agent_id: env.rider_provenance.sub_agent_id,
                },
                SenderOwner::Busy => RiderDmVisibility::Busy,
            }
        }
        Ok(VerifiedRiderInboxDm::Owner(owner)) => {
            let sender_revoked = revocations.iter().any(|rec| {
                rec.subject_kind() == "agent"
                    && rec
                        .subject_hex()
                        .eq_ignore_ascii_case(&owner.daemon_agent_id)
            });
            if sender_revoked {
                return RiderDmVisibility::Hidden(RiderDmHideReason::SenderRevoked);
            }
            if owner.daemon_agent_id.eq_ignore_ascii_case(local_daemon_hex) {
                let local_agent = state.agent.agent_id();
                let local_machine = state.agent.machine_id();
                let r = revocation_set.read().await;
                if r.is_machine_revoked(&local_machine)
                    || r.is_binding_revoked(&local_agent, &local_machine)
                {
                    return RiderDmVisibility::Hidden(RiderDmHideReason::LocalRevoked);
                }
            }
            RiderDmVisibility::Visible
        }
        Err(reason) => RiderDmVisibility::Hidden(reason),
    }
}

#[cfg(test)]
async fn rider_dm_hide_reason_for_row(
    state: &AppState,
    record: &RiderTokenRecord,
    row: &StoredRecord,
) -> Option<RiderDmHideReason> {
    let revocations = state.agent.revocation_records().await;
    let revocation_set = state.agent.revocation_set();
    let (local_daemon_hex, local_owner_user_hex) = local_owner_identity_hex(state);
    let known_rider_subs: HashSet<String> = state
        .rider_tokens
        .lock()
        .await
        .list()
        .into_iter()
        .map(|r| r.sub_agent_id.to_ascii_lowercase())
        .collect();
    match classify_rider_dm_row(
        state,
        row,
        &record.sub_agent_id,
        &local_daemon_hex,
        local_owner_user_hex.as_deref(),
        &revocations,
        &revocation_set,
        &known_rider_subs,
    )
    .await
    {
        RiderDmVisibility::Hidden(reason) => Some(reason),
        RiderDmVisibility::DeferredUnverified { .. } => {
            Some(RiderDmHideReason::SenderOwnerUnverified)
        }
        RiderDmVisibility::Visible | RiderDmVisibility::Busy => None,
    }
}

async fn filter_visible_rows_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    raw_rows: Vec<StoredRecord>,
    batch_max_id: u64,
) -> (Vec<StoredRecord>, u64) {
    let (filtered, batch_max_id, _) =
        filter_visible_rows_for_rider_with_deferred(state, record, raw_rows, batch_max_id).await;
    (filtered, batch_max_id)
}

#[derive(Debug, Clone)]
struct PendingUnverifiedRow {
    row: StoredRecord,
    deferred_at: tokio::time::Instant,
    sender_sub_agent_id: String,
    author_agent_hex: Option<String>,
}

async fn filter_visible_rows_for_rider_with_deferred(
    state: &AppState,
    record: &RiderTokenRecord,
    raw_rows: Vec<StoredRecord>,
    mut batch_max_id: u64,
) -> (Vec<StoredRecord>, u64, Vec<PendingUnverifiedRow>) {
    let revocations = state.agent.revocation_records().await;
    let revocation_set = state.agent.revocation_set();
    let (local_daemon_hex, local_owner_user_hex) = local_owner_identity_hex(state);
    let known_rider_subs: HashSet<String> = if raw_rows
        .iter()
        .any(|r| matches!(r.record.scope, Scope::Dm(_)))
    {
        state
            .rider_tokens
            .lock()
            .await
            .list()
            .into_iter()
            .map(|r| r.sub_agent_id.to_ascii_lowercase())
            .collect()
    } else {
        HashSet::new()
    };
    let mut filtered = Vec::with_capacity(raw_rows.len());
    let mut deferred_unverified = Vec::new();
    for row in raw_rows {
        // A revocation resync hold is temporary and not a verdict (same as
        // `SenderOwner::Busy`): hold back `batch_max_id` before the row so an
        // open `/rider/events` stream does not skip past rows it could not judge.
        if revocation_set.read().await.revocation_resync_required() {
            batch_max_id = row_id_u64(row.id).saturating_sub(1);
            break;
        }
        if matches!(row.record.scope, Scope::Dm(_)) {
            match classify_rider_dm_row(
                state,
                &row,
                &record.sub_agent_id,
                &local_daemon_hex,
                local_owner_user_hex.as_deref(),
                &revocations,
                &revocation_set,
                &known_rider_subs,
            )
            .await
            {
                RiderDmVisibility::Visible => {}
                RiderDmVisibility::DeferredUnverified {
                    sender_sub_agent_id,
                } => {
                    log_rider_dm_hidden(&row, RiderDmHideReason::SenderOwnerUnverified);
                    let author_agent_hex = row
                        .record
                        .author_agent
                        .as_deref()
                        .map(str::to_ascii_lowercase);
                    deferred_unverified.push(PendingUnverifiedRow {
                        row,
                        deferred_at: tokio::time::Instant::now(),
                        sender_sub_agent_id,
                        author_agent_hex,
                    });
                    continue;
                }
                RiderDmVisibility::Hidden(reason) => {
                    log_rider_dm_hidden(&row, reason);
                    continue;
                }
                RiderDmVisibility::Busy => {
                    // Not a verdict. This row and the rows after it wait for
                    // the next read, so a stream cursor cannot pass a row
                    // that was never judged.
                    batch_max_id = row_id_u64(row.id).saturating_sub(1);
                    break;
                }
            }
        }
        if revocation_set.read().await.revocation_resync_required() {
            batch_max_id = row_id_u64(row.id).saturating_sub(1);
            break;
        }
        if !crate::server::delivery_gate::history_record_delivery_refused(state, &row.record).await
        {
            filtered.push(row);
        }
    }
    (filtered, batch_max_id, deferred_unverified)
}

struct RiderVisibleScan {
    rows: Vec<StoredRecord>,
    oldest_seen: Option<u64>,
    batch_max_id: u64,
    #[cfg_attr(not(test), expect(dead_code))]
    all_visible_max_id: u64,
    global_frontier: Option<u64>,
    has_more: bool,
    deferred: Vec<PendingUnverifiedRow>,
    held_back: bool,
}

#[cfg(test)]
static TEST_FAIL_SCANS_FOR_SUB: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, usize>>,
> = std::sync::OnceLock::new();

#[cfg(test)]
pub(in crate::server::routes::rider) fn inject_rider_scan_failures_for_test(
    sub_agent_id: &str,
    failures: usize,
) {
    let lock = TEST_FAIL_SCANS_FOR_SUB
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut map = lock.lock().unwrap_or_else(|e| e.into_inner());
    if failures == 0 {
        map.remove(sub_agent_id);
    } else {
        map.insert(sub_agent_id.to_string(), failures);
    }
}

#[cfg(test)]
pub(in crate::server::routes::rider) fn remaining_injected_scan_failures_for_test(
    sub_agent_id: &str,
) -> usize {
    let Some(lock) = TEST_FAIL_SCANS_FOR_SUB.get() else {
        return 0;
    };
    let map = lock.lock().unwrap_or_else(|e| e.into_inner());
    map.get(sub_agent_id).copied().unwrap_or(0)
}

#[cfg(test)]
fn take_injected_scan_failure(sub_agent_id: &str) -> bool {
    let Some(lock) = TEST_FAIL_SCANS_FOR_SUB.get() else {
        return false;
    };
    let mut map = lock.lock().unwrap_or_else(|e| e.into_inner());
    match map.get_mut(sub_agent_id) {
        Some(rem) if *rem > 0 => {
            *rem -= 1;
            if *rem == 0 {
                map.remove(sub_agent_id);
            }
            true
        }
        _ => false,
    }
}

async fn scan_visible_rows_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    after_id: u64,
    limit: usize,
    scope_filter: Option<&str>,
) -> Result<RiderVisibleScan, String> {
    #[cfg(test)]
    if take_injected_scan_failure(&record.sub_agent_id) {
        return Err("injected transient history query failure".to_string());
    }
    let candidate =
        collect_candidate_rows_for_rider(state, record, after_id, Some(limit), scope_filter)
            .await?;
    let (rows, batch_max_id, deferred) = filter_visible_rows_for_rider_with_deferred(
        state,
        record,
        candidate.rows,
        candidate.batch_max_id,
    )
    .await;
    let held_back = batch_max_id < candidate.batch_max_id;
    Ok(RiderVisibleScan {
        rows,
        oldest_seen: candidate.oldest,
        batch_max_id,
        all_visible_max_id: candidate.all_visible_max_id,
        global_frontier: candidate.global_frontier,
        has_more: candidate.has_more || held_back,
        deferred,
        held_back,
    })
}

#[cfg(test)]
async fn visible_rows_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    after_id: u64,
    limit: usize,
    scope_filter: Option<&str>,
) -> Result<(Vec<StoredRecord>, Option<u64>, u64, u64), String> {
    let scan = scan_visible_rows_for_rider(state, record, after_id, limit, scope_filter).await?;
    Ok((
        scan.rows,
        scan.oldest_seen,
        scan.batch_max_id,
        scan.all_visible_max_id,
    ))
}

#[cfg(test)]
async fn visible_rows_for_rider_with_deferred(
    state: &AppState,
    record: &RiderTokenRecord,
    after_id: u64,
    limit: usize,
    scope_filter: Option<&str>,
) -> Result<
    (
        Vec<StoredRecord>,
        Option<u64>,
        u64,
        u64,
        Vec<PendingUnverifiedRow>,
    ),
    String,
> {
    let scan = scan_visible_rows_for_rider(state, record, after_id, limit, scope_filter).await?;
    Ok((
        scan.rows,
        scan.oldest_seen,
        scan.batch_max_id,
        scan.all_visible_max_id,
        scan.deferred,
    ))
}

fn insert_pending_unverified(
    pending: &mut BTreeMap<u64, PendingUnverifiedRow>,
    rows: Vec<PendingUnverifiedRow>,
) {
    let mut evicted_count: usize = 0;
    let mut oldest_evicted: Option<u64> = None;
    let mut newest_evicted: Option<u64> = None;
    for entry in rows {
        let id = row_id_u64(entry.row.id);
        if pending.contains_key(&id) {
            // Preserve the initial `deferred_at` timestamp so re-insertion
            // cannot reset the 10-minute age-out deadline.
            continue;
        }
        while pending.len() >= MAX_PENDING_UNVERIFIED_ROWS {
            if let Some((evicted_id, _)) = pending.pop_first() {
                oldest_evicted.get_or_insert(evicted_id);
                newest_evicted = Some(evicted_id);
                evicted_count += 1;
            }
        }
        pending.insert(id, entry);
    }
    if evicted_count > 0 {
        tracing::warn!(
            evicted_count,
            oldest_evicted_row_id = ?oldest_evicted,
            newest_evicted_row_id = ?newest_evicted,
            cap = MAX_PENDING_UNVERIFIED_ROWS,
            "rider pending-unverified set full; evicted oldest deferred rows"
        );
    }
}

fn pending_has_author(pending: &BTreeMap<u64, PendingUnverifiedRow>, author_hex: &str) -> bool {
    let needle = author_hex.to_ascii_lowercase();
    pending
        .values()
        .any(|entry| entry.author_agent_hex.as_deref() == Some(needle.as_str()))
}

async fn reevaluate_pending_unverified(
    state: &AppState,
    record: &RiderTokenRecord,
    pending: &mut BTreeMap<u64, PendingUnverifiedRow>,
    author_filter: Option<&str>,
) -> Vec<StoredRecord> {
    reevaluate_pending_unverified_at(
        state,
        record,
        pending,
        author_filter,
        tokio::time::Instant::now(),
        unix_now_secs(),
        PENDING_UNVERIFIED_MAX_AGE,
    )
    .await
}

async fn reevaluate_pending_unverified_at(
    state: &AppState,
    record: &RiderTokenRecord,
    pending: &mut BTreeMap<u64, PendingUnverifiedRow>,
    author_filter: Option<&str>,
    now: tokio::time::Instant,
    now_unix: u64,
    max_age: Duration,
) -> Vec<StoredRecord> {
    if pending.is_empty() {
        return Vec::new();
    }
    if !scopes_allow_dm_read(&record.scopes) {
        pending.clear();
        return Vec::new();
    }
    let grant_deadline = record
        .cert_not_after
        .map_or(record.expires_at, |c| c.min(record.expires_at));
    if now_unix >= grant_deadline {
        pending.clear();
        return Vec::new();
    }
    let revocation_set = state.agent.revocation_set();
    if revocation_set.read().await.revocation_resync_required() {
        return Vec::new();
    }
    let revocations = state.agent.revocation_records().await;
    let (local_daemon_hex, local_owner_user_hex) = local_owner_identity_hex(state);
    let floor_ms =
        i64::try_from(record.effective_granted_at().saturating_mul(1_000)).unwrap_or(i64::MAX);
    let target_author = author_filter.map(str::to_ascii_lowercase);
    let keys: Vec<u64> = pending.keys().copied().collect();
    let mut ready = Vec::new();

    for key in keys {
        if revocation_set.read().await.revocation_resync_required() {
            break;
        }
        let Some(entry) = pending.get(&key).cloned() else {
            continue;
        };
        if now.saturating_duration_since(entry.deferred_at) >= max_age
            || entry.row.record.seen_at_ms < floor_ms
        {
            pending.remove(&key);
            continue;
        }
        if let Some(ref target) = target_author {
            if entry.author_agent_hex.as_deref() != Some(target.as_str()) {
                continue;
            }
        }
        let cached_sender_revoked = revocations.iter().any(|rec| {
            rec.subject_kind() == "agent" && rec.subject_hex() == entry.sender_sub_agent_id
        });
        if cached_sender_revoked {
            pending.remove(&key);
            continue;
        }
        // Check daemon owner before running ML-DSA envelope verification so
        // still-unverified senders do not pay signature-verify CPU on ticks.
        match sending_daemon_owner(state, &entry.row.record).await {
            SenderOwner::Verified(daemon_owner) => {
                match parse_and_verify_inbox_dm_envelope(
                    &entry.row,
                    &record.sub_agent_id,
                    &local_daemon_hex,
                    local_owner_user_hex.as_deref(),
                ) {
                    Some(VerifiedRiderInboxDm::Rider(env, rider_owner))
                        if daemon_owner == rider_owner =>
                    {
                        let sender_revoked = revocations.iter().any(|rec| {
                            rec.subject_kind() == "agent"
                                && rec.subject_hex() == env.rider_provenance.sub_agent_id
                        });
                        if sender_revoked {
                            pending.remove(&key);
                            continue;
                        }
                        match crate::server::delivery_gate::history_record_delivery_decision(
                            state,
                            &entry.row.record,
                        )
                        .await
                        {
                            crate::server::delivery_gate::DeliveryDecision::ResyncHold => {
                                break;
                            }
                            crate::server::delivery_gate::DeliveryDecision::Refuse => {
                                pending.remove(&key);
                            }
                            crate::server::delivery_gate::DeliveryDecision::Allow => {
                                if revocation_set.read().await.revocation_resync_required() {
                                    break;
                                }
                                pending.remove(&key);
                                ready.push(entry.row);
                            }
                        }
                    }
                    _ => {
                        pending.remove(&key);
                    }
                }
            }
            SenderOwner::Unverified | SenderOwner::Busy => {}
        }
    }
    ready
}

async fn visible_held_rows_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    held_row_ids: &[u64],
    scope_filter: Option<&str>,
) -> Result<Vec<StoredRecord>, String> {
    if held_row_ids.is_empty() || !scopes_allow_dm_read(&record.scopes) {
        return Ok(Vec::new());
    }
    let dm_scope_filter = match scope_filter {
        Some(filter) => match Scope::parse(filter) {
            Ok(scope @ Scope::Dm(_)) => Some(scope),
            Ok(_) => return Ok(Vec::new()),
            Err(e) => return Err(format!("invalid scope {filter:?}: {e}")),
        },
        None => None,
    };
    let Some(history) = state.agent.history() else {
        return Err("history store disabled".to_string());
    };
    let floor_ms =
        i64::try_from(record.effective_granted_at().saturating_mul(1_000)).unwrap_or(i64::MAX);
    let known_rider_subs: HashSet<String> = state
        .rider_tokens
        .lock()
        .await
        .list()
        .into_iter()
        .map(|r| r.sub_agent_id.to_ascii_lowercase())
        .collect();
    let sub_agent_id = record.sub_agent_id.clone();
    let (local_daemon_hex, local_owner_user_hex) = local_owner_identity_hex(state);
    let store = Arc::clone(history.store());
    let ids: Vec<i64> = held_row_ids
        .iter()
        .filter_map(|&id| i64::try_from(id).ok())
        .collect();

    let raw_rows = tokio::task::spawn_blocking(move || {
        let rows = store
            .query_dm_rows_by_ids(&ids, dm_scope_filter.as_ref(), floor_ms)
            .map_err(|e| format!("held dm batch query: {e}"))?;
        let mut collected = Vec::new();
        for row in rows {
            match parse_and_verify_inbox_dm_envelope_classified(
                &row,
                &sub_agent_id,
                &local_daemon_hex,
                local_owner_user_hex.as_deref(),
                &known_rider_subs,
            ) {
                Ok(_) => collected.push(row),
                Err(reason) => log_rider_dm_hidden(&row, reason),
            }
        }
        Ok::<_, String>(collected)
    })
    .await
    .map_err(|e| format!("join held dm batch query: {e}"))??;

    let batch_max_id = raw_rows.last().map(|r| row_id_u64(r.id)).unwrap_or(0);
    let (filtered, _) = filter_visible_rows_for_rider(state, record, raw_rows, batch_max_id).await;
    Ok(filtered)
}

/// The user that owns the daemon which sent a stored rider DM.
pub(in crate::server) enum SenderOwner {
    Verified(x0x::identity::UserId),
    /// No certificate for the sender verifies, or the row does not name it.
    Unverified,
    /// The evidence store could not be read now. Ask again.
    Busy,
}

/// The verified owner of the daemon that authored `record`.
///
/// A row this daemon authored is a rider DM between two of its own riders,
/// and its owner is the local user. Every other author needs a certificate
/// in the discovery cache or the evidence store that binds exactly that agent.
pub(in crate::server) async fn sending_daemon_owner(
    state: &AppState,
    record: &x0x::history::HistoryRecord,
) -> SenderOwner {
    let Some(author) = record
        .author_agent
        .as_deref()
        .and_then(|hex| parse_agent_id_hex(hex).ok())
    else {
        return SenderOwner::Unverified;
    };
    if author == state.agent.agent_id() {
        return state
            .agent
            .identity()
            .user_id()
            .map_or(SenderOwner::Unverified, SenderOwner::Verified);
    }
    let Some(machine) = record
        .author_machine
        .as_deref()
        .and_then(|hex| parse_machine_id_hex(hex).ok())
    else {
        return SenderOwner::Unverified;
    };
    let cache = state.agent.identity_discovery_cache();
    let revoked = state.agent.revocation_set();
    match state
        .agent
        .owner_trust()
        .try_verified_sender_owner(cache.as_ref(), revoked.as_ref(), &author, &machine)
        .await
    {
        crate::owner_trust::NonblockingEval::Done(Some(owner)) => SenderOwner::Verified(owner),
        crate::owner_trust::NonblockingEval::Done(None) => SenderOwner::Unverified,
        crate::owner_trust::NonblockingEval::Busy => SenderOwner::Busy,
    }
}

/// Verified owner (`UserId`) of the daemon `author_hex` for group ingest
/// rider-provenance owner-binding (#2534).
///
/// A gossip message carries no transport-authenticated machine on the wire,
/// so owner resolution checks:
/// 1. revocation resync hold and agent revocation (fail closed),
/// 2. the local daemon's `user_id()` (after checking local machine/binding revocations),
/// 3. `OwnerTrust::try_authority_machine` -> `try_verified_sender_owner`
///    (covering authenticated bindings, `discovery_cache`, and `PeerEvidenceStore`),
/// 4. `discovery_cache` certificate (when no authority machine is recorded yet),
/// 5. committed roster `member_cert` (`GroupMember::certificate`).
pub(in crate::server) async fn verified_group_daemon_owner(
    state: &AppState,
    author_hex: &str,
    member_cert: Option<&x0x::identity::AgentCertificate>,
) -> Option<x0x::identity::UserId> {
    let author = parse_agent_id_hex(author_hex).ok()?;
    let revoked_set = state.agent.revocation_set();
    {
        let revoked = revoked_set.read().await;
        if revoked.revocation_resync_required() || revoked.is_agent_revoked(&author) {
            return None;
        }
    }
    if author == state.agent.agent_id() {
        let local_machine = state.agent.machine_id();
        {
            let revoked = revoked_set.read().await;
            if revoked.is_machine_revoked(&local_machine)
                || revoked.is_binding_revoked(&author, &local_machine)
            {
                return None;
            }
        }
        if let Some(uid) = state.agent.identity().user_id() {
            return Some(uid);
        }
    }
    let cache = state.agent.identity_discovery_cache();
    let owner_trust = state.agent.owner_trust();
    match owner_trust.try_authority_machine(&author).await {
        crate::owner_trust::NonblockingEval::Busy => {
            tracing::warn!(
                author = %author_hex,
                "group ingest dropped rider message: peer evidence store is busy while resolving sending daemon machine"
            );
            return None;
        }
        crate::owner_trust::NonblockingEval::Done(Some(machine)) => {
            match owner_trust
                .try_verified_sender_owner(cache.as_ref(), revoked_set.as_ref(), &author, &machine)
                .await
            {
                crate::owner_trust::NonblockingEval::Done(Some(uid)) => return Some(uid),
                crate::owner_trust::NonblockingEval::Busy => {
                    tracing::warn!(
                        author = %author_hex,
                        "group ingest dropped rider message: peer evidence store is busy while verifying sending daemon owner"
                    );
                    return None;
                }
                crate::owner_trust::NonblockingEval::Done(None) => {
                    let revoked = {
                        let r = revoked_set.read().await;
                        r.revocation_resync_required()
                            || r.is_agent_revoked(&author)
                            || r.is_machine_revoked(&machine)
                            || r.is_binding_revoked(&author, &machine)
                    };
                    if revoked {
                        return None;
                    }
                }
            }
        }
        crate::owner_trust::NonblockingEval::Done(None) => {}
    }
    let now_secs = unix_now_secs();
    if let Some((cert, machine)) = {
        let guard = cache.read().await;
        guard.get(&author).and_then(|entry| {
            entry
                .agent_certificate
                .clone()
                .map(|c| (c, entry.machine_id))
        })
    } {
        let revoked = {
            let r = revoked_set.read().await;
            r.revocation_resync_required()
                || r.is_agent_revoked(&author)
                || r.is_machine_revoked(&machine)
                || r.is_binding_revoked(&author, &machine)
        };
        if let Ok(cert_user) = cert.user_id() {
            if x0x::owner_trust::certificate_chains_to_owner(
                &cert_user, &author, &cert, revoked, now_secs,
            ) {
                return Some(cert_user);
            }
        }
    }
    if let Some(cert) = member_cert {
        let revoked = {
            let r = revoked_set.read().await;
            r.revocation_resync_required() || r.is_agent_revoked(&author)
        };
        if let Ok(cert_user) = cert.user_id() {
            if x0x::owner_trust::certificate_chains_to_owner(
                &cert_user, &author, cert, revoked, now_secs,
            ) {
                return Some(cert_user);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub(in crate::server) enum VerifiedRiderInboxDm {
    Rider(RiderDmEnvelope, x0x::identity::UserId),
    Owner(x0x::dm::VerifiedOwnerRiderDm),
}

pub(in crate::server) fn local_owner_identity_hex(state: &AppState) -> (String, Option<String>) {
    (
        hex::encode(state.agent.agent_id().as_bytes()),
        state
            .agent
            .identity()
            .user_id()
            .map(|u| hex::encode(u.as_bytes())),
    )
}

pub(in crate::server) fn parse_and_verify_inbox_dm_envelope_classified(
    row: &StoredRecord,
    target_sub_agent_id: &str,
    local_daemon_hex: &str,
    local_owner_user_hex: Option<&str>,
    known_rider_subs: &HashSet<String>,
) -> Result<VerifiedRiderInboxDm, RiderDmHideReason> {
    if row
        .record
        .payload
        .starts_with(x0x::dm::OWNER_RIDER_DM_PREFIX)
    {
        let direction_ok = match row.record.direction {
            x0x::history::Direction::Inbound => true,
            x0x::history::Direction::Outbound => {
                matches!(&row.record.scope, Scope::Dm(peer) if peer.eq_ignore_ascii_case(local_daemon_hex))
            }
        };
        if !direction_ok {
            return Err(RiderDmHideReason::InvalidEnvelopeOrProvenance);
        }
        let local_owner_hex =
            local_owner_user_hex.ok_or(RiderDmHideReason::InvalidEnvelopeOrProvenance)?;
        let author_agent = row
            .record
            .author_agent
            .as_deref()
            .ok_or(RiderDmHideReason::InvalidEnvelopeOrProvenance)?;
        let seen_at_secs = u64::try_from(row.record.seen_at_ms.max(0)).unwrap_or(0) / 1_000;
        let verified = x0x::dm::verify_owner_rider_dm_envelope_classified(
            &row.record.payload,
            target_sub_agent_id,
            author_agent,
            local_owner_hex,
            seen_at_secs,
        )
        .map_err(|err| match err {
            x0x::dm::OwnerRiderDmVerifyError::OwnerMismatch => {
                RiderDmHideReason::OwnerRiderOwnerMismatch
            }
            x0x::dm::OwnerRiderDmVerifyError::Invalid(_) => {
                RiderDmHideReason::InvalidEnvelopeOrProvenance
            }
        })?;
        Ok(VerifiedRiderInboxDm::Owner(verified))
    } else {
        match verify_rider_dm_classified(row, target_sub_agent_id) {
            Ok((env, rider_owner)) => Ok(VerifiedRiderInboxDm::Rider(env, rider_owner)),
            Err(RiderDmEnvelopeReject::TargetSubAgentMismatch(target)) => {
                if known_rider_subs.contains(&target.to_ascii_lowercase()) {
                    Err(RiderDmHideReason::OtherRiderTarget)
                } else {
                    Err(RiderDmHideReason::UnknownTargetSubAgent)
                }
            }
            Err(RiderDmEnvelopeReject::ScopeMismatch) => Err(RiderDmHideReason::ScopeMismatch),
            Err(
                RiderDmEnvelopeReject::NotRiderDmEnvelope
                | RiderDmEnvelopeReject::InvalidProvenance,
            ) => Err(RiderDmHideReason::InvalidEnvelopeOrProvenance),
        }
    }
}

pub(in crate::server) fn parse_and_verify_inbox_dm_envelope(
    row: &StoredRecord,
    target_sub_agent_id: &str,
    local_daemon_hex: &str,
    local_owner_user_hex: Option<&str>,
) -> Option<VerifiedRiderInboxDm> {
    parse_and_verify_inbox_dm_envelope_classified(
        row,
        target_sub_agent_id,
        local_daemon_hex,
        local_owner_user_hex,
        &HashSet::new(),
    )
    .ok()
}

#[cfg(test)]
fn parse_and_verify_rider_dm_envelope(
    row: &StoredRecord,
    target_sub_agent_id: &str,
) -> Option<RiderDmEnvelope> {
    verified_rider_dm(row, target_sub_agent_id).map(|(env, _rider_owner)| env)
}

pub(in crate::server) enum RiderDmEnvelopeReject {
    NotRiderDmEnvelope,
    TargetSubAgentMismatch(String),
    ScopeMismatch,
    InvalidProvenance,
}

pub(in crate::server) fn verify_rider_dm_classified(
    row: &StoredRecord,
    target_sub_agent_id: &str,
) -> Result<(RiderDmEnvelope, x0x::identity::UserId), RiderDmEnvelopeReject> {
    let env: RiderDmEnvelope = serde_json::from_slice(&row.record.payload)
        .map_err(|_| RiderDmEnvelopeReject::NotRiderDmEnvelope)?;
    if env.version != RIDER_DM_ENVELOPE_VERSION || env.content_type != RIDER_DM_CONTENT_TYPE {
        return Err(RiderDmEnvelopeReject::NotRiderDmEnvelope);
    }
    if !env
        .target_sub_agent_id
        .eq_ignore_ascii_case(target_sub_agent_id)
    {
        return Err(RiderDmEnvelopeReject::TargetSubAgentMismatch(
            env.target_sub_agent_id,
        ));
    }
    let expected_scope = format!("dm:{}", target_sub_agent_id.to_ascii_lowercase());
    if !env
        .rider_provenance
        .scope
        .eq_ignore_ascii_case(&expected_scope)
    {
        return Err(RiderDmEnvelopeReject::ScopeMismatch);
    }
    let author_agent = row
        .record
        .author_agent
        .as_deref()
        .ok_or(RiderDmEnvelopeReject::InvalidProvenance)?;
    // Verify expiry against local daemon ingest time (never trusting remote sent_at_ms).
    let seen_at_secs = u64::try_from(row.record.seen_at_ms.max(0)).unwrap_or(0) / 1_000;
    let (_sub_agent_id, rider_owner) = x0x::groups::public_message::verify_rider_provenance_owner(
        &env.rider_provenance,
        author_agent,
        &expected_scope,
        false,
        seen_at_secs,
    )
    .map_err(|_| RiderDmEnvelopeReject::InvalidProvenance)?;
    Ok((env, rider_owner))
}

/// A rider DM envelope addressed to `target_sub_agent_id` whose provenance
/// verifies against the row's author, and the user that certified the
/// sending rider.
///
/// That user is not yet bound to the sending daemon. `visible_rows_for_rider`
/// shows the row only when it is the daemon's verified owner.
#[cfg(test)]
fn verified_rider_dm(
    row: &StoredRecord,
    target_sub_agent_id: &str,
) -> Option<(RiderDmEnvelope, x0x::identity::UserId)> {
    verify_rider_dm_classified(row, target_sub_agent_id).ok()
}

pub(in crate::server) fn verified_outbound_rider_sub_agent_id(
    payload: &[u8],
    local_daemon_hex: &str,
    at_secs: u64,
) -> Option<String> {
    let env: RiderDmEnvelope = serde_json::from_slice(payload).ok()?;
    if env.version != RIDER_DM_ENVELOPE_VERSION || env.content_type != RIDER_DM_CONTENT_TYPE {
        return None;
    }
    let expected_scope = format!("dm:{}", env.target_sub_agent_id.to_ascii_lowercase());
    if !env
        .rider_provenance
        .scope
        .eq_ignore_ascii_case(&expected_scope)
    {
        return None;
    }
    x0x::groups::verify_rider_provenance(
        &env.rider_provenance,
        local_daemon_hex,
        &expected_scope,
        false,
        at_secs,
    )
    .ok()
    .map(|sub| sub.to_ascii_lowercase())
}

async fn latest_visible_id_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    after_id: u64,
) -> Result<u64, String> {
    let candidate = collect_candidate_rows_for_rider(state, record, after_id, None, None).await?;
    if candidate.rows.is_empty() && candidate.dm_budget_spent {
        return Ok(candidate.global_frontier.unwrap_or(after_id).max(after_id));
    }
    let (filtered, _) =
        filter_visible_rows_for_rider(state, record, candidate.rows, candidate.batch_max_id).await;
    Ok(filtered
        .last()
        .map(|r| row_id_u64(r.id))
        .unwrap_or(after_id))
}

async fn match_visible_msg_ids_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    wanted: HashSet<String>,
) -> Result<Vec<(String, u64)>, String> {
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let Some(history) = state.agent.history() else {
        return Err("history store disabled".to_string());
    };
    let floor_ms =
        i64::try_from(record.effective_granted_at().saturating_mul(1_000)).unwrap_or(i64::MAX);
    let scopes: Vec<Scope> = record
        .groups
        .iter()
        .map(|g| Scope::Group(g.clone()))
        .collect();
    let dm_allowed = scopes_allow_dm_read(&record.scopes);
    let sub_agent_id = record.sub_agent_id.clone();
    let (local_daemon_hex, local_owner_user_hex) = local_owner_identity_hex(state);
    let local_daemon_for_task = local_daemon_hex.clone();
    let local_owner_for_task = local_owner_user_hex.clone();
    let store = Arc::clone(history.store());

    let (mut matched, dm_candidates) = tokio::task::spawn_blocking(move || {
        let mut remaining = wanted;
        let mut matched: Vec<(String, u64)> = Vec::new();
        for scope in scopes {
            let mut before_id: Option<i64> = None;
            for _ in 0..MAX_SCAN_PAGES_PER_SCOPE {
                if remaining.is_empty() {
                    break;
                }
                let q = HistoryQuery {
                    scope: Some(scope.clone()),
                    scope_kind: None,
                    since_ms: Some(floor_ms),
                    until_ms: None,
                    limit: RIDER_HISTORY_MAX_LIMIT,
                    before_id,
                };
                let rows = store.query(&q).map_err(|e| format!("ack query: {e}"))?;
                if rows.is_empty() {
                    break;
                }
                let reached_end = rows.len() < RIDER_HISTORY_MAX_LIMIT;
                let page_last_id = rows.last().map(|r| r.id);
                for row in rows {
                    let canonical = match &row.record.scope {
                        Scope::Group(gid) => row
                            .record
                            .signed_artifact
                            .as_deref()
                            .and_then(|bytes| {
                                x0x::groups::GroupPublicMessage::decode_wire(bytes).ok()
                            })
                            .filter(|m| {
                                m.group_id == *gid && m.body.as_bytes() == row.record.payload
                            })
                            .map(|m| m.msg_id())
                            .unwrap_or_else(|| hex::encode(row.record.msg_id)),
                        _ => hex::encode(row.record.msg_id),
                    };
                    if remaining.remove(&canonical) {
                        matched.push((canonical, row_id_u64(row.id)));
                    }
                }
                if reached_end {
                    break;
                }
                before_id = page_last_id;
            }
        }
        let mut dm_candidates: Vec<(StoredRecord, String, VerifiedRiderInboxDm)> = Vec::new();
        if dm_allowed && !remaining.is_empty() {
            let mut before_id: Option<i64> = None;
            for _ in 0..MAX_SCAN_PAGES_PER_SCOPE {
                if remaining.is_empty() {
                    break;
                }
                let q = HistoryQuery {
                    scope: None,
                    scope_kind: Some(Scope::Dm(String::new()).kind()),
                    since_ms: Some(floor_ms),
                    until_ms: None,
                    limit: RIDER_HISTORY_MAX_LIMIT,
                    before_id,
                };
                let rows = store.query(&q).map_err(|e| format!("ack dm query: {e}"))?;
                if rows.is_empty() {
                    break;
                }
                let reached_end = rows.len() < RIDER_HISTORY_MAX_LIMIT;
                let page_last_id = rows.last().map(|r| r.id);
                for row in rows {
                    let Some(verified) = parse_and_verify_inbox_dm_envelope(
                        &row,
                        &sub_agent_id,
                        &local_daemon_for_task,
                        local_owner_for_task.as_deref(),
                    ) else {
                        continue;
                    };
                    let canonical = hex::encode(row.record.msg_id);
                    if remaining.remove(&canonical) {
                        dm_candidates.push((row, canonical, verified));
                    }
                }
                if reached_end {
                    break;
                }
                before_id = page_last_id;
            }
        }
        Ok::<_, String>((matched, dm_candidates))
    })
    .await
    .map_err(|e| format!("join ack msg_ids query: {e}"))??;

    if !dm_candidates.is_empty() {
        let revocations = state.agent.revocation_records().await;
        let revocation_set = state.agent.revocation_set();
        for (row, canonical, verified) in dm_candidates {
            if revocation_set.read().await.revocation_resync_required() {
                break;
            }
            match verified {
                VerifiedRiderInboxDm::Rider(env, rider_owner) => {
                    let sender_revoked = revocations.iter().any(|rec| {
                        rec.subject_kind() == "agent"
                            && rec.subject_hex() == env.rider_provenance.sub_agent_id
                    });
                    if sender_revoked {
                        continue;
                    }
                    match sending_daemon_owner(state, &row.record).await {
                        SenderOwner::Verified(owner) if owner == rider_owner => {}
                        SenderOwner::Verified(_) | SenderOwner::Unverified | SenderOwner::Busy => {
                            continue;
                        }
                    }
                }
                VerifiedRiderInboxDm::Owner(owner) => {
                    let sender_revoked = revocations.iter().any(|rec| {
                        rec.subject_kind() == "agent" && rec.subject_hex() == owner.daemon_agent_id
                    });
                    if sender_revoked {
                        continue;
                    }
                    if owner
                        .daemon_agent_id
                        .eq_ignore_ascii_case(&local_daemon_hex)
                    {
                        let local_agent = state.agent.agent_id();
                        let local_machine = state.agent.machine_id();
                        let r = revocation_set.read().await;
                        if r.is_machine_revoked(&local_machine)
                            || r.is_binding_revoked(&local_agent, &local_machine)
                        {
                            continue;
                        }
                    }
                }
            }
            if revocation_set.read().await.revocation_resync_required() {
                break;
            }
            if !crate::server::delivery_gate::history_record_delivery_refused(state, &row.record)
                .await
            {
                matched.push((canonical, row_id_u64(row.id)));
            }
        }
    }
    Ok(matched)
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

/// Resolve local-only label vs remote self-reported display name for an inbox row.
/// Self-reported names (grant `owner_name`, card-derived names, V3 announce `self_name`,
/// and any contact label not proven to be set by the local user) are kept separate from
/// local labels and never marked verified.
async fn resolve_sender_labels(
    state: &AppState,
    author_agent: Option<&str>,
    rider_owner: Option<&x0x::identity::UserId>,
) -> (Option<String>, Option<String>) {
    let author_id = author_agent.and_then(|hex_str| parse_agent_id_hex(hex_str).ok());

    let non_empty = |label: &str| {
        let label = label.trim();
        (!label.is_empty()).then(|| label.to_string())
    };
    let (mut local_label, unproven_label) = if let Some(id) = author_id {
        let contacts = state.contacts.read().await;
        match contacts.local_label(&id) {
            Some(label) => (non_empty(label), None),
            None => (
                None,
                contacts
                    .get(&id)
                    .and_then(|c| c.label.as_deref())
                    .and_then(non_empty),
            ),
        }
    } else {
        (None, None)
    };

    let mut self_reported_name: Option<String> = None;

    if let Some(owner) = rider_owner {
        if let Ok((owners, _)) = state.names.snapshot().await {
            if local_label.is_none() {
                local_label = owners
                    .iter()
                    .find(|(_, b)| {
                        b.user_id == *owner && b.source == x0x::names::BindSource::Manual
                    })
                    .map(|(label, _)| label.clone());
            }
            if let Ok((suggestions, conflicts)) = state.names.pending().await {
                self_reported_name = suggestions
                    .values()
                    .find(|s| s.user_id == *owner)
                    .and_then(|s| s.owner_name.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| {
                        conflicts
                            .iter()
                            .find(|c| {
                                c.kind == x0x::names::ConflictKind::Owner && c.from == Some(*owner)
                            })
                            .map(|c| c.offered_name.trim())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    });
            }
            if self_reported_name.is_none() {
                self_reported_name = owners
                    .iter()
                    .find(|(_, b)| {
                        b.user_id == *owner
                            && matches!(
                                b.source,
                                x0x::names::BindSource::Grant | x0x::names::BindSource::Card
                            )
                    })
                    .map(|(label, _)| label.clone());
            }
        }
    }

    if self_reported_name.is_none() {
        if let Some(id) = author_id {
            if let Ok(Some(discovered)) = state.agent.discovered_agent(id).await {
                self_reported_name = discovered
                    .self_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
        }
    }

    (local_label, self_reported_name.or(unproven_label))
}

async fn serialize_inbox_row(
    state: &AppState,
    row: &StoredRecord,
    rider_sub_agent_id: &str,
    cursor: u64,
    acked_ids: &HashSet<String>,
    standing_cache: &mut StandingCache,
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
    let secure_env =
        match &r.scope {
            Scope::Group(_) if r.provenance == x0x::history::Provenance::LocalAppDecrypt => {
                serde_json::from_slice::<
                    crate::server::routes::named_groups::SecureGroupMessageEnvelope,
                >(&r.payload)
                .ok()
                .filter(|e| {
                    e.version == 1
                        && e.content_type
                            == crate::server::routes::named_groups::SECURE_GROUP_MSG_CONTENT_TYPE
                })
            }
            _ => None,
        };
    let (local_daemon_hex, local_owner_user_hex) = local_owner_identity_hex(state);
    let dm_env = match &r.scope {
        Scope::Dm(_) => parse_and_verify_inbox_dm_envelope(
            row,
            rider_sub_agent_id,
            &local_daemon_hex,
            local_owner_user_hex.as_deref(),
        ),
        _ => None,
    };

    let msg_id = group_msg
        .as_ref()
        .map(x0x::groups::GroupPublicMessage::msg_id)
        .unwrap_or_else(|| hex::encode(r.msg_id));

    let mentions: Vec<String> = group_msg
        .as_ref()
        .map(|m| m.mentions.clone())
        .or_else(|| secure_env.as_ref().map(|e| e.mentions.clone()))
        .unwrap_or_default();

    let rider_prov = group_msg
        .as_ref()
        .and_then(|m| m.rider_provenance.as_ref())
        .or_else(|| {
            secure_env
                .as_ref()
                .and_then(|e| e.rider_provenance.as_ref())
        })
        .or(match &dm_env {
            Some(VerifiedRiderInboxDm::Rider(env, _)) => Some(&env.rider_provenance),
            _ => None,
        });

    let sender_sub_agent = rider_prov.map(|rp| rp.sub_agent_id.as_str());
    let is_self = sender_sub_agent.is_some_and(|s| s.eq_ignore_ascii_case(rider_sub_agent_id));
    // Strict sub_agent_id matching: a mention of the daemon AgentId never fans
    // out as `addressed_to_me` to every rider hosted on the daemon.
    let addressed_to_me = mentions.iter().any(|m| m == rider_sub_agent_id)
        || dm_env.as_ref().is_some_and(|e| match e {
            VerifiedRiderInboxDm::Rider(env, _) => env
                .target_sub_agent_id
                .eq_ignore_ascii_case(rider_sub_agent_id),
            VerifiedRiderInboxDm::Owner(owner) => owner
                .target_sub_agent_id
                .eq_ignore_ascii_case(rider_sub_agent_id),
        });

    let same_owner = if let Some(VerifiedRiderInboxDm::Owner(owner)) = &dm_env {
        owner.same_owner
    } else {
        let same_owner_author = secure_env
            .as_ref()
            .map(|e| e.sender_daemon_id.as_str())
            .or(r.author_agent.as_deref());
        compute_same_owner(state, same_owner_author).await
    };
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

    let body_b64 = match (&dm_env, &secure_env) {
        (Some(VerifiedRiderInboxDm::Rider(env, _)), _) => BASE64.encode(env.body.as_bytes()),
        (Some(VerifiedRiderInboxDm::Owner(owner)), _) => owner.body_b64.clone(),
        (None, Some(env)) => BASE64.encode(env.body.as_bytes()),
        (None, None) => BASE64.encode(&r.payload),
    };
    let content_type = match &dm_env {
        Some(VerifiedRiderInboxDm::Rider(_, _)) => RIDER_DM_CONTENT_TYPE,
        Some(VerifiedRiderInboxDm::Owner(_)) => x0x::dm::OWNER_RIDER_DM_CONTENT_TYPE,
        None => &r.content_type,
    };

    let mut obj = serde_json::json!({
        "id": row.id,
        "msg_id": msg_id,
        "scope": r.scope.canonical(),
        "author_agent": r.author_agent,
        "sent_at_ms": r.sent_at_ms,
        "sent_at_utc": x0x_api::timestamp::try_format_sender_utc_rfc3339_i64_ms(r.sent_at_ms),
        "seen_at_ms": r.seen_at_ms,
        "seen_at_utc": x0x_api::timestamp::try_format_utc_rfc3339_i64_ms(r.seen_at_ms),
        "content_type": content_type,
        "body_b64": body_b64,
        "mentions": mentions,
        "rider_provenance": rider_provenance_json,
        "addressed_to_me": addressed_to_me,
        "is_self": is_self,
        "same_owner": same_owner,
        "acked": acked,
    });
    let rider_owner = match &dm_env {
        Some(VerifiedRiderInboxDm::Rider(_, owner)) => Some(*owner),
        _ => None,
    };
    let (sender_local_label, sender_self_reported_name) = if !same_owner {
        resolve_sender_labels(state, r.author_agent.as_deref(), rider_owner.as_ref()).await
    } else {
        (None, None)
    };

    if let Some(map) = obj.as_object_mut() {
        if let Some(VerifiedRiderInboxDm::Owner(owner)) = &dm_env {
            map.insert(
                "owner_provenance".to_string(),
                serde_json::json!({
                    "owner_user_id": owner.owner_user_id,
                    "daemon_agent_id": owner.daemon_agent_id,
                    "verified_at_ingest": true,
                }),
            );
        }
        if let Some(owner) = rider_owner {
            map.insert(
                "sender_owner_provenance".to_string(),
                serde_json::json!({
                    "owner_user_id": hex::encode(owner.as_bytes()),
                    "verified_at_ingest": true,
                }),
            );
        }
        if let Some(local_label) = sender_local_label {
            map.insert("sender_local_label".to_string(), local_label.into());
        }
        if let Some(self_reported) = sender_self_reported_name {
            map.insert(
                "sender_self_reported_name".to_string(),
                self_reported.into(),
            );
        }
        if fork_quarantined_at_ingest {
            map.insert("fork_quarantined_at_ingest".to_string(), true.into());
        }
    }
    // #2475: tag group rows with the sender's standing relative to this rider.
    if matches!(&r.scope, Scope::Group(_)) {
        // A rider id that does not parse, or a row with no resolvable
        // sender, is tagged stranger (fail closed).
        let standing = match (
            parse_agent_id_hex(rider_sub_agent_id),
            crate::server::sender_standing::group_row_sender(r),
        ) {
            (Ok(target), Some(sender)) => {
                standing_cache
                    .sender_standing(state, &sender, Some(&target))
                    .await
            }
            _ => crate::server::sender_standing::SenderStanding::Stranger,
        };
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "sender_standing".to_string(),
                serde_json::Value::String(standing.as_str().to_string()),
            );
        }
    }
    obj
}

/// `GET /rider/directory` — local + cross-machine same-owner harness directory.
pub(in crate::server) async fn rider_directory(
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
    if let Err(resp) = resolve_live_rider_record(&state, token_id, &sub_agent_id).await {
        return resp;
    }
    let harnesses = crate::server::harness_supervisor::merged_harness_directory(&state).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "harnesses": harnesses,
        })),
    )
        .into_response()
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

    let inbox = Arc::clone(&state.rider_inbox);
    let sub_for_cursor = sub_agent_id.clone();
    let (cursor, held_unread) = match tokio::task::spawn_blocking(move || {
        let cursor = inbox.get_cursor(&sub_for_cursor)?;
        let held_unread = inbox.unread_holds(&sub_for_cursor)?;
        Ok::<_, String>((cursor, held_unread))
    })
    .await
    {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("cursor task failed: {e}"),
            )
            .into_response();
        }
    };
    let include_acked = params.include_acked.unwrap_or(false);
    let after_id = if include_acked {
        params.after_id.unwrap_or(0)
    } else {
        params.after_id.unwrap_or(cursor).max(cursor)
    };
    let limit = params
        .limit
        .unwrap_or(RIDER_HISTORY_MAX_LIMIT)
        .clamp(1, RIDER_HISTORY_MAX_LIMIT);

    let scan = match scan_visible_rows_for_rider(
        &state,
        &record,
        after_id,
        limit,
        params.scope.as_deref(),
    )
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

    let mut rows = scan.rows;
    let oldest_retained = scan.oldest_seen;
    let global_frontier = scan.global_frontier;
    let held_back = scan.held_back;
    let mut has_more = scan.has_more;

    let held_set: HashSet<u64> = held_unread.iter().copied().collect();
    if !include_acked {
        let min_held_after = params.after_id.unwrap_or(0);
        let held_below_cursor: Vec<u64> = held_unread
            .iter()
            .copied()
            .filter(|id| *id > min_held_after && *id <= cursor)
            .collect();
        if !held_below_cursor.is_empty() {
            match visible_held_rows_for_rider(
                &state,
                &record,
                &held_below_cursor,
                params.scope.as_deref(),
            )
            .await
            {
                Ok(mut held_rows) => {
                    if !held_rows.is_empty() {
                        held_rows.append(&mut rows);
                        held_rows.sort_by_key(|r| r.id);
                        held_rows.dedup_by_key(|r| r.id);
                        rows = held_rows;
                    }
                }
                Err(msg) => {
                    return api_error(StatusCode::INTERNAL_SERVER_ERROR, msg).into_response();
                }
            }
        }
    }

    let acked_ids = match (rows.first(), rows.last()) {
        (Some(first), Some(last)) => {
            let inbox = Arc::clone(&state.rider_inbox);
            let sub = sub_agent_id.clone();
            let lo = row_id_u64(first.id);
            let hi = row_id_u64(last.id);
            tokio::task::spawn_blocking(move || inbox.acked_msg_ids_in_range(&sub, lo, hi))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default()
        }
        _ => HashSet::new(),
    };

    let resync_required =
        cursor > 0 && oldest_retained.is_some_and(|old| old > cursor.saturating_add(1));

    let mut items = Vec::with_capacity(rows.len().min(limit));
    let mut standing = StandingCache::default();
    for (idx, row) in rows.iter().enumerate() {
        let mut item = serialize_inbox_row(
            &state,
            row,
            &sub_agent_id,
            cursor,
            &acked_ids,
            &mut standing,
        )
        .await;
        let msg_id_acked = item["msg_id"]
            .as_str()
            .is_some_and(|mid| acked_ids.contains(mid));
        if held_set.contains(&row_id_u64(row.id)) && !msg_id_acked {
            item["acked"] = serde_json::Value::Bool(false);
        }
        if !include_acked && item["acked"].as_bool() == Some(true) {
            continue;
        }
        items.push(item);
        if items.len() >= limit {
            has_more |= idx + 1 < rows.len();
            break;
        }
    }

    let last_item_id = items.last().and_then(|it| it["id"].as_u64());
    let next_after_id = if let Some(id) = last_item_id {
        id
    } else if held_back {
        after_id
    } else if has_more {
        global_frontier.unwrap_or(after_id).max(after_id)
    } else {
        after_id
    };
    let next_after_id = match global_frontier {
        Some(f) if !held_back => next_after_id.min(f.max(after_id)),
        _ => next_after_id,
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "sub_agent_id": sub_agent_id,
            "cursor": cursor,
            "oldest_retained": oldest_retained,
            "resync_required": resync_required,
            "has_more": has_more,
            "next_after_id": next_after_id,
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

    let inbox = Arc::clone(&state.rider_inbox);
    let sub_for_cursor = sub_agent_id.clone();
    let mut cursor =
        match tokio::task::spawn_blocking(move || inbox.get_cursor(&sub_for_cursor)).await {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("cursor task failed: {e}"),
                )
                .into_response();
            }
        };
    if let Some(requested_up_to) = req.up_to_id {
        let all_visible_max_id = match latest_visible_id_for_rider(&state, &record, cursor).await {
            Ok(id) => id,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        };
        // Clamp to the highest id visible inside this rider's grants so callers
        // cannot probe or skip past ungranted history ids.
        let clamped = requested_up_to.min(all_visible_max_id);
        let inbox = Arc::clone(&state.rider_inbox);
        let sub = sub_agent_id.clone();
        match tokio::task::spawn_blocking(move || {
            inbox.ack_up_to_and_release_holds(&sub, clamped, now_ms)
        })
        .await
        {
            Ok(Ok(updated)) => cursor = updated,
            Ok(Err(e)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("ack task failed: {e}"),
                )
                .into_response();
            }
        }
    }

    let mut acked_count = 0usize;
    if !req.msg_ids.is_empty() {
        let wanted: HashSet<String> = req.msg_ids.into_iter().collect();
        let matched = match match_visible_msg_ids_for_rider(&state, &record, wanted).await {
            Ok(m) => m,
            Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        };
        let inbox = Arc::clone(&state.rider_inbox);
        let sub = sub_agent_id.clone();
        match tokio::task::spawn_blocking(move || inbox.ack_msg_ids(&sub, &matched, now_ms)).await {
            Ok(Ok(n)) => acked_count = n,
            Ok(Err(e)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
            Err(e) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("ack_msg_ids task failed: {e}"),
                )
                .into_response();
            }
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

/// The `direct_send.*` outcomes kept for `sub_agent_id` that are not in
/// `sent`, oldest first, as `(event_type, json_data)` marked `"replay": true`.
/// Adds each one to `sent`.
fn rider_outcome_replay(
    state: &AppState,
    sub_agent_id: &str,
    sent: &mut HashSet<OutcomeKey>,
) -> Vec<(String, String)> {
    let now_ms = now_unix_ms();
    prune_outcome_keys(sent, now_ms);
    let mut frames = Vec::new();
    for ev in state
        .direct_send_outbox
        .rider_outcomes(sub_agent_id, now_ms)
    {
        if outcome_key(&ev).is_some_and(|key| !sent.insert(key)) {
            continue;
        }
        let data = serde_json::to_string(&ev).unwrap_or_default();
        frames.push((ev.event_type, data));
    }
    frames
}

enum RiderBroadcastEvent {
    DirectSend(SseEvent),
    TaskChanged(SseEvent),
}

/// `GET /rider/events` — scoped SSE stream for one rider token with bounded
/// replay, live revocation termination, and mid-stream grant pruning.
///
/// Note on `high_water`: `high_water` advances past `Unverified` rows (rider
/// DMs whose sending daemon has no verified owner certificate yet) so later
/// verified messages are never head-of-line blocked, while tracking those
/// `Unverified` rows in a bounded pending set (`MAX_PENDING_UNVERIFIED_ROWS`)
/// that ages out after `PENDING_UNVERIFIED_MAX_AGE` (10 minutes) or grant
/// expiry and is re-evaluated when a matching `VerifiedCertificate` lands, on
/// a matching-author DM wakeup, or on the slower 30-second fallback tick. Rows
/// held back by `Busy` evidence or an active `revocation_resync_required()`
/// hold keep `high_water` behind them and are delivered once the store or
/// resync clears.
///
/// Note on `id:`: every frame carries an opaque monotonic cursor
/// (`r1:<high_water>:<seq>`) so deferred late-verified rows and non-inbox
/// events (`direct_send.*`, `task:changed`, `resync`) never move `id:`
/// backwards. Resuming across a disconnect still cannot prove completeness
/// for rows that verified after `high_water` advanced; reconcile via
/// `GET /rider/inbox`.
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
    let (requested_after, initial_event_seq) = match params.cursor.as_deref() {
        Some(raw) => {
            if let Some((hw, seq)) = parse_rider_sse_cursor(raw) {
                (Some(hw), seq)
            } else if let Some(hw) = parse_canonical_u64(raw) {
                (Some(hw), 0)
            } else {
                return api_error(StatusCode::BAD_REQUEST, "invalid cursor").into_response();
            }
        }
        None => (params.after_id, 0),
    };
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

    let initial_cursor = {
        let inbox = Arc::clone(&state.rider_inbox);
        let sub = sub_agent_id.clone();
        tokio::task::spawn_blocking(move || inbox.get_cursor(&sub))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(0)
    };
    let mut high_water = requested_after.unwrap_or(initial_cursor);
    let mut emitted_hw = high_water;
    let mut event_seq: u64 = initial_event_seq;
    let mut token_changes = state.rider_tokens.lock().await.subscribe_changes();
    let mut shutdown_rx = state.shutdown_notify.subscribe();
    let mut wake_rx = state.rider_wake_tx.subscribe();
    // Subscribe before initial replay so rows committed during or just after
    // the replay query still wake the live select loop.
    let mut commit_rx = state
        .agent
        .history()
        .map(|h| h.store().subscribe_wake_commits());
    let mut cert_rx = state.agent.subscribe_verified_certificates();
    let mut bcast_rx = state.broadcast_tx.subscribe();
    let state_clone = Arc::clone(&state);

    let stream = async_stream::stream! {
        let _guard = slot_guard;
        let mut pending_unverified: BTreeMap<u64, PendingUnverifiedRow> = BTreeMap::new();
        let mut wake_rx_open = true;
        let mut commit_rx_open = commit_rx.is_some();
        let mut cert_rx_open = true;
        let mut bcast_open = true;
        let mut held_back;
        // Outcomes already sent on this stream, by outcome instance, so
        // a live copy that crosses a replay, or a later lag replay, does not
        // send an outcome this stream already delivered.
        let mut replayed_outcomes: HashSet<OutcomeKey> = HashSet::new();
        if scopes_allow_dm_send(&initial_record.scopes) {
            for (event_type, data) in
                rider_outcome_replay(&state_clone, &sub_agent_id, &mut replayed_outcomes)
            {
                let cursor_id = next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                yield Ok::<Event, Infallible>(
                    Event::default().id(cursor_id).event(event_type).data(data),
                );
            }
        }
        let mut more_pages_pending = false;
        let mut consecutive_scan_failures: usize = 0;
        // Bounded initial replay strictly within granted scopes.
        match scan_visible_rows_for_rider(
            &state_clone,
            &initial_record,
            high_water,
            RIDER_HISTORY_MAX_LIMIT,
            None,
        )
        .await
        {
            Ok(scan) => {
                if requested_after.is_some_and(|req| req > 0)
                    && scan
                        .oldest_seen
                        .is_some_and(|old| old > requested_after.unwrap_or(0).saturating_add(1))
                {
                    let cursor_id = next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                    yield Ok::<Event, Infallible>(
                        crate::server::sse::resync_sse_event("inbox").id(cursor_id),
                    );
                }
                let prev_high_water = high_water;
                held_back = scan.held_back;
                insert_pending_unverified(&mut pending_unverified, scan.deferred);
                let acked = match (scan.rows.first(), scan.rows.last()) {
                    (Some(first), Some(last)) => {
                        let inbox = Arc::clone(&state_clone.rider_inbox);
                        let sub = sub_agent_id.clone();
                        let lo = row_id_u64(first.id);
                        let hi = row_id_u64(last.id);
                        tokio::task::spawn_blocking(move || {
                            inbox.acked_msg_ids_in_range(&sub, lo, hi)
                        })
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default()
                    }
                    _ => HashSet::new(),
                };
                high_water = high_water.max(scan.batch_max_id);
                more_pages_pending = !held_back
                    && high_water > prev_high_water
                    && scan.has_more;
                let mut standing = StandingCache::default();
                for row in scan.rows {
                    let row_hw = row_id_u64(row.id);
                    let payload = serialize_inbox_row(
                        &state_clone,
                        &row,
                        &sub_agent_id,
                        initial_cursor,
                        &acked,
                        &mut standing,
                    )
                    .await;
                    let data = serde_json::to_string(&payload).unwrap_or_default();
                    let cursor_id =
                        next_rider_sse_cursor(&mut emitted_hw, Some(row_hw), &mut event_seq);
                    yield Ok::<Event, Infallible>(
                        Event::default()
                            .id(cursor_id)
                            .event("inbox")
                            .data(data),
                    );
                }
                emitted_hw = emitted_hw.max(high_water);
            }
            Err(err) => {
                tracing::warn!(
                    token_id,
                    error = %err,
                    "rider events initial history scan failed; arming held-row retry"
                );
                held_back = true;
                consecutive_scan_failures = 1;
            }
        }

        let mut pending_recheck_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + PENDING_UNVERIFIED_RECHECK_INTERVAL,
            PENDING_UNVERIFIED_RECHECK_INTERVAL,
        );
        pending_recheck_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut held_recheck_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + HELD_ROW_RECHECK_INTERVAL,
            HELD_ROW_RECHECK_INTERVAL,
        );
        held_recheck_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            let mut scan_history = false;
            let mut recheck_pending = false;
            let mut cert_author_filter: Option<String> = None;
            let mut pending_bcast_event: Option<RiderBroadcastEvent> = None;
            let mut pending_bcast_resync = false;

            if more_pages_pending {
                if *shutdown_rx.borrow() {
                    break;
                }
                more_pages_pending = false;
                scan_history = true;
            } else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    changed = token_changes.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        match resolve_live_rider_record(&state_clone, token_id, &sub_agent_id).await {
                            Ok(rec) if scopes_allow_inbox(&rec.scopes) => {}
                            _ => break,
                        }
                        scan_history = true;
                    }
                    wake = wake_rx.recv(), if wake_rx_open => {
                        match wake {
                            Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                scan_history = true;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                wake_rx_open = false;
                                continue;
                            }
                        }
                    }
                    committed = async {
                        match commit_rx.as_mut() {
                            Some(rx) => rx.changed().await,
                            None => std::future::pending().await,
                        }
                    }, if commit_rx_open => {
                        match committed {
                            Ok(()) => {
                                scan_history = true;
                            }
                            Err(_) => {
                                commit_rx_open = false;
                                continue;
                            }
                        }
                    }
                    bcast = bcast_rx.recv(), if bcast_open => {
                        match bcast {
                            Ok(ev) => {
                                if super::direct_outbox::is_direct_send_event(&ev.event_type) {
                                    let matches_rider = ev
                                        .data
                                        .get("sub_agent_id")
                                        .and_then(|v| v.as_str())
                                        .is_some_and(|s| s.eq_ignore_ascii_case(&sub_agent_id));
                                    if !matches_rider {
                                        continue;
                                    }
                                    pending_bcast_event = Some(RiderBroadcastEvent::DirectSend(ev));
                                } else if ev.event_type == "task:changed" {
                                    pending_bcast_event = Some(RiderBroadcastEvent::TaskChanged(ev));
                                } else {
                                    continue;
                                }
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::warn!(
                                    skipped,
                                    sub_agent_id = %sub_agent_id,
                                    "[6/6 x0xd] rider SSE client lagged behind broadcast stream"
                                );
                                pending_bcast_resync = true;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                bcast_open = false;
                                continue;
                            }
                        }
                    }
                    cert = cert_rx.recv(), if cert_rx_open => {
                        match cert {
                            Ok(verified) => {
                                if pending_unverified.is_empty() {
                                    continue;
                                }
                                let author_hex = hex::encode(verified.agent_id.as_bytes());
                                if !pending_has_author(&pending_unverified, &author_hex) {
                                    continue;
                                }
                                recheck_pending = true;
                                cert_author_filter = Some(author_hex);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                if pending_unverified.is_empty() {
                                    continue;
                                }
                                recheck_pending = true;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                cert_rx_open = false;
                                continue;
                            }
                        }
                    }
                    // Active only while a row sits behind a temporary Busy or
                    // revocation_resync_required hold, or while retrying a failed scan.
                    _ = held_recheck_tick.tick(), if held_back => {
                        scan_history = true;
                    }
                    _ = pending_recheck_tick.tick(), if !pending_unverified.is_empty() => {
                        recheck_pending = true;
                    }
                }
            }

            let Ok(live_record) = resolve_live_rider_record(&state_clone, token_id, &sub_agent_id).await else {
                break;
            };
            if !scopes_allow_inbox(&live_record.scopes) {
                break;
            }
            if pending_bcast_resync {
                if scopes_allow_dm_send(&live_record.scopes) {
                    let cursor_id = next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                    yield Ok::<Event, Infallible>(
                        crate::server::sse::resync_sse_event("direct_send").id(cursor_id),
                    );
                    // Outcomes missed while lagging are replayed from the ledger.
                    // Outcomes this stream already sent are left out, so a lag
                    // does not repeat them.
                    for (event_type, data) in
                        rider_outcome_replay(&state_clone, &sub_agent_id, &mut replayed_outcomes)
                    {
                        let cursor_id =
                            next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                        yield Ok::<Event, Infallible>(
                            Event::default().id(cursor_id).event(event_type).data(data),
                        );
                    }
                }
                if scopes_allow_tasks(&live_record.scopes, false) && !live_record.groups.is_empty() {
                    let cursor_id = next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                    yield Ok::<Event, Infallible>(
                        crate::server::sse::resync_sse_event("tasks").id(cursor_id),
                    );
                }
            }
            match pending_bcast_event {
                Some(RiderBroadcastEvent::DirectSend(mut ev))
                    if scopes_allow_dm_send(&live_record.scopes) =>
                {
                    prune_outcome_keys(&mut replayed_outcomes, now_unix_ms());
                    if outcome_key(&ev).is_none_or(|key| replayed_outcomes.insert(key)) {
                        if let Some(obj) = ev.data.as_object_mut() {
                            obj.insert("replay".to_string(), serde_json::json!(false));
                        }
                        let data = serde_json::to_string(&ev).unwrap_or_default();
                        let cursor_id =
                            next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                        yield Ok::<Event, Infallible>(
                            Event::default()
                                .id(cursor_id)
                                .event(ev.event_type)
                                .data(data),
                        );
                    }
                }
                Some(RiderBroadcastEvent::TaskChanged(ev)) => {
                    if ev.data.get("lagged").and_then(|v| v.as_bool()) == Some(true) {
                        if scopes_allow_tasks(&live_record.scopes, false)
                            && !live_record.groups.is_empty()
                        {
                            let payload = serde_json::json!({
                                "list_id": serde_json::Value::Null,
                                "lagged": true,
                            });
                            let cursor_id =
                                next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                            yield Ok::<Event, Infallible>(
                                Event::default()
                                    .id(cursor_id)
                                    .event("task:changed")
                                    .data(payload.to_string()),
                            );
                        }
                    } else if let Some(list_id) = ev.data.get("list_id").and_then(|v| v.as_str()) {
                        if super::tasks::rider_can_receive_task_changed(
                            &state_clone,
                            list_id,
                            &live_record,
                        )
                        .await
                        {
                            let origins = ev
                                .data
                                .get("origins")
                                .cloned()
                                .filter(serde_json::Value::is_array)
                                .unwrap_or_else(|| serde_json::json!([]));
                            let payload = serde_json::json!({
                                "list_id": list_id,
                                "origins": origins,
                            });
                            let cursor_id =
                                next_rider_sse_cursor(&mut emitted_hw, None, &mut event_seq);
                            yield Ok::<Event, Infallible>(
                                Event::default()
                                    .id(cursor_id)
                                    .event("task:changed")
                                    .data(payload.to_string()),
                            );
                        }
                    }
                }
                Some(RiderBroadcastEvent::DirectSend(_)) | None => {}
            }
            let mut to_emit = if recheck_pending {
                reevaluate_pending_unverified(
                    &state_clone,
                    &live_record,
                    &mut pending_unverified,
                    cert_author_filter.as_deref(),
                )
                .await
            } else {
                Vec::new()
            };
            if scan_history {
                match scan_visible_rows_for_rider(
                    &state_clone,
                    &live_record,
                    high_water,
                    RIDER_HISTORY_MAX_LIMIT,
                    None,
                )
                .await
                {
                    Ok(mut scan) => {
                        consecutive_scan_failures = 0;
                        let was_held_back = held_back;
                        let prev_high_water = high_water;
                        held_back = scan.held_back;
                        if held_back && !was_held_back {
                            held_recheck_tick.reset();
                        }
                        high_water = high_water.max(scan.batch_max_id);
                        more_pages_pending = !held_back
                            && high_water > prev_high_water
                            && scan.has_more;
                        if !pending_unverified.is_empty() {
                            let matching_authors: HashSet<String> = scan
                                .rows
                                .iter()
                                .filter(|r| matches!(r.record.scope, Scope::Dm(_)))
                                .filter_map(|r| r.record.author_agent.as_deref())
                                .map(str::to_ascii_lowercase)
                                .filter(|author| pending_has_author(&pending_unverified, author))
                                .collect();
                            for author in matching_authors {
                                to_emit.extend(
                                    reevaluate_pending_unverified(
                                        &state_clone,
                                        &live_record,
                                        &mut pending_unverified,
                                        Some(&author),
                                    )
                                    .await,
                                );
                            }
                        }
                        insert_pending_unverified(&mut pending_unverified, scan.deferred);
                        to_emit.append(&mut scan.rows);
                    }
                    Err(err) => {
                        consecutive_scan_failures = consecutive_scan_failures.saturating_add(1);
                        if consecutive_scan_failures == 1 {
                            tracing::warn!(
                                token_id,
                                error = %err,
                                "rider events live history scan failed; retrying on held-row interval"
                            );
                        } else {
                            tracing::debug!(
                                token_id,
                                consecutive_scan_failures,
                                error = %err,
                                "rider events history scan retry failed; keeping held-row retry armed"
                            );
                        }
                        if !held_back {
                            held_recheck_tick.reset();
                        }
                        held_back = true;
                    }
                }
            }
            if !to_emit.is_empty() {
                let cursor = {
                    let inbox = Arc::clone(&state_clone.rider_inbox);
                    let sub = sub_agent_id.clone();
                    tokio::task::spawn_blocking(move || inbox.get_cursor(&sub))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or(0)
                };
                to_emit.sort_by_key(|r| r.id);
                to_emit.dedup_by_key(|r| r.id);
                let acked = match (to_emit.first(), to_emit.last()) {
                    (Some(first), Some(last)) => {
                        let inbox = Arc::clone(&state_clone.rider_inbox);
                        let sub = sub_agent_id.clone();
                        let lo = row_id_u64(first.id);
                        let hi = row_id_u64(last.id);
                        tokio::task::spawn_blocking(move || inbox.acked_msg_ids_in_range(&sub, lo, hi))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .unwrap_or_default()
                    }
                    _ => HashSet::new(),
                };
                for row in to_emit {
                    let row_hw = row_id_u64(row.id);
                    let payload = serialize_inbox_row(
                        &state_clone,
                        &row,
                        &sub_agent_id,
                        cursor,
                        &acked,
                        // Live rows: a revocation must show on the next one.
                        &mut StandingCache::default(),
                    ).await;
                    let data = serde_json::to_string(&payload).unwrap_or_default();
                    let cursor_id =
                        next_rider_sse_cursor(&mut emitted_hw, Some(row_hw), &mut event_seq);
                    yield Ok::<Event, Infallible>(
                        Event::default().id(cursor_id).event("inbox").data(data),
                    );
                }
                emitted_hw = emitted_hw.max(high_water);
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
    let family_exists = state
        .rider_tokens
        .lock()
        .await
        .family_exists(&req.target_sub_agent_id, req.family_id);
    if !family_exists {
        return api_error(
            StatusCode::NOT_FOUND,
            "target rider family does not exist on this daemon",
        )
        .into_response();
    }
    let now = unix_now_secs();
    let inbox = Arc::clone(&state.rider_inbox);
    let caller_sub = sub_agent_id.clone();
    let cutoff = now.saturating_sub(3_600);
    let recent_count = match tokio::task::spawn_blocking(move || {
        inbox.veto_count_since(&caller_sub, cutoff)
    })
    .await
    {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("veto rate check failed: {e}"),
            )
            .into_response();
        }
    };
    if recent_count >= MAX_VETOES_PER_CALLER_PER_HOUR {
        return api_error_with_reason(
            StatusCode::TOO_MANY_REQUESTS,
            "peer veto rate limit exceeded",
            "rate_limited",
        )
        .into_response();
    }
    let inbox = Arc::clone(&state.rider_inbox);
    let target_sub = req.target_sub_agent_id.clone();
    let family_id = req.family_id;
    let caller_sub = sub_agent_id.clone();
    let reason = req.reason.clone();
    match tokio::task::spawn_blocking(move || {
        inbox.record_veto(&target_sub, family_id, &caller_sub, &reason, now)
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("record_veto task failed: {e}"),
            )
            .into_response();
        }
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
/// sub-agent ML-DSA-65 `x0x.rider-delegation.v2` signature, plus an
/// `x0x.rider-delegation.v3` proof when store grants are involved. Only the v2
/// delegation is stored and published with rider sends.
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
    // Strict single-use rotation: presenting any superseded bearer token to
    // `/rider/refresh` triggers immediate family revocation so a stolen old
    // bearer + published delegation can never mint a live token.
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
        return api_error_with_reason(
            StatusCode::UNAUTHORIZED,
            "rotated rider token reuse detected; family revoked",
            "token_reuse_revoked",
        )
        .into_response();
    }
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
    let has_veto = {
        let inbox = Arc::clone(&state.rider_inbox);
        let sub = head.sub_agent_id.clone();
        tokio::task::spawn_blocking(move || inbox.has_veto(&sub, family_id))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(false)
    };
    if has_veto {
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
    let requested_stores = req.stores.unwrap_or_else(|| {
        let mut stores = head.effective_stores();
        stores.retain(|grant| requested_groups.contains(&grant.group));
        stores
    });
    let local_daemon_hex = hex::encode(state.agent.agent_id().as_bytes());

    let pop_result = verify_refresh_v2_pop(
        &cert_b64,
        &head.cert_digest,
        &head.sub_agent_id,
        &local_daemon_hex,
        family_id,
        head.token_id,
        head.refresh_seq,
        &requested_groups,
        &requested_scopes,
        &req.delegation,
        now,
    );
    let (delegation, delegation_not_after) = match pop_result {
        Ok(pair) => pair,
        Err(reason) => {
            return api_error_with_reason(StatusCode::UNAUTHORIZED, reason, "invalid_pop")
                .into_response();
        }
    };

    match req.store_proof.as_ref() {
        Some(proof) => {
            if let Err(reason) = verify_refresh_v3_store_proof(
                &delegation.cert_b64,
                &delegation.payload_b64,
                &requested_stores,
                proof,
            ) {
                return api_error_with_reason(StatusCode::UNAUTHORIZED, reason, "invalid_pop")
                    .into_response();
            }
        }
        None if head.needs_store_proof() || !requested_stores.is_empty() => {
            return api_error_with_reason(
                StatusCode::UNAUTHORIZED,
                "this rider family has store grants: refresh needs an x0x.rider-delegation.v3 store_proof",
                "store_proof_required",
            )
            .into_response();
        }
        None => {}
    }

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
            head.token_id,
            head.refresh_seq,
            requested_groups,
            requested_scopes,
            requested_stores,
            ttl_secs,
            delegation_not_after,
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
                    "stores": store_grants_json(&new_rec.effective_stores()),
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
        Err(RotateRiderError::ConcurrentRotation) => api_error_with_reason(
            StatusCode::CONFLICT,
            "rider token family was concurrently rotated; retry with current head",
            "concurrent_rotation",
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
        Err(RotateRiderError::StoreWidening(s)) => api_error_with_reason(
            StatusCode::FORBIDDEN,
            format!("cannot widen rider store grant: {s}"),
            "store_widening",
        )
        .into_response(),
        Err(RotateRiderError::InvalidStores(reason)) => {
            api_error_with_reason(StatusCode::BAD_REQUEST, reason, "invalid_store_grant")
                .into_response()
        }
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
) -> Result<(x0x::groups::RiderDelegation, u64), String> {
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
    if claim.refresh_seq != current_refresh_seq.saturating_add(1) {
        return Err("delegation refresh_seq must equal head refresh_seq + 1".to_string());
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

    verify_cert_signature(&cert, &payload, &wire.signature, "delegation v2")?;

    Ok((
        x0x::groups::RiderDelegation {
            cert_b64: cert_b64.to_string(),
            payload_b64: wire.payload_b64.clone(),
            signature: wire.signature.clone(),
        },
        claim.not_after,
    ))
}

fn verify_cert_signature(
    cert: &x0x::identity::AgentCertificate,
    payload: &[u8],
    signature_hex: &str,
    what: &str,
) -> Result<(), String> {
    let sig_bytes =
        hex::decode(signature_hex).map_err(|_| format!("{what} signature is invalid hex"))?;
    let sig = ant_quic::crypto::raw_public_keys::pqc::MlDsaSignature::from_bytes(&sig_bytes)
        .map_err(|e| format!("{what} signature decode: {e:?}"))?;
    let pub_key = ant_quic::MlDsaPublicKey::from_bytes(cert.agent_public_key())
        .map_err(|_| "certificate public key parse failed".to_string())?;
    ant_quic::crypto::raw_public_keys::pqc::verify_with_ml_dsa(&pub_key, payload, &sig)
        .map_err(|_| format!("{what} signature verification failed"))
}

/// Verify the v3 proof of a refresh whose v2 delegation already passed
/// [`verify_refresh_v2_pop`]. Requiring the same claim in both carries every
/// v2 binding (family, sequence, daemon, expiry) over to the stores.
fn verify_refresh_v3_store_proof(
    cert_b64: &str,
    v2_payload_b64: &str,
    requested_stores: &[RiderStoreGrant],
    proof: &RiderDelegationWire,
) -> Result<(), String> {
    let v2 = BASE64
        .decode(v2_payload_b64)
        .ok()
        .and_then(|payload| x0x::groups::parse_rider_delegation_v2(&payload))
        .ok_or_else(|| "delegation payload does not parse".to_string())?;
    let payload = BASE64
        .decode(&proof.payload_b64)
        .map_err(|_| "store_proof payload is invalid base64".to_string())?;
    let claim = x0x::groups::parse_rider_delegation_v3(&payload).ok_or_else(|| {
        "store_proof requires a valid x0x.rider-delegation.v3 payload".to_string()
    })?;
    if claim.base != v2 {
        return Err("store_proof does not match the v2 delegation".to_string());
    }
    let claimed: BTreeSet<(&str, &str, bool)> = claim
        .stores
        .iter()
        .map(|s| (s.group.as_str(), s.store.as_str(), s.write))
        .collect();
    let requested: BTreeSet<(&str, &str, bool)> = requested_stores
        .iter()
        .map(|s| {
            (
                s.group.as_str(),
                s.store.as_str(),
                s.access == x0x::share_grant::DataAccess::Rw,
            )
        })
        .collect();
    if claimed != requested {
        return Err("store_proof stores must equal requested stores".to_string());
    }
    let cert = BASE64
        .decode(cert_b64)
        .ok()
        .and_then(|bytes| x0x::identity::AgentCertificate::from_storage_bytes(&bytes).ok())
        .ok_or_else(|| "stored certificate failed to decode".to_string())?;
    verify_cert_signature(&cert, &payload, &proof.signature, "store_proof")
}

/// Policy switch for decision D3 (16 Dec 2026): one grant covers both ways —
/// whether an active, unrevoked received `ShareCap::Dm` grant from a verified
/// grantor who is a Known or Trusted contact authorizes outbound rider DMs
/// (`POST /rider/dm/send`) to the grantor's covered target daemon. Setting this
/// to `false` restores issued-only grant behaviour.
pub(crate) const RECEIVED_DM_GRANT_ALLOWS_OUTBOUND: bool = true;

/// Matches the grantor's inbound `ShareGrantStore::candidates_in` check:
/// listing `target_daemon` covers that daemon and its riders, while a grant
/// naming only a sub-agent without `target_daemon` does not cover the target.
fn grant_covers_target(
    grant: &x0x::share_grant::ShareGrant,
    target_daemon: &x0x::identity::AgentId,
) -> bool {
    grant.agents.contains(target_daemon)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn received_dm_grant_admits_target(
    allow_received_grant: bool,
    candidates: &[x0x::share_grant::ShareGrant],
    local_owner: Option<x0x::identity::UserId>,
    local_agent: x0x::identity::AgentId,
    target_owner: x0x::identity::UserId,
    target_daemon: &x0x::identity::AgentId,
    target_sub_agent: Option<&x0x::identity::AgentId>,
    revoked: &x0x::revocation::RevocationSet,
    now_unix: u64,
) -> bool {
    if !allow_received_grant || now_unix == 0 || revoked.revocation_resync_required() {
        return false;
    }
    if revoked.is_agent_revoked(target_daemon)
        || target_sub_agent.is_some_and(|sub| revoked.is_agent_revoked(sub))
    {
        return false;
    }
    candidates.iter().any(|grant| {
        let grantee_is_us = match grant.grantee {
            x0x::share_grant::Grantee::Agent(agent) => agent == local_agent,
            x0x::share_grant::Grantee::User(user) => local_owner == Some(user),
        };
        grantee_is_us
            && grant.owner == target_owner
            && grant.is_active_at(now_unix)
            && grant.caps.contains(&x0x::share_grant::ShareCap::Dm)
            && !revoked.is_share_grant_revoked(&grant.grant_id, &grant.owner)
            && grant_covers_target(grant, target_daemon)
    })
}

fn target_blocked_error(detail: &str) -> Response {
    api_error_with_reason(StatusCode::FORBIDDEN, detail, "target_blocked").into_response()
}

fn revocation_resync_error() -> Response {
    api_error_with_reason(
        StatusCode::SERVICE_UNAVAILABLE,
        "revocation state requires resync; retry the send",
        "trust_evidence_busy",
    )
    .into_response()
}

/// Mirrors ADR 0079's `names::owner_is_known_or_trusted_contact`, adding
/// retained-evidence fallback so grantor standing survives restarts and
/// returning `NonblockingEval::Busy` when evidence is not ready or contended.
#[allow(clippy::result_large_err)]
async fn grantor_is_known_or_trusted_contact(
    state: &AppState,
    owner: x0x::identity::UserId,
    verified_target: &x0x::identity::AgentId,
    now_unix: u64,
) -> Result<crate::owner_trust::NonblockingEval<bool>, Response> {
    let candidates: Vec<x0x::identity::AgentId> = {
        let contacts = state.contacts.read().await;
        contacts
            .list()
            .into_iter()
            .filter(|c| {
                !contacts.is_revoked(&c.agent_id)
                    && matches!(
                        c.trust_level,
                        x0x::contacts::TrustLevel::Known | x0x::contacts::TrustLevel::Trusted
                    )
            })
            .map(|c| c.agent_id)
            .collect()
    };
    if candidates.is_empty() {
        return Ok(crate::owner_trust::NonblockingEval::Done(false));
    }
    if candidates.contains(verified_target) {
        return Ok(crate::owner_trust::NonblockingEval::Done(true));
    }
    let cached: Vec<(
        x0x::identity::AgentId,
        Option<(x0x::identity::AgentCertificate, x0x::identity::MachineId)>,
    )> = {
        let cache_arc = state.agent.identity_discovery_cache();
        let cache = cache_arc.read().await;
        candidates
            .into_iter()
            .map(|agent_id| {
                let entry = cache.get(&agent_id).and_then(|e| {
                    e.agent_certificate
                        .as_ref()
                        .map(|cert| (cert.clone(), e.machine_id))
                });
                (agent_id, entry)
            })
            .collect()
    };
    let evidence = state.agent.owner_trust().evidence();
    let now_ms = now_unix.saturating_mul(1_000);
    let mut saw_busy = false;
    let mut resolved = Vec::new();
    for (agent_id, entry) in cached {
        if let Some((cert, machine_id)) = entry {
            resolved.push((agent_id, cert, machine_id));
            continue;
        }
        match evidence.as_deref() {
            Some(runtime) if !runtime.ready_now() => {
                saw_busy = true;
            }
            Some(runtime) => match runtime.try_usable_agent(agent_id, now_ms) {
                Ok(Some(view)) => {
                    if let Some(cert) = view.certificate.clone() {
                        resolved.push((agent_id, cert, view.announcement.machine_id));
                    }
                }
                Ok(None) => {}
                Err(()) => {
                    saw_busy = true;
                }
            },
            None => {}
        }
    }
    let matched = {
        let revocation_arc = state.agent.revocation_set();
        let revocations = revocation_arc.read().await;
        if revocations.revocation_resync_required() {
            return Err(revocation_resync_error());
        }
        resolved.into_iter().any(|(agent_id, cert, machine_id)| {
            let revoked = revocations.is_agent_revoked(&agent_id)
                || revocations.is_machine_revoked(&machine_id)
                || revocations.is_binding_revoked(&agent_id, &machine_id);
            x0x::owner_trust::certificate_chains_to_owner(
                &owner, &agent_id, &cert, revoked, now_unix,
            )
        })
    };
    if matched {
        Ok(crate::owner_trust::NonblockingEval::Done(true))
    } else if saw_busy {
        Ok(crate::owner_trust::NonblockingEval::Busy)
    } else {
        Ok(crate::owner_trust::NonblockingEval::Done(false))
    }
}

#[allow(clippy::result_large_err)]
async fn received_dm_grant_allows_outbound(
    state: &AppState,
    target: &x0x::identity::AgentId,
    machine: &x0x::identity::MachineId,
    target_sub_agent: Option<&x0x::identity::AgentId>,
) -> Result<crate::owner_trust::NonblockingEval<bool>, Response> {
    let owner_trust = state.agent.owner_trust();
    let Some(store) = owner_trust.share_grant_store() else {
        return Ok(crate::owner_trust::NonblockingEval::Done(false));
    };
    let now_unix = owner_trust.now_unix_secs();
    if now_unix == 0 {
        return Ok(crate::owner_trust::NonblockingEval::Done(false));
    }
    let evaluated_at = std::time::Instant::now();
    let deadline = tokio::time::Instant::now() + x0x::share_grant::EVIDENCE_READ_BUDGET;
    let candidates = match store
        .received_dm_candidates_before(*target, now_unix, deadline)
        .await
    {
        Ok(candidates) => candidates,
        Err(()) => return Ok(crate::owner_trust::NonblockingEval::Busy),
    };
    let local_owner = store.local_owner();
    let local_agent = store.local_agent();
    if candidates.is_empty() {
        return Ok(crate::owner_trust::NonblockingEval::Done(false));
    }
    if let Some(sub) = target_sub_agent {
        {
            let contacts = state.contacts.read().await;
            if contacts.is_revoked(sub)
                || contacts
                    .get(sub)
                    .is_some_and(|c| c.trust_level == x0x::contacts::TrustLevel::Blocked)
            {
                return Err(target_blocked_error(
                    "the target sub-agent is blocked or revoked",
                ));
            }
        }
        let revoked = state.agent.revocation_set();
        let revoked = revoked.read().await;
        if revoked.revocation_resync_required() {
            return Err(revocation_resync_error());
        }
        if revoked.is_agent_revoked(sub) || revoked.is_binding_revoked(sub, machine) {
            return Err(target_blocked_error("the target sub-agent is revoked"));
        }
    }
    let cache = state.agent.identity_discovery_cache();
    let revoked_set = state.agent.revocation_set();
    let target_owner = match owner_trust
        .try_verified_sender_owner(cache.as_ref(), revoked_set.as_ref(), target, machine)
        .await
    {
        crate::owner_trust::NonblockingEval::Busy => {
            return Ok(crate::owner_trust::NonblockingEval::Busy);
        }
        crate::owner_trust::NonblockingEval::Done(None) => {
            if revoked_set.read().await.revocation_resync_required() {
                return Err(revocation_resync_error());
            }
            return Ok(crate::owner_trust::NonblockingEval::Done(false));
        }
        crate::owner_trust::NonblockingEval::Done(Some(owner)) => owner,
    };
    let now_unix = now_unix.saturating_add(evaluated_at.elapsed().as_secs());
    {
        let revoked = revoked_set.read().await;
        if revoked.revocation_resync_required() {
            return Err(revocation_resync_error());
        }
        if revoked.is_agent_revoked(target)
            || revoked.is_machine_revoked(machine)
            || revoked.is_binding_revoked(target, machine)
            || target_sub_agent.is_some_and(|sub| {
                revoked.is_agent_revoked(sub) || revoked.is_binding_revoked(sub, machine)
            })
        {
            return Err(target_blocked_error(
                "the target daemon or sub-agent is revoked",
            ));
        }
        if !received_dm_grant_admits_target(
            true,
            &candidates,
            local_owner,
            local_agent,
            target_owner,
            target,
            target_sub_agent,
            &revoked,
            now_unix,
        ) {
            return Ok(crate::owner_trust::NonblockingEval::Done(false));
        }
    }
    match grantor_is_known_or_trusted_contact(state, target_owner, target, now_unix).await? {
        crate::owner_trust::NonblockingEval::Done(true) => {}
        crate::owner_trust::NonblockingEval::Done(false) => {
            return Ok(crate::owner_trust::NonblockingEval::Done(false));
        }
        crate::owner_trust::NonblockingEval::Busy => {
            return Ok(crate::owner_trust::NonblockingEval::Busy);
        }
    }
    // Final contact read, as in `OwnerTrust::grant_access_eval`: a `Blocked` or
    // re-pin that landed while the grant was being evaluated still wins.
    let contacts = state.contacts.read().await;
    if contacts.is_revoked(target)
        || target_sub_agent.is_some_and(|sub| {
            contacts.is_revoked(sub)
                || contacts
                    .get(sub)
                    .is_some_and(|c| c.trust_level == x0x::contacts::TrustLevel::Blocked)
        })
    {
        return Err(target_blocked_error(
            "the target daemon or sub-agent is blocked or revoked",
        ));
    }
    let contact_decision =
        x0x::trust::TrustEvaluator::new(&contacts).evaluate(&x0x::trust::TrustContext {
            agent_id: target,
            machine_id: machine,
        });
    match contact_decision {
        x0x::trust::TrustDecision::RejectBlocked => Err(target_blocked_error(
            "the owner has blocked the target daemon",
        )),
        x0x::trust::TrustDecision::RejectMachineMismatch => Err(api_error_with_reason(
            StatusCode::FORBIDDEN,
            "the target daemon is pinned to a machine that no authority store names for it",
            "target_machine_mismatch",
        )
        .into_response()),
        _ => Ok(crate::owner_trust::NonblockingEval::Done(true)),
    }
}

/// The owner's allow policy for a rider DM to the daemon `target`.
///
/// It is the ladder the DM gate runs on inbound DMs (this daemon, a same-owner
/// agent via owner trust, a `Trusted` or pinned contact, or a holder of a
/// current issued `Dm` ShareGrant), plus — when
/// [`RECEIVED_DM_GRANT_ALLOWS_OUTBOUND`] is enabled — an active, unrevoked,
/// received `Dm` ShareGrant whose verified grantor is a Known or Trusted
/// contact, owns `target`, and whose scope covers `target` (covering its riders
/// too, while blocked or revoked `target_sub_agent` still denies). A local
/// DM-allow record lets `target` write to the owner, and does not let riders
/// write to `target` (#2877). Every other
/// target is refused with `403` and a reason. Returns the admitted target
/// machine when an authority store names one, so `rider_dm_send` binds
/// delivery to that machine.
#[allow(clippy::result_large_err)]
async fn require_owner_allows_dm(
    state: &AppState,
    target: &x0x::identity::AgentId,
    target_sub_agent: Option<&x0x::identity::AgentId>,
) -> Result<Option<x0x::identity::MachineId>, Response> {
    require_owner_allows_dm_with_policy(
        state,
        target,
        target_sub_agent,
        RECEIVED_DM_GRANT_ALLOWS_OUTBOUND,
    )
    .await
}

#[allow(clippy::result_large_err)]
async fn require_owner_allows_dm_with_policy(
    state: &AppState,
    target: &x0x::identity::AgentId,
    target_sub_agent: Option<&x0x::identity::AgentId>,
    allow_received_grant: bool,
) -> Result<Option<x0x::identity::MachineId>, Response> {
    {
        let revoked = state.agent.revocation_set();
        let revoked = revoked.read().await;
        if revoked.revocation_resync_required() {
            return Err(revocation_resync_error());
        }
        if revoked.is_agent_revoked(target) {
            return Err(target_blocked_error("the target daemon is revoked"));
        }
    }
    if *target == state.agent.agent_id() {
        return Ok(None);
    }
    if state.contacts.read().await.is_revoked(target) {
        return Err(target_blocked_error("the target daemon is revoked"));
    }
    let (admitted_machine, (decision, evidence_busy)) = match state
        .agent
        .owner_trust()
        .try_authority_machine(target)
        .await
    {
        crate::owner_trust::NonblockingEval::Done(Some(machine)) => {
            {
                let revoked = state.agent.revocation_set();
                let revoked = revoked.read().await;
                if revoked.revocation_resync_required() {
                    return Err(revocation_resync_error());
                }
                if revoked.is_agent_revoked(target)
                    || revoked.is_machine_revoked(&machine)
                    || revoked.is_binding_revoked(target, &machine)
                {
                    return Err(target_blocked_error("the target daemon is revoked"));
                }
            }
            let admission = state
                .agent
                .dm_allow_decision_nonblocking(target, &machine)
                .await;
            let mut decision = admission.beyond_dm();
            let mut evidence_busy = admission.evidence_busy;
            if allow_received_grant
                && !evidence_busy
                && matches!(
                    decision,
                    x0x::trust::TrustDecision::Unknown | x0x::trust::TrustDecision::AcceptWithFlag
                )
            {
                match received_dm_grant_allows_outbound(state, target, &machine, target_sub_agent)
                    .await?
                {
                    crate::owner_trust::NonblockingEval::Done(true) => {
                        decision = x0x::trust::TrustDecision::Accept;
                    }
                    crate::owner_trust::NonblockingEval::Done(false) => {}
                    crate::owner_trust::NonblockingEval::Busy => {
                        evidence_busy = true;
                    }
                }
            }
            (Some(machine), (decision, evidence_busy))
        }
        crate::owner_trust::NonblockingEval::Done(None) => {
            let contacts = state.contacts.read().await;
            let decision = match contacts.get(target) {
                None => x0x::trust::TrustDecision::Unknown,
                Some(c) if c.trust_level == x0x::contacts::TrustLevel::Blocked => {
                    x0x::trust::TrustDecision::RejectBlocked
                }
                Some(c) if c.identity_type == x0x::contacts::IdentityType::Pinned => {
                    x0x::trust::TrustDecision::RejectMachineMismatch
                }
                Some(c) if c.trust_level == x0x::contacts::TrustLevel::Trusted => {
                    x0x::trust::TrustDecision::Accept
                }
                Some(c) if c.trust_level == x0x::contacts::TrustLevel::Known => {
                    x0x::trust::TrustDecision::AcceptWithFlag
                }
                Some(_) => x0x::trust::TrustDecision::Unknown,
            };
            (None, (decision, false))
        }
        crate::owner_trust::NonblockingEval::Busy => {
            let contacts = state.contacts.read().await;
            let decision = match contacts.get(target) {
                Some(c) if c.trust_level == x0x::contacts::TrustLevel::Blocked => {
                    x0x::trust::TrustDecision::RejectBlocked
                }
                Some(c)
                    if c.identity_type != x0x::contacts::IdentityType::Pinned
                        && c.trust_level == x0x::contacts::TrustLevel::Trusted =>
                {
                    x0x::trust::TrustDecision::Accept
                }
                _ => x0x::trust::TrustDecision::Unknown,
            };
            (None, (decision, true))
        }
    };
    let (reason, detail) = match decision {
        x0x::trust::TrustDecision::Accept => return Ok(admitted_machine),
        x0x::trust::TrustDecision::RejectBlocked => {
            ("target_blocked", "the owner has blocked the target daemon")
        }
        _ if evidence_busy => {
            return Err(api_error_with_reason(
                StatusCode::SERVICE_UNAVAILABLE,
                "owner trust evidence is busy; retry the send",
                "trust_evidence_busy",
            )
            .into_response());
        }
        x0x::trust::TrustDecision::RejectMachineMismatch => (
            "target_machine_mismatch",
            "the target daemon is pinned to a machine that no authority store names for it",
        ),
        x0x::trust::TrustDecision::Unknown | x0x::trust::TrustDecision::AcceptWithFlag => (
            "target_not_allowed",
            "the owner's allow policy does not cover the target daemon: it is not a Trusted contact, a same-owner agent or a Dm grant holder",
        ),
    };
    Err(api_error_with_reason(StatusCode::FORBIDDEN, detail, reason).into_response())
}

pub(in crate::server::routes) enum RiderOutboundPolicyError {
    Busy,
    Denied(String),
}

pub(in crate::server::routes) async fn check_rider_dm_outbound_policy(
    state: &AppState,
    target: &x0x::identity::AgentId,
    target_sub_agent: Option<&x0x::identity::AgentId>,
) -> Result<Option<x0x::identity::MachineId>, RiderOutboundPolicyError> {
    match require_owner_allows_dm(state, target, target_sub_agent).await {
        Ok(machine) => Ok(machine),
        Err(resp) if resp.status() == StatusCode::SERVICE_UNAVAILABLE => {
            Err(RiderOutboundPolicyError::Busy)
        }
        Err(resp) => {
            let reason = axum::body::to_bytes(resp.into_body(), 4096)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| v.get("reason").and_then(|r| r.as_str()).map(str::to_string))
                .unwrap_or_else(|| "target_not_allowed".to_string());
            Err(RiderOutboundPolicyError::Denied(reason))
        }
    }
}

fn rider_dm_send_config() -> x0x::dm::DmSendConfig {
    // Rider DMs carry no per-message nonce in RiderDmEnvelope, so raw-QUIC
    // history rows (keyed by msg_id = BLAKE3(payload) with UNIQUE(msg_id))
    // drop repeated identical text while returning 200, and a raw
    // receive-ACK timeout falling back to gossip writes both a raw row
    // (logical_request_id = None) and a gossip row (Some), double-waking.
    x0x::dm::DmSendConfig {
        prefer_raw_quic_if_connected: false,
        dial_for_raw_quic: false,
        require_durable_app_ack: true,
        ..direct_message_send_config()
    }
}

fn rider_dm_outbox_options(
    sub_agent_id: &str,
    token_id: u64,
    target_sub_agent_id: &str,
) -> super::direct_outbox::DirectSendOptions {
    super::direct_outbox::DirectSendOptions {
        prefer_raw_quic_if_connected: Some(false),
        rider_dm: Some(super::direct_outbox::RiderDmSender {
            sub_agent_id: sub_agent_id.to_string(),
            token_id,
            target_sub_agent_id: target_sub_agent_id.to_string(),
        }),
        ..Default::default()
    }
}

fn rider_dm_payload_matches(
    bytes: &[u8],
    target_sub_agent_id: &str,
    body: &str,
    sender_sub_agent_id: &str,
) -> bool {
    serde_json::from_slice::<RiderDmEnvelope>(bytes)
        .ok()
        .is_some_and(|env| {
            env.version == RIDER_DM_ENVELOPE_VERSION
                && env.content_type == RIDER_DM_CONTENT_TYPE
                && env.target_sub_agent_id == target_sub_agent_id
                && env.body == body
                && env.rider_provenance.sub_agent_id == sender_sub_agent_id
        })
}

fn attach_rider_dm_queued_fields(
    body: &mut serde_json::Value,
    can_read_events: bool,
    daemon_agent_id: &str,
    from_sub_agent_id: &str,
    target_sub_agent_id: &str,
) {
    body["daemon_agent_id"] = serde_json::json!(daemon_agent_id);
    body["from_sub_agent_id"] = serde_json::json!(from_sub_agent_id);
    body["target_sub_agent_id"] = serde_json::json!(target_sub_agent_id);
    if can_read_events {
        body["events_path"] = serde_json::json!("/rider/events");
    }
}

/// `POST /rider/dm/send` — scoped rider direct message carrying verified
/// `RiderProvenance` inside the envelope so a rider never impersonates the owner.
/// The target daemon must be inside the owner's DM allow policy
/// ([`require_owner_allows_dm`]).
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
    let target_sub_agent = match parse_agent_id_hex(&req.target_sub_agent_id) {
        Ok(id) => id,
        Err(_) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid target_sub_agent_id")
                .into_response();
        }
    };
    if target_sub_agent == target_daemon {
        return api_error(
            StatusCode::BAD_REQUEST,
            "target_sub_agent_id cannot equal daemon_agent_id (a daemon id is never a rider id)",
        )
        .into_response();
    }
    let can_read_events = scopes_allow_inbox(&scopes);
    let now_ms = super::direct_outbox::now_unix_ms();
    if req.deliver_until_ms.is_some() && req.queue_on_ack_timeout_ms.filter(|ms| *ms > 0).is_some()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "queue_on_ack_timeout_with_deliver_until",
                "detail": "deliver_until_ms already queues the send; drop queue_on_ack_timeout_ms",
            })),
        )
            .into_response();
    }
    let explicit_logical_id = match req.logical_id.as_deref() {
        Some(raw) => match x0x::dm::DmLogicalId::parse(raw) {
            Ok(parsed) => Some(parsed),
            Err(detail) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "invalid_logical_id",
                        "detail": detail,
                    })),
                )
                    .into_response();
            }
        },
        None => None,
    };
    if let Some(deliver_until_ms) = req.deliver_until_ms {
        if explicit_logical_id.is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "deliver_until_requires_logical_id",
                    "detail": "deliver_until_ms needs a logical_id",
                })),
            )
                .into_response();
        }
        if deliver_until_ms <= now_ms {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "deliver_until_passed",
                    "detail": format!("deliver_until_ms {deliver_until_ms} is not after now ({now_ms})"),
                })),
            )
                .into_response();
        }
        if deliver_until_ms - now_ms > super::direct_outbox::DIRECT_SEND_MAX_HORIZON_MS {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "deliver_until_too_far",
                    "detail": format!(
                        "deliver_until_ms is more than {} ms (24 h) after now",
                        super::direct_outbox::DIRECT_SEND_MAX_HORIZON_MS
                    ),
                })),
            )
                .into_response();
        }
    }

    let daemon_agent_id = hex::encode(target_daemon.as_bytes());
    let target_sub_agent_id = hex::encode(target_sub_agent.as_bytes());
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
        scope: format!("dm:{target_sub_agent_id}"),
        delegation,
    };
    let local_daemon_hex = hex::encode(state.agent.agent_id().as_bytes());
    if let Err(reason) = x0x::groups::verify_rider_provenance(
        &provenance,
        &local_daemon_hex,
        &provenance.scope,
        false,
        unix_now_secs(),
    ) {
        return api_error_with_reason(
            StatusCode::FORBIDDEN,
            format!("rider delegation does not authorize dm:send: {reason}"),
            "delegation_dm_denied",
        )
        .into_response();
    }
    let admitted_machine =
        match require_owner_allows_dm(&state, &target_daemon, Some(&target_sub_agent)).await {
            Ok(machine) => machine,
            Err(refusal) => {
                tracing::info!(
                    sub_agent = %sub_agent_id,
                    target_daemon = %daemon_agent_id,
                    status = %refusal.status(),
                    "rider DM not sent: the owner's allow policy did not admit the target daemon"
                );
                return refusal;
            }
        };

    let (logical_id, parsed_lid) = match explicit_logical_id {
        Some(parsed) => (parsed.as_str().to_string(), parsed),
        None => {
            let generated = format!("auto:{}", uuid::Uuid::new_v4());
            let Ok(parsed) = x0x::dm::DmLogicalId::parse(&generated) else {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to generate logical_id",
                )
                .into_response();
            };
            (generated, parsed)
        }
    };
    let sender_sub_agent = match parse_agent_id_hex(&sub_agent_id) {
        Ok(id) => id,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };
    let request_id =
        parsed_lid.rider_request_id(state.agent.agent_id(), sender_sub_agent, target_daemon);
    let request_id_hex = hex::encode(request_id);

    let mut reused_payload = None;
    if req.logical_id.is_some() {
        if let Some(held) = state
            .direct_send_outbox
            .held_obligation(&target_daemon, &request_id)
            .await
        {
            if rider_dm_payload_matches(
                &held.payload,
                &target_sub_agent_id,
                &req.body,
                &sub_agent_id,
            ) {
                if req.deliver_until_ms.is_none() {
                    let _ = state
                        .direct_send_outbox
                        .nudge_recipient(
                            &target_daemon,
                            super::direct_outbox::DirectSendNow::current(),
                        )
                        .await;
                    let mut body = serde_json::json!({
                        "ok": true,
                        "outcome": "queued",
                        "logical_id": logical_id,
                        "agent_id": daemon_agent_id,
                        "request_id": request_id_hex,
                        "deliver_until_ms": held.deliver_until_ms,
                    });
                    attach_rider_dm_queued_fields(
                        &mut body,
                        can_read_events,
                        &daemon_agent_id,
                        &sub_agent_id,
                        &target_sub_agent_id,
                    );
                    return (StatusCode::ACCEPTED, Json(body)).into_response();
                }
                reused_payload = Some(held.payload);
            } else {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "idempotency_conflict",
                        "detail": format!(
                            "logical_id {logical_id} is already queued or delivered to this recipient with different bytes"
                        ),
                    })),
                )
                    .into_response();
            }
        } else if let Some(prev) = state
            .agent
            .lookup_outbound_dm_payload(&target_daemon, request_id)
            .await
        {
            if rider_dm_payload_matches(&prev, &target_sub_agent_id, &req.body, &sub_agent_id) {
                reused_payload = Some(prev);
            } else {
                return (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "idempotency_conflict",
                        "detail": format!(
                            "logical_id {logical_id} is already queued or delivered to this recipient with different bytes"
                        ),
                    })),
                )
                    .into_response();
            }
        }
    }

    let mut payload = match reused_payload {
        Some(bytes) => bytes,
        None => {
            let envelope = RiderDmEnvelope {
                version: RIDER_DM_ENVELOPE_VERSION,
                content_type: RIDER_DM_CONTENT_TYPE.to_string(),
                target_sub_agent_id: target_sub_agent_id.clone(),
                body: req.body,
                rider_provenance: provenance,
                sent_at_ms: state
                    .agent
                    .rider_dm_sent_at_stamp(req.logical_id.is_some(), now_ms),
            };
            match serde_json::to_vec(&envelope) {
                Ok(bytes) => bytes,
                Err(e) => {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("serialize rider dm: {e}"),
                    )
                    .into_response();
                }
            }
        }
    };

    let ledger =
        super::direct_outbox::LedgerReceipt::of(&state.agent.dm_inflight_acks(), &request_id);
    if ledger.delivered_other_bytes(&blake3::hash(&payload).into()) {
        if let Ok(recorded) = state
            .agent
            .recorded_rider_dm_payload(&target_daemon, payload.clone(), request_id)
            .await
        {
            payload = recorded;
        }
    }
    if ledger.delivered_other_bytes(&blake3::hash(&payload).into()) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "error": "idempotency_conflict",
                "detail": format!(
                    "logical_id {logical_id} is already queued or delivered to this recipient with different bytes"
                ),
            })),
        )
            .into_response();
    }

    let outbox_options = rider_dm_outbox_options(&sub_agent_id, token_id, &target_sub_agent_id);
    if let Some(deliver_until_ms) = req.deliver_until_ms {
        let obligation = super::direct::queued_obligation(
            &logical_id,
            outbox_options,
            target_daemon,
            payload,
            (deliver_until_ms, request_id),
            now_ms,
        );
        let (status, Json(mut body)) = super::direct::queue_direct_send_with_history(
            &state.agent,
            &state.direct_send_outbox,
            target_daemon,
            request_id,
            obligation,
            ledger,
        )
        .await;
        if status.is_success() {
            super::contacts::note_dm_interaction(&state, target_daemon).await;
        }
        if status == StatusCode::ACCEPTED {
            attach_rider_dm_queued_fields(
                &mut body,
                can_read_events,
                &daemon_agent_id,
                &sub_agent_id,
                &target_sub_agent_id,
            );
            state.agent.wake_online_reconnector();
        }
        return (status, Json(body)).into_response();
    }

    // The recipient ACKs an envelope before it checks the delegation, so
    // recorded bytes with an expired one would read as delivered. They cannot
    // be rebuilt: the `logical_id` is bound to them. A proven delivery of the
    // same bytes stays a normal replay.
    if req.logical_id.is_some()
        && !ledger.delivered_bytes(&blake3::hash(&payload).into())
        && serde_json::from_slice::<RiderDmEnvelope>(&payload).is_ok_and(|env| {
            x0x::groups::public_message::rider_delegation_expired(
                &env.rider_provenance.delegation,
                unix_now_secs(),
            )
        })
    {
        return api_error_with_reason(
            StatusCode::FORBIDDEN,
            format!(
                "the delegation recorded with logical_id {logical_id} has expired; send again with a new logical_id"
            ),
            super::direct_outbox::DELEGATION_EXPIRED,
        )
        .into_response();
    }

    let queue_horizon_ms = match req.queue_on_ack_timeout_ms {
        Some(0) => None,
        Some(ms) => Some(ms.min(super::direct_outbox::DIRECT_SEND_MAX_HORIZON_MS)),
        None => Some(super::direct_outbox::DIRECT_SEND_MAX_HORIZON_MS),
    };
    let queue_on_failure = queue_horizon_ms.map(|horizon_ms| super::direct::QueueOnAckTimeout {
        horizon_ms,
        payload: payload.clone(),
        options: outbox_options,
        makes_contact: true,
    });

    let mut config = rider_dm_send_config();
    config.logical_request_id = Some(request_id);
    let send_res = match admitted_machine {
        Some(machine) => {
            state
                .agent
                .send_direct_bound_to_machine(&target_daemon, machine, payload, config)
                .await
        }
        None => {
            state
                .agent
                .send_direct_with_config(&target_daemon, payload, config)
                .await
        }
    };
    state
        .agent
        .direct_messaging()
        .set_durable_send_logical_id(&request_id, &logical_id);

    match send_res {
        Ok(receipt) => {
            if receipt.path == x0x::dm::DmPath::Loopback {
                let _ = state.rider_wake_tx.send(());
            }
            super::contacts::note_dm_interaction(&state, target_daemon).await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "outcome": "delivered",
                    "from_sub_agent_id": sub_agent_id,
                    "daemon_agent_id": daemon_agent_id,
                    "agent_id": daemon_agent_id,
                    "target_sub_agent_id": target_sub_agent_id,
                    "logical_id": logical_id,
                    "request_id": request_id_hex,
                })),
            )
                .into_response()
        }
        Err(e) => {
            if let Some((status, Json(mut body))) = super::direct::queue_after_ack_timeout(
                &state,
                &e,
                queue_on_failure,
                Some(&logical_id),
                Some(request_id),
                target_daemon,
            )
            .await
            {
                attach_rider_dm_queued_fields(
                    &mut body,
                    can_read_events,
                    &daemon_agent_id,
                    &sub_agent_id,
                    &target_sub_agent_id,
                );
                return (status, Json(body)).into_response();
            }
            match &e {
                x0x::dm::DmError::RecipientRejected { reason } => api_error_with_reason(
                    StatusCode::FORBIDDEN,
                    format!("rider DM delivery rejected: {e}"),
                    reason,
                )
                .into_response(),
                x0x::dm::DmError::RecipientPairingDenied { .. } => api_error_with_reason(
                    StatusCode::FORBIDDEN,
                    format!("rider DM delivery denied: {e}"),
                    "recipient_pairing_denied",
                )
                .into_response(),
                x0x::dm::DmError::RecipientMachineRevoked { .. } => api_error_with_reason(
                    StatusCode::FORBIDDEN,
                    format!("rider DM delivery denied: {e}"),
                    "recipient_machine_revoked",
                )
                .into_response(),
                x0x::dm::DmError::RecipientMachineChanged { .. } => {
                    let (status, code) = super::direct::dm_error_status_code(&e);
                    (
                        status,
                        Json(serde_json::json!({
                            "ok": false,
                            "error": code,
                            "detail": e.to_string(),
                        })),
                    )
                        .into_response()
                }
                x0x::dm::DmError::IdempotencyConflict(detail) => (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "idempotency_conflict",
                        "detail": detail,
                    })),
                )
                    .into_response(),
                x0x::dm::DmError::PayloadTooLarge { .. } => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    Json(super::direct::dm_error_body("payload_too_large", &e)),
                )
                    .into_response(),
                _ => api_error(
                    StatusCode::BAD_GATEWAY,
                    format!("rider DM delivery failed: {e}"),
                )
                .into_response(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    mod issue2471_owner_policy;
    mod issue2534_followups;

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

    /// #2878: through `POST /rider/refresh`, a family with a store ceiling
    /// needs the v3 proof, the proof must cover the requested stores, and a
    /// family without one still refreshes on v2 alone.
    #[tokio::test]
    async fn rider_refresh_requires_a_v3_proof_that_covers_stores() {
        use x0x::share_grant::DataAccess;

        let owner = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner).await.unwrap();
        let sub = x0x::identity::AgentKeypair::generate().unwrap();
        let cert_bytes = x0x::identity::AgentCertificate::issue(&owner, &sub)
            .unwrap()
            .to_storage_bytes()
            .unwrap();
        let delegation = x0x::groups::RiderDelegation {
            cert_b64: BASE64.encode(&cert_bytes),
            payload_b64: String::new(),
            signature: String::new(),
        };
        let daemon_hex = hex::encode(state.agent.agent_id().as_bytes());
        let groups = vec!["g1".to_string()];
        let scopes = vec!["inbox:read".to_string()];
        let grant = |access| RiderStoreGrant {
            group: "g1".to_string(),
            store: "canvas".to_string(),
            access,
        };
        let now = unix_now_secs();
        let issue = |stores: Vec<RiderStoreGrant>| {
            let state = Arc::clone(&state);
            let (sub_hex, groups, scopes, delegation) = (
                hex::encode(sub.agent_id().as_bytes()),
                groups.clone(),
                scopes.clone(),
                delegation.clone(),
            );
            let digest = hex::encode(blake3::hash(&cert_bytes).as_bytes());
            async move {
                state
                    .rider_tokens
                    .lock()
                    .await
                    .issue_with_stores(
                        sub_hex,
                        groups,
                        None,
                        3_600,
                        digest,
                        None,
                        Some(delegation),
                        now,
                        scopes,
                        stores,
                    )
                    .await
                    .unwrap()
            }
        };
        // `requested` goes in the body, `signed` in the v3 proof.
        let refresh = |token: String,
                       rec: RiderTokenRecord,
                       requested: Option<Vec<RiderStoreGrant>>,
                       signed: Option<Vec<RiderStoreGrant>>| {
            let state = Arc::clone(&state);
            let not_after = now + 3_000;
            let seq = rec.refresh_seq + 1;
            let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
                &sub,
                &daemon_hex,
                &groups,
                &scopes,
                rec.family_id,
                rec.token_id,
                seq,
                not_after,
            )
            .unwrap();
            let store_proof = signed.map(|signed| {
                let claims: Vec<x0x::groups::RiderStoreClaim> = signed
                    .iter()
                    .map(|g| x0x::groups::RiderStoreClaim {
                        group: g.group.clone(),
                        store: g.store.clone(),
                        write: g.access == DataAccess::Rw,
                    })
                    .collect();
                let (payload_b64, signature) = x0x_identity::rider::sign_rider_delegation_v3(
                    &sub,
                    &daemon_hex,
                    &groups,
                    &scopes,
                    &claims,
                    rec.family_id,
                    rec.token_id,
                    seq,
                    not_after,
                )
                .unwrap();
                RiderDelegationWire {
                    payload_b64,
                    signature,
                }
            });
            async move {
                let mut headers = axum::http::HeaderMap::new();
                headers.insert(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {token}").parse().unwrap(),
                );
                let response = rider_refresh(
                    State(state),
                    headers,
                    Json(RiderRefreshRequest {
                        groups: None,
                        scopes: None,
                        ttl_secs: None,
                        stores: requested,
                        delegation: RiderDelegationWire {
                            payload_b64,
                            signature,
                        },
                        store_proof,
                    }),
                )
                .await;
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                (status, body)
            }
        };

        let (token, rec) = issue(vec![grant(DataAccess::Ro)]).await;
        let (status, body) = refresh(token.clone(), rec.clone(), None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["reason"], "store_proof_required");

        let ro = vec![grant(DataAccess::Ro)];
        let rw = vec![grant(DataAccess::Rw)];
        let (status, body) = refresh(
            token.clone(),
            rec.clone(),
            Some(rw.clone()),
            Some(ro.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["reason"], "invalid_pop");
        let (status, body) = refresh(
            token.clone(),
            rec.clone(),
            Some(rw.clone()),
            Some(rw.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reason"], "store_widening");

        let (status, body) = refresh(token, rec, None, Some(ro)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["stores"][0]["store"], "canvas");
        assert_eq!(body["stores"][0]["access"], "ro");

        let (token, rec) = issue(Vec::new()).await;
        let (status, body) = refresh(token.clone(), rec.clone(), Some(rw.clone()), Some(rw)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["reason"], "store_widening");
        let (status, body) = refresh(token, rec, None, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["stores"], serde_json::json!([]));
    }

    #[test]
    fn rider_dm_envelope_verifies_cryptographic_provenance_and_rejects_forgeries() {
        let owner = x0x::identity::UserKeypair::generate().unwrap();
        let sender_sub = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_daemon = x0x::identity::AgentKeypair::generate().unwrap();
        let other_daemon = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());
        let sender_daemon_hex = hex::encode(sender_daemon.agent_id().as_bytes());
        let other_daemon_hex = hex::encode(other_daemon.agent_id().as_bytes());
        let target_sub_hex = "aa".repeat(32);

        let cert = x0x::identity::AgentCertificate::issue(&owner, &sender_sub).unwrap();
        let cert_b64 = BASE64.encode(cert.to_storage_bytes().unwrap());
        let now = unix_now_secs();
        let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
            &sender_sub,
            &sender_daemon_hex,
            &["g1".to_string()],
            &["inbox:read".to_string(), "dm:send".to_string()],
            1,
            0,
            0,
            now + 3_600,
        )
        .unwrap();

        let env = RiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: target_sub_hex.clone(),
            body: "hello verified rider".to_string(),
            rider_provenance: x0x::groups::RiderProvenance {
                sub_agent_id: sender_sub_hex.clone(),
                rider_token_id: 4,
                rider_token_hash: "cc".repeat(32),
                scope: format!("dm:{target_sub_hex}"),
                delegation: x0x::groups::RiderDelegation {
                    cert_b64,
                    payload_b64,
                    signature,
                },
            },
            sent_at_ms: None,
        };
        let bytes = serde_json::to_vec(&env).unwrap();

        let make_row = |payload: Vec<u8>, author: Option<String>| StoredRecord {
            id: 42,
            record: x0x::history::HistoryRecord {
                msg_id: [1u8; 32],
                scope: Scope::Dm(sender_daemon_hex.clone()),
                author_agent: author,
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: i64::try_from(now * 1_000).unwrap(),
                seen_at_ms: i64::try_from(now * 1_000).unwrap(),
                direction: x0x::history::Direction::Inbound,
                content_type: "application/json".to_string(),
                payload,
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::VerifiedEnvelope,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            },
        };

        // Authentic v2-delegated rider DM verifies for the addressed rider.
        let valid_row = make_row(bytes.clone(), Some(sender_daemon_hex.clone()));
        let parsed = parse_and_verify_rider_dm_envelope(&valid_row, &target_sub_hex).unwrap();
        assert_eq!(parsed.body, "hello verified rider");

        // Another rider on the same daemon cannot see it.
        assert!(parse_and_verify_rider_dm_envelope(&valid_row, &"bb".repeat(32)).is_none());

        // Plain owner DM is never exposed to riders.
        let owner_dm = make_row(
            b"owner private dm".to_vec(),
            Some(sender_daemon_hex.clone()),
        );
        assert!(parse_and_verify_rider_dm_envelope(&owner_dm, &target_sub_hex).is_none());

        // Forged envelope sent by a different daemon fails delegation verification.
        let spoofed_daemon_row = make_row(bytes.clone(), Some(other_daemon_hex));
        assert!(parse_and_verify_rider_dm_envelope(&spoofed_daemon_row, &target_sub_hex).is_none());

        // Missing author_agent fails closed.
        let missing_author_row = make_row(bytes, None);
        assert!(parse_and_verify_rider_dm_envelope(&missing_author_row, &target_sub_hex).is_none());
    }

    async fn owner_certified_test_state(
        owner_kp: &x0x::identity::UserKeypair,
    ) -> anyhow::Result<(Arc<AppState>, tempfile::TempDir)> {
        owner_certified_test_state_recording(owner_kp, x0x::history::DmRecording::Inherit).await
    }

    async fn owner_certified_test_state_recording(
        owner_kp: &x0x::identity::UserKeypair,
        dm_recording: x0x::history::DmRecording,
    ) -> anyhow::Result<(Arc<AppState>, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path();
        let (pk, sk) = owner_kp.to_bytes();
        let owner_clone = x0x::identity::UserKeypair::from_bytes(&pk, &sk)?;
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate()?)
                .with_user_key(owner_clone)
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_history(x0x::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(data_dir.join("history.db")),
                    dm_recording,
                    ..x0x::history::HistoryConfig::default()
                })
                .build()
                .await?,
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            data_dir, agent,
        )
        .await?;
        Ok((state, dir))
    }

    async fn issue_rider_token_for_test(
        state: &AppState,
        sub_agent_id: &str,
        scopes: &[&str],
    ) -> RiderTokenRecord {
        let now = unix_now_secs();
        let (_tok, record) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_agent_id.to_string(),
                Vec::new(),
                Some("test-rider".to_string()),
                3_600,
                "00".repeat(32),
                None,
                None,
                now,
                scopes.iter().map(|s| (*s).to_string()).collect(),
            )
            .await
            .expect("issue rider token");
        record
    }

    fn rider_actor_from_record(record: &RiderTokenRecord) -> ActorContext {
        ActorContext::Rider {
            sub_agent_id: record.sub_agent_id.clone(),
            token_id: record.token_id,
            token_hash: record.token_hash.clone(),
            groups: record.groups.clone(),
            scopes: record.scopes.clone(),
            stores: Vec::new(),
        }
    }

    fn build_owner_rider_dm_payload(
        cert: &x0x::identity::AgentCertificate,
        owner_user_id: &str,
        daemon_agent_id: &str,
        target_sub_agent_id: &str,
        body_bytes: &[u8],
    ) -> Vec<u8> {
        let cert_b64 = BASE64.encode(cert.to_storage_bytes().expect("cert storage bytes"));
        let mut out = b"x0x-owner-rider-dm-v1\0".to_vec();
        let json = serde_json::json!({
            "v": 1,
            "target_sub_agent_id": target_sub_agent_id,
            "body_b64": BASE64.encode(body_bytes),
            "owner_provenance": {
                "cert_b64": cert_b64,
                "owner_user_id": owner_user_id,
                "daemon_agent_id": daemon_agent_id,
            }
        });
        out.extend_from_slice(&serde_json::to_vec(&json).expect("serialize envelope"));
        out
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_dm_history_row(
        state: &AppState,
        _msg_id_seed: u8,
        scope_agent_hex: &str,
        author_agent: Option<&str>,
        author_machine: Option<&str>,
        direction: x0x::history::Direction,
        seen_at_secs: u64,
        payload: Vec<u8>,
    ) {
        let msg_id = x0x::history::HistoryRecord::compute_msg_id(None, &payload);
        let record = x0x::history::HistoryRecord {
            msg_id,
            scope: Scope::Dm(scope_agent_hex.to_string()),
            author_agent: author_agent.map(str::to_string),
            author_machine: author_machine.map(str::to_string),
            author_pubkey: None,
            sent_at_ms: i64::try_from(seen_at_secs * 1_000).unwrap(),
            seen_at_ms: i64::try_from(seen_at_secs * 1_000).unwrap(),
            direction,
            content_type: "application/octet-stream".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        state
            .agent
            .history()
            .expect("history enabled")
            .record_committed(record)
            .await
            .expect("commit dm history row");
    }

    async fn read_json_response(resp: Response) -> (StatusCode, serde_json::Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read response body");
        let body = serde_json::from_slice(&bytes).expect("parse json response");
        (status, body)
    }

    #[tokio::test]
    async fn owner_rider_dm_loopback_lands_in_inbox_with_row_shape_wake_and_history() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let local_daemon_hex = hex::encode(state.agent.agent_id().as_bytes());
        let sub_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let rider = issue_rider_token_for_test(&state, &sub_hex, &["inbox:read", "dm:read"]).await;

        let mut wake_rx = state.rider_wake_tx.subscribe();
        let req: crate::server::routes::direct::DirectSendRequest =
            serde_json::from_value(serde_json::json!({
                "agent_id": local_daemon_hex,
                "payload": BASE64.encode(b"hello own rider"),
                "target_sub_agent_id": sub_hex,
            }))
            .expect("deserialize DirectSendRequest");

        let resp = crate::server::routes::direct::direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(req),
        )
        .await
        .into_response();
        let (status, send_body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK, "direct_send body: {send_body}");

        let woken = tokio::time::timeout(Duration::from_millis(200), wake_rx.recv()).await;
        assert!(
            woken.is_ok(),
            "loopback owner->rider DM must signal rider_wake_tx"
        );

        // An outbound DM to a different remote daemon must never appear in the local rider inbox.
        let remote_daemon_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let remote_daemon_hex = hex::encode(remote_daemon_kp.agent_id().as_bytes());
        let local_cert = state.agent.identity().agent_certificate().unwrap();
        let remote_outbound_payload = build_owner_rider_dm_payload(
            local_cert,
            &owner_hex,
            &local_daemon_hex,
            &sub_hex,
            b"outbound to remote",
        );
        insert_dm_history_row(
            &state,
            99,
            &remote_daemon_hex,
            Some(&local_daemon_hex),
            None,
            x0x::history::Direction::Outbound,
            unix_now_secs(),
            remote_outbound_payload,
        )
        .await;

        let inbox_resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (inbox_status, inbox_body) = read_json_response(inbox_resp).await;
        assert_eq!(inbox_status, StatusCode::OK, "{inbox_body}");
        let items = inbox_body["items"].as_array().expect("items array");
        assert_eq!(items.len(), 1, "expected only loopback row: {inbox_body}");
        let item = &items[0];
        assert_eq!(item["content_type"], "application/x0x-owner-rider-dm+json");
        assert_eq!(item["body_b64"], BASE64.encode(b"hello own rider"));
        assert!(item["rider_provenance"].is_null(), "{item}");
        assert_eq!(item["owner_provenance"]["owner_user_id"], owner_hex);
        assert_eq!(
            item["owner_provenance"]["daemon_agent_id"],
            local_daemon_hex
        );
        assert_eq!(item["owner_provenance"]["verified_at_ingest"], true);
        assert_eq!(item["addressed_to_me"], true);
        assert_eq!(item["is_self"], false);
        assert_eq!(item["same_owner"], true);

        // Verify GET /history shows the outgoing DM with additive content_type and target_sub_agent_id.
        use tower::ServiceExt as _;
        let app = axum::Router::new()
            .route(
                "/history",
                axum::routing::get(crate::server::routes::history::history_list),
            )
            .layer(axum::extract::Extension(ActorContext::Owner {
                durable: true,
            }))
            .with_state(Arc::clone(&state));
        let hist_req = axum::http::Request::get(format!("/history?scope=dm:{local_daemon_hex}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let hist_resp = app.oneshot(hist_req).await.unwrap();
        let (hist_status, hist_body) = read_json_response(hist_resp).await;
        assert_eq!(hist_status, StatusCode::OK, "{hist_body}");
        let records = hist_body["records"].as_array().expect("records array");
        assert_eq!(records.len(), 1, "{hist_body}");
        assert_eq!(
            records[0]["content_type"],
            "application/x0x-owner-rider-dm+json"
        );
        assert_eq!(records[0]["target_sub_agent_id"], sub_hex);
    }

    #[tokio::test]
    async fn owner_rider_dm_inbound_rejects_other_user_cert_and_ownerless_daemon() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let other_owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let other_owner_hex = hex::encode(other_owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();

        let sender_own = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_own_hex = hex::encode(sender_own.agent_id().as_bytes());
        let own_cert = x0x::identity::AgentCertificate::issue(&owner_kp, &sender_own).unwrap();

        let sender_other = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_other_hex = hex::encode(sender_other.agent_id().as_bytes());
        let other_cert =
            x0x::identity::AgentCertificate::issue(&other_owner_kp, &sender_other).unwrap();

        let sub_hex = "ab".repeat(32);
        let rider = issue_rider_token_for_test(&state, &sub_hex, &["inbox:read", "dm:read"]).await;
        let now = unix_now_secs();

        let own_payload = build_owner_rider_dm_payload(
            &own_cert,
            &owner_hex,
            &sender_own_hex,
            &sub_hex,
            b"from own owner",
        );
        let other_payload = build_owner_rider_dm_payload(
            &other_cert,
            &other_owner_hex,
            &sender_other_hex,
            &sub_hex,
            b"from other user",
        );
        insert_dm_history_row(
            &state,
            1,
            &sender_own_hex,
            Some(&sender_own_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            own_payload.clone(),
        )
        .await;
        insert_dm_history_row(
            &state,
            2,
            &sender_other_hex,
            Some(&sender_other_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            other_payload,
        )
        .await;

        let resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let items = body["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "must reject other user cert: {body}");
        assert_eq!(items[0]["body_b64"], BASE64.encode(b"from own owner"));
        assert_eq!(items[0]["same_owner"], true);

        // Ownerless daemon must fail closed (0 items).
        let (ownerless_state, _dir2) =
            crate::server::routes::named_groups::tests::secure_endpoint_test_state()
                .await
                .unwrap();
        let ownerless_rider =
            issue_rider_token_for_test(&ownerless_state, &sub_hex, &["inbox:read", "dm:read"])
                .await;
        insert_dm_history_row(
            &ownerless_state,
            3,
            &sender_own_hex,
            Some(&sender_own_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            own_payload,
        )
        .await;
        let resp2 = rider_inbox(
            State(Arc::clone(&ownerless_state)),
            axum::extract::Extension(rider_actor_from_record(&ownerless_rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (status2, body2) = read_json_response(resp2).await;
        assert_eq!(status2, StatusCode::OK, "{body2}");
        assert_eq!(body2["items"].as_array().unwrap().len(), 0, "{body2}");
    }

    #[tokio::test]
    async fn owner_rider_dm_owner_mismatch_classifies_with_remedy() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let other_owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let other_owner_hex = hex::encode(other_owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();

        let sender_own = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_own_hex = hex::encode(sender_own.agent_id().as_bytes());
        let own_cert = x0x::identity::AgentCertificate::issue(&owner_kp, &sender_own).unwrap();

        let sender_other = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_other_hex = hex::encode(sender_other.agent_id().as_bytes());
        let other_cert =
            x0x::identity::AgentCertificate::issue(&other_owner_kp, &sender_other).unwrap();

        let sub_hex = "ab".repeat(32);
        let wrong_sub_hex = "cd".repeat(32);
        let rider = issue_rider_token_for_test(&state, &sub_hex, &["inbox:read", "dm:read"]).await;
        let now = unix_now_secs();

        let own_payload = build_owner_rider_dm_payload(
            &own_cert,
            &owner_hex,
            &sender_own_hex,
            &sub_hex,
            b"same owner",
        );
        let other_payload = build_owner_rider_dm_payload(
            &other_cert,
            &other_owner_hex,
            &sender_other_hex,
            &sub_hex,
            b"other owner",
        );
        let wrong_target_payload = build_owner_rider_dm_payload(
            &own_cert,
            &owner_hex,
            &sender_own_hex,
            &wrong_sub_hex,
            b"wrong rider",
        );

        insert_dm_history_row(
            &state,
            10,
            &sender_own_hex,
            Some(&sender_own_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            own_payload.clone(),
        )
        .await;
        insert_dm_history_row(
            &state,
            11,
            &sender_other_hex,
            Some(&sender_other_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            other_payload.clone(),
        )
        .await;
        insert_dm_history_row(
            &state,
            12,
            &sender_own_hex,
            Some(&sender_own_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            wrong_target_payload.clone(),
        )
        .await;

        let store = state.agent.history().unwrap().store();
        let own_rows = store
            .query(&x0x::history::HistoryQuery {
                scope: Some(Scope::Dm(sender_own_hex.clone())),
                ..Default::default()
            })
            .unwrap();
        let other_rows = store
            .query(&x0x::history::HistoryQuery {
                scope: Some(Scope::Dm(sender_other_hex.clone())),
                ..Default::default()
            })
            .unwrap();

        let same_owner_row = own_rows
            .iter()
            .find(|r| r.record.payload == own_payload)
            .expect("same owner row");
        assert_eq!(
            rider_dm_hide_reason_for_row(&state, &rider, same_owner_row).await,
            None
        );

        let wrong_target_row = own_rows
            .iter()
            .find(|r| r.record.payload == wrong_target_payload)
            .expect("wrong target row");
        assert_eq!(
            rider_dm_hide_reason_for_row(&state, &rider, wrong_target_row).await,
            Some(RiderDmHideReason::InvalidEnvelopeOrProvenance)
        );
        assert_eq!(
            RiderDmHideReason::InvalidEnvelopeOrProvenance.remedy(),
            None
        );

        let mismatch_row = other_rows
            .iter()
            .find(|r| r.record.payload == other_payload)
            .expect("mismatch row");
        let reason = rider_dm_hide_reason_for_row(&state, &rider, mismatch_row).await;
        assert_eq!(reason, Some(RiderDmHideReason::OwnerRiderOwnerMismatch));
        let reason = reason.unwrap();
        assert_eq!(reason.code(), "owner_rider_owner_mismatch");
        let remedy = reason
            .remedy()
            .expect("OwnerRiderOwnerMismatch must emit a remedy");
        assert!(
            remedy
                .contains("x0x harness dm --as <label> <daemon_agent_id> <sub_agent_id> <message>"),
            "{remedy}"
        );

        let resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let items = body["items"].as_array().expect("items");
        assert_eq!(items.len(), 1, "{body}");
        assert_eq!(items[0]["body_b64"], BASE64.encode(b"same owner"));
    }

    #[tokio::test]
    async fn owner_rider_dm_rejects_expired_cert_at_seen_at() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();

        let sender_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_hex = hex::encode(sender_kp.agent_id().as_bytes());
        let now = unix_now_secs();
        let expired_cert = x0x::identity::AgentCertificate::issue_with_expiry(
            &owner_kp,
            &sender_kp,
            Some(now - 3_600),
        )
        .unwrap();
        assert!(expired_cert.verify().is_ok());
        assert!(expired_cert.is_expired(now));

        let fresh_cert =
            x0x::identity::AgentCertificate::issue_with_expiry(&owner_kp, &sender_kp, None)
                .unwrap();

        let sub_hex = "cd".repeat(32);
        let rider = issue_rider_token_for_test(&state, &sub_hex, &["inbox:read", "dm:read"]).await;

        let expired_payload = build_owner_rider_dm_payload(
            &expired_cert,
            &owner_hex,
            &sender_hex,
            &sub_hex,
            b"expired cert message",
        );
        let fresh_payload = build_owner_rider_dm_payload(
            &fresh_cert,
            &owner_hex,
            &sender_hex,
            &sub_hex,
            b"fresh cert message",
        );
        insert_dm_history_row(
            &state,
            10,
            &sender_hex,
            Some(&sender_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            expired_payload,
        )
        .await;
        insert_dm_history_row(
            &state,
            11,
            &sender_hex,
            Some(&sender_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            fresh_payload,
        )
        .await;

        let resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "expired cert must be rejected: {body}");
        assert_eq!(items[0]["body_b64"], BASE64.encode(b"fresh cert message"));
    }

    #[tokio::test]
    async fn owner_rider_dm_rejects_revoked_sender_and_revoked_rider() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();

        let sender_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_hex = hex::encode(sender_kp.agent_id().as_bytes());
        let sender_cert = x0x::identity::AgentCertificate::issue(&owner_kp, &sender_kp).unwrap();
        let sub_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let rider = issue_rider_token_for_test(&state, &sub_hex, &["inbox:read", "dm:read"]).await;
        let now = unix_now_secs();

        let payload = build_owner_rider_dm_payload(
            &sender_cert,
            &owner_hex,
            &sender_hex,
            &sub_hex,
            b"from revoked sender",
        );
        insert_dm_history_row(
            &state,
            20,
            &sender_hex,
            Some(&sender_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            payload,
        )
        .await;

        let resp_before = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (status_before, body_before) = read_json_response(resp_before).await;
        assert_eq!(status_before, StatusCode::OK, "{body_before}");
        assert_eq!(
            body_before["items"].as_array().unwrap().len(),
            1,
            "unrevoked sender row must be visible before revocation: {body_before}"
        );

        // Revoke sender agent.
        let sender_rev = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(sender_kp.agent_id()),
            sender_kp.public_key(),
            sender_kp.secret_key(),
            now,
            None,
        )
        .unwrap();
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(sender_rev, None)
            .unwrap();

        let resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["items"].as_array().unwrap().len(), 0, "{body}");

        // Revoke target rider.
        let rider_rev = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(sub_kp.agent_id()),
            sub_kp.public_key(),
            sub_kp.secret_key(),
            now,
            None,
        )
        .unwrap();
        state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(rider_rev, None)
            .unwrap();

        let resp_revoked = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        assert_eq!(resp_revoked.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn owner_rider_dm_requires_dm_read_scope() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();

        let sender_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_hex = hex::encode(sender_kp.agent_id().as_bytes());
        let cert = x0x::identity::AgentCertificate::issue(&owner_kp, &sender_kp).unwrap();
        let now = unix_now_secs();

        let sub_no_dm = "11".repeat(32);
        let sub_with_dm = "22".repeat(32);
        let rider_no_dm = issue_rider_token_for_test(&state, &sub_no_dm, &["inbox:read"]).await;
        let rider_with_dm =
            issue_rider_token_for_test(&state, &sub_with_dm, &["inbox:read", "dm:read"]).await;

        let p1 =
            build_owner_rider_dm_payload(&cert, &owner_hex, &sender_hex, &sub_no_dm, b"secret");
        let p2 =
            build_owner_rider_dm_payload(&cert, &owner_hex, &sender_hex, &sub_with_dm, b"visible");
        insert_dm_history_row(
            &state,
            30,
            &sender_hex,
            Some(&sender_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            p1,
        )
        .await;
        insert_dm_history_row(
            &state,
            31,
            &sender_hex,
            Some(&sender_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            p2,
        )
        .await;

        let resp_no = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider_no_dm)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (_, body_no) = read_json_response(resp_no).await;
        assert_eq!(body_no["items"].as_array().unwrap().len(), 0, "{body_no}");

        let resp_yes = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider_with_dm)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (_, body_yes) = read_json_response(resp_yes).await;
        assert_eq!(body_yes["items"].as_array().unwrap().len(), 1, "{body_yes}");
    }

    #[tokio::test]
    async fn owner_rider_dm_ack_and_latest_id_include_owner_rows() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();

        let sender_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_hex = hex::encode(sender_kp.agent_id().as_bytes());
        let cert = x0x::identity::AgentCertificate::issue(&owner_kp, &sender_kp).unwrap();
        let now = unix_now_secs();
        let sub_hex = "33".repeat(32);
        let rider = issue_rider_token_for_test(&state, &sub_hex, &["inbox:read", "dm:read"]).await;

        for (seed, msg) in [(40u8, b"m1".as_slice()), (41u8, b"m2".as_slice())] {
            let p = build_owner_rider_dm_payload(&cert, &owner_hex, &sender_hex, &sub_hex, msg);
            insert_dm_history_row(
                &state,
                seed,
                &sender_hex,
                Some(&sender_hex),
                None,
                x0x::history::Direction::Inbound,
                now,
                p,
            )
            .await;
        }

        let inbox_resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (_, inbox_body) = read_json_response(inbox_resp).await;
        let items = inbox_body["items"].as_array().unwrap();
        assert_eq!(items.len(), 2, "{inbox_body}");
        let second_id = items[1]["id"].as_u64().unwrap();

        let ack_resp = rider_inbox_ack(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Json(RiderAckRequest {
                up_to_id: Some(u64::MAX),
                msg_ids: Vec::new(),
            }),
        )
        .await;
        let (ack_status, ack_body) = read_json_response(ack_resp).await;
        assert_eq!(ack_status, StatusCode::OK, "{ack_body}");
        assert_eq!(ack_body["cursor"].as_u64(), Some(second_id), "{ack_body}");

        let p3 = build_owner_rider_dm_payload(&cert, &owner_hex, &sender_hex, &sub_hex, b"m3");
        insert_dm_history_row(
            &state,
            42,
            &sender_hex,
            Some(&sender_hex),
            None,
            x0x::history::Direction::Inbound,
            now,
            p3,
        )
        .await;
        let inbox_resp2 = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Query(RiderInboxParams {
                after_id: None,
                limit: None,
                scope: None,
                include_acked: None,
            }),
        )
        .await;
        let (_, inbox_body2) = read_json_response(inbox_resp2).await;
        let third_msg_id = inbox_body2["items"][0]["msg_id"]
            .as_str()
            .unwrap()
            .to_string();

        let ack_resp2 = rider_inbox_ack(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&rider)),
            Json(RiderAckRequest {
                up_to_id: None,
                msg_ids: vec![third_msg_id],
            }),
        )
        .await;
        let (_, ack_body2) = read_json_response(ack_resp2).await;
        assert_eq!(ack_body2["acked_msg_ids"], 1, "{ack_body2}");
    }

    #[tokio::test]
    async fn owner_rider_dm_plain_send_with_prefix_or_content_type_rejected() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let local_daemon_hex = hex::encode(state.agent.agent_id().as_bytes());

        for payload in [
            b"x0x-owner-rider-dm-v1\0{\"v\":1}".to_vec(),
            br#"{"content_type":"application/x0x-owner-rider-dm+json","body":"spoof"}"#.to_vec(),
        ] {
            let req: crate::server::routes::direct::DirectSendRequest =
                serde_json::from_value(serde_json::json!({
                    "agent_id": local_daemon_hex,
                    "payload": BASE64.encode(&payload),
                }))
                .unwrap();
            let resp = crate::server::routes::direct::direct_send(
                State(Arc::clone(&state)),
                axum::extract::Extension(ActorContext::Owner { durable: true }),
                Json(req),
            )
            .await
            .into_response();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn owner_rider_dm_remote_target_lacking_capability_bit_returns_409() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let sub_hex = "44".repeat(32);

        let old_peer = x0x::identity::AgentKeypair::generate().unwrap().agent_id();
        let kem = x0x::groups::kem_envelope::AgentKemKeypair::generate().unwrap();
        let mut caps = x0x::dm::DmCapabilities::v2_durable_gossip_ready(kem.public_bytes);
        caps.application_registry = x0x::dm::CapabilityRegistry {
            version: 1,
            bits: x0x::dm::CapabilityRegistry::current().bits & !(1u64 << 28),
        };
        assert!(state.agent.capability_store().insert(
            old_peer,
            x0x::identity::MachineId([7; 32]),
            caps,
            x0x::dm_capability::now_unix_ms(),
        ));

        let req_old: crate::server::routes::direct::DirectSendRequest =
            serde_json::from_value(serde_json::json!({
                "agent_id": hex::encode(old_peer.as_bytes()),
                "payload": BASE64.encode(b"hi old daemon"),
                "target_sub_agent_id": sub_hex,
            }))
            .unwrap();
        let resp_old = crate::server::routes::direct::direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(req_old),
        )
        .await
        .into_response();
        let (status_old, body_old) = read_json_response(resp_old).await;
        assert_eq!(status_old, StatusCode::CONFLICT, "{body_old}");
        assert_eq!(
            body_old["error"], "recipient_upgrade_required",
            "{body_old}"
        );
        assert!(
            body_old["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("owner_rider_dm_v1"),
            "{body_old}"
        );

        let unknown_peer = x0x::identity::AgentKeypair::generate().unwrap().agent_id();
        let req_unk: crate::server::routes::direct::DirectSendRequest =
            serde_json::from_value(serde_json::json!({
                "agent_id": hex::encode(unknown_peer.as_bytes()),
                "payload": BASE64.encode(b"hi unknown daemon"),
                "target_sub_agent_id": sub_hex,
            }))
            .unwrap();
        let resp_unk = crate::server::routes::direct::direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(req_unk),
        )
        .await
        .into_response();
        let (status_unk, body_unk) = read_json_response(resp_unk).await;
        // #2725: an unknown (not yet advertised) capability is held as the
        // retryable RecipientCapabilityPending and, with the durable outbox,
        // queued instead of failing: the DM is kept until the advert arrives.
        assert_eq!(status_unk, StatusCode::ACCEPTED, "{body_unk}");
        assert_eq!(body_unk["ok"], true, "{body_unk}");
        assert_eq!(body_unk["outcome"], "queued", "{body_unk}");
        assert_eq!(
            body_unk["queued_after"], "recipient_capability_pending",
            "{body_unk}"
        );
    }

    #[tokio::test]
    async fn owner_rider_dm_queued_send_wraps_envelope_in_outbox() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let remote_peer = x0x::identity::AgentKeypair::generate().unwrap().agent_id();
        let sub_hex = "55".repeat(32);
        let now_ms = x0x::dm::now_unix_ms();

        let req: crate::server::routes::direct::DirectSendRequest =
            serde_json::from_value(serde_json::json!({
                "agent_id": hex::encode(remote_peer.as_bytes()),
                "payload": BASE64.encode(b"queued to rider"),
                "logical_id": "owner-rider-queued-1",
                "deliver_until_ms": now_ms + 60_000,
                "target_sub_agent_id": sub_hex,
            }))
            .unwrap();
        let resp = crate::server::routes::direct::direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(req),
        )
        .await
        .into_response();
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");

        let queued = state.direct_send_outbox.snapshot().await;
        assert_eq!(queued.len(), 1);
        assert!(
            queued[0].payload.starts_with(b"x0x-owner-rider-dm-v1\0"),
            "outbox payload must carry the owner-rider envelope"
        );
        let (decoded_owner_env, _) =
            x0x::dm::decode_owner_rider_dm_envelope(&queued[0].payload).unwrap();
        assert!(
            decoded_owner_env.sent_at_ms.is_some_and(|ms| ms >= now_ms),
            "queued owner-rider DM must stamp sent_at_ms"
        );

        tokio::time::sleep(Duration::from_millis(5)).await;
        let retry_req: crate::server::routes::direct::DirectSendRequest =
            serde_json::from_value(serde_json::json!({
                "agent_id": hex::encode(remote_peer.as_bytes()),
                "payload": BASE64.encode(b"queued to rider"),
                "logical_id": "owner-rider-queued-1",
                "deliver_until_ms": now_ms + 60_000,
                "target_sub_agent_id": sub_hex,
            }))
            .unwrap();
        let retry_resp = crate::server::routes::direct::direct_send(
            State(Arc::clone(&state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(retry_req),
        )
        .await
        .into_response();
        let (retry_status, retry_body) = read_json_response(retry_resp).await;
        assert_eq!(retry_status, StatusCode::ACCEPTED, "{retry_body}");
        let queued_after_retry = state.direct_send_outbox.snapshot().await;
        assert_eq!(queued_after_retry.len(), 1);
        assert_eq!(queued_after_retry[0].payload, queued[0].payload);
    }

    async fn send_owner_rider_dm(
        state: &Arc<AppState>,
        recipient: &str,
        sub_hex: &str,
        body: &[u8],
        logical_id: &str,
        deliver_until_ms: Option<u64>,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = serde_json::json!({
            "agent_id": recipient,
            "payload": BASE64.encode(body),
            "logical_id": logical_id,
            "target_sub_agent_id": sub_hex,
        });
        if let Some(until) = deliver_until_ms {
            req["deliver_until_ms"] = serde_json::json!(until);
        }
        let resp = crate::server::routes::direct::direct_send(
            State(Arc::clone(state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(serde_json::from_value(req).unwrap()),
        )
        .await
        .into_response();
        read_json_response(resp).await
    }

    #[tokio::test]
    async fn owner_rider_dm_logical_id_reuse_replays_same_body_and_refuses_another() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let sub_hex = "55".repeat(32);
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let remote = x0x::identity::AgentKeypair::generate().unwrap().agent_id();
        let remote_hex = hex::encode(remote.as_bytes());
        let until = Some(x0x::dm::now_unix_ms() + 60_000);

        for (recipient, deadline, accepted) in [
            (&local_hex, None, StatusCode::OK),
            (&remote_hex, until, StatusCode::ACCEPTED),
        ] {
            for _ in 0..2 {
                let (status, body) =
                    send_owner_rider_dm(&state, recipient, &sub_hex, b"first", "reuse-1", deadline)
                        .await;
                assert_eq!(status, accepted, "{body}");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let (status, body) =
                send_owner_rider_dm(&state, recipient, &sub_hex, b"other", "reuse-1", deadline)
                    .await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["error"], "idempotency_conflict", "{body}");
        }
        assert_eq!(state.direct_send_outbox.snapshot().await.len(), 1);
    }

    #[tokio::test]
    async fn owner_rider_dm_replay_without_dm_history_repeats_the_same_bytes() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) =
            owner_certified_test_state_recording(&owner_kp, x0x::history::DmRecording::Ephemeral)
                .await
                .unwrap();
        let remote = x0x::identity::AgentKeypair::generate().unwrap().agent_id();
        let remote_hex = hex::encode(remote.as_bytes());
        let request_id = x0x::dm::DmLogicalId::parse("ephemeral-1")
            .unwrap()
            .request_id(state.agent.agent_id(), remote);
        let until = Some(x0x::dm::now_unix_ms() + 60_000);

        let mut sent = Vec::new();
        for _ in 0..2 {
            let (status, body) = send_owner_rider_dm(
                &state,
                &remote_hex,
                &"55".repeat(32),
                b"hello",
                "ephemeral-1",
                until,
            )
            .await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            let held = state
                .direct_send_outbox
                .held_obligation(&remote, &request_id)
                .await
                .unwrap();
            sent.push(held.payload);
            state.direct_send_outbox.cancel(&remote, &request_id).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(sent[0], sent[1]);
    }

    #[test]
    fn rider_dm_send_config_prefers_gossip_over_raw_quic_without_changing_shared_default() {
        let config = rider_dm_send_config();
        let shared = direct_message_send_config();
        assert!(!config.prefer_raw_quic_if_connected);
        assert!(!config.dial_for_raw_quic);
        assert!(config.require_durable_app_ack);
        assert!(config.require_gossip_ack);
        assert_eq!(config.timeout_per_attempt, shared.timeout_per_attempt);
        assert_eq!(
            config.raw_quic_receive_ack_timeout,
            shared.raw_quic_receive_ack_timeout
        );
        assert!(shared.prefer_raw_quic_if_connected);
        assert!(shared.dial_for_raw_quic);
        assert!(!shared.require_durable_app_ack);
    }

    #[tokio::test]
    async fn rider_inbox_held_unread_dm_does_not_starve_newer_unread_rows() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let owner_hex = hex::encode(owner_kp.user_id().as_bytes());
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let local_daemon_hex = hex::encode(state.agent.agent_id().as_bytes());
        let local_cert = state.agent.identity().agent_certificate().unwrap().clone();
        let sub_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let group_id = "g-hold-test";
        let now_secs = unix_now_secs();
        let (_tok, record) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                vec![group_id.to_string()],
                Some("hold-test-rider".to_string()),
                3_600,
                "00".repeat(32),
                None,
                None,
                now_secs,
                vec!["inbox:read".to_string(), "dm:read".to_string()],
            )
            .await
            .expect("issue rider token");
        let actor = rider_actor_from_record(&record);

        let dm_payload = build_owner_rider_dm_payload(
            &local_cert,
            &owner_hex,
            &local_daemon_hex,
            &sub_hex,
            b"held stale dm",
        );
        let mut dm_rec = x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &dm_payload),
            scope: Scope::Dm(local_daemon_hex.clone()),
            author_agent: Some(local_daemon_hex.clone()),
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: i64::try_from(now_secs * 1_000).unwrap(),
            seen_at_ms: i64::try_from(now_secs * 1_000).unwrap(),
            direction: x0x::history::Direction::Inbound,
            content_type: x0x::dm::OWNER_RIDER_DM_CONTENT_TYPE.to_string(),
            payload: dm_payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        dm_rec.msg_id = x0x::history::HistoryRecord::compute_msg_id(None, &dm_rec.payload);
        let history = state.agent.history().expect("history enabled");
        history.record_committed(dm_rec.clone()).await.unwrap();
        let old_dm_row = history
            .store()
            .get_by_msg_id(dm_rec.msg_id)
            .unwrap()
            .unwrap()
            .id;
        let old_dm_row_u64 = row_id_u64(old_dm_row);
        state
            .rider_inbox
            .hold_unread(&sub_hex, old_dm_row_u64, x0x::dm::now_unix_ms())
            .unwrap();

        let mut last_acked_group_row = 0u64;
        for idx in 0..10 {
            let body = format!("acked group msg {idx}").into_bytes();
            let rec = x0x::history::HistoryRecord {
                msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &body),
                scope: Scope::Group(group_id.to_string()),
                author_agent: Some(local_daemon_hex.clone()),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: i64::try_from(now_secs * 1_000).unwrap(),
                seen_at_ms: i64::try_from(now_secs * 1_000).unwrap(),
                direction: x0x::history::Direction::Inbound,
                content_type: "text/plain".to_string(),
                payload: body,
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::LocalAppDecrypt,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            };
            history.record_committed(rec.clone()).await.unwrap();
            last_acked_group_row = row_id_u64(
                history
                    .store()
                    .get_by_msg_id(rec.msg_id)
                    .unwrap()
                    .unwrap()
                    .id,
            );
        }
        state
            .rider_inbox
            .ack_up_to(&sub_hex, last_acked_group_row, x0x::dm::now_unix_ms())
            .unwrap();

        for idx in 0..2 {
            let body = format!("fresh unread group {idx}").into_bytes();
            let rec = x0x::history::HistoryRecord {
                msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &body),
                scope: Scope::Group(group_id.to_string()),
                author_agent: Some(local_daemon_hex.clone()),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: i64::try_from(now_secs * 1_000).unwrap(),
                seen_at_ms: i64::try_from(now_secs * 1_000).unwrap(),
                direction: x0x::history::Direction::Inbound,
                content_type: "text/plain".to_string(),
                payload: body,
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::LocalAppDecrypt,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            };
            history.record_committed(rec).await.unwrap();
        }

        let resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor.clone()),
            axum::extract::Query(RiderInboxParams {
                scope: None,
                after_id: None,
                limit: Some(5),
                include_acked: None,
            }),
        )
        .await;
        let (status, body) = read_json_response(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 3, "{body}");
        assert_eq!(items[0]["id"].as_i64(), Some(old_dm_row));
        assert_eq!(items[0]["acked"].as_bool(), Some(false));
        crate::cli::commands::mcp_events::assert_row_conforms(&items[0], "x0x.owner_dm");
        crate::cli::commands::mcp_events::assert_row_conforms(&items[1], "x0x.group_message");
        let bodies: Vec<String> = items
            .iter()
            .map(|it| {
                String::from_utf8(BASE64.decode(it["body_b64"].as_str().unwrap()).unwrap()).unwrap()
            })
            .collect();
        assert_eq!(
            bodies,
            vec![
                "held stale dm".to_string(),
                "fresh unread group 0".to_string(),
                "fresh unread group 1".to_string(),
            ]
        );

        let group_resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor.clone()),
            axum::extract::Query(RiderInboxParams {
                scope: Some(format!("group:{group_id}")),
                after_id: None,
                limit: Some(5),
                include_acked: None,
            }),
        )
        .await;
        let (group_status, group_body) = read_json_response(group_resp).await;
        assert_eq!(group_status, StatusCode::OK, "{group_body}");
        assert_eq!(group_body["items"].as_array().unwrap().len(), 2);

        let after_resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor.clone()),
            axum::extract::Query(RiderInboxParams {
                scope: None,
                after_id: Some(old_dm_row_u64),
                limit: Some(5),
                include_acked: None,
            }),
        )
        .await;
        let (after_status, after_body) = read_json_response(after_resp).await;
        assert_eq!(after_status, StatusCode::OK, "{after_body}");
        assert_eq!(after_body["items"].as_array().unwrap().len(), 2);

        let ack_resp = rider_inbox_ack(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor.clone()),
            Json(RiderAckRequest {
                up_to_id: Some(old_dm_row_u64),
                msg_ids: Vec::new(),
            }),
        )
        .await;
        assert_eq!(ack_resp.status(), StatusCode::OK);

        let final_resp = rider_inbox(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor),
            axum::extract::Query(RiderInboxParams {
                scope: None,
                after_id: None,
                limit: Some(5),
                include_acked: None,
            }),
        )
        .await;
        let (final_status, final_body) = read_json_response(final_resp).await;
        assert_eq!(final_status, StatusCode::OK, "{final_body}");
        assert_eq!(final_body["items"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn rider_and_owner_rider_dm_envelopes_preserve_two_way_v065_wire_compatibility() {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        struct LegacyRiderDmEnvelope {
            version: u8,
            content_type: String,
            target_sub_agent_id: String,
            body: String,
            rider_provenance: x0x::groups::RiderProvenance,
        }

        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        struct LegacyOwnerRiderDmEnvelope {
            v: u8,
            target_sub_agent_id: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            body_b64: Option<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            body: Option<String>,
            owner_provenance: x0x::dm::OwnerRiderDmProvenance,
        }

        let owner = x0x::identity::UserKeypair::generate().unwrap();
        let sender_sub = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_daemon = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());
        let sender_daemon_hex = hex::encode(sender_daemon.agent_id().as_bytes());
        let owner_hex = hex::encode(owner.user_id().as_bytes());
        let target_sub_hex = "ab".repeat(32);
        let now = unix_now_secs();

        let sub_cert = x0x::identity::AgentCertificate::issue(&owner, &sender_sub).unwrap();
        let daemon_cert = x0x::identity::AgentCertificate::issue(&owner, &sender_daemon).unwrap();
        let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
            &sender_sub,
            &sender_daemon_hex,
            &[],
            &["inbox:read".to_string(), "dm:send".to_string()],
            1,
            0,
            0,
            now + 3_600,
        )
        .unwrap();
        let provenance = x0x::groups::RiderProvenance {
            sub_agent_id: sender_sub_hex,
            rider_token_id: 1,
            rider_token_hash: "dd".repeat(32),
            scope: format!("dm:{target_sub_hex}"),
            delegation: x0x::groups::RiderDelegation {
                cert_b64: BASE64.encode(sub_cert.to_storage_bytes().unwrap()),
                payload_b64,
                signature,
            },
        };
        let owner_prov = x0x::dm::OwnerRiderDmProvenance {
            cert_b64: BASE64.encode(daemon_cert.to_storage_bytes().unwrap()),
            owner_user_id: owner_hex.clone(),
            daemon_agent_id: sender_daemon_hex.clone(),
        };

        let legacy_rider = LegacyRiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: target_sub_hex.clone(),
            body: "from-v065-rider".to_string(),
            rider_provenance: provenance.clone(),
        };
        let legacy_rider_bytes = serde_json::to_vec(&legacy_rider).unwrap();
        let decoded_rider: RiderDmEnvelope = serde_json::from_slice(&legacy_rider_bytes).unwrap();
        assert_eq!(decoded_rider.sent_at_ms, None);
        assert_eq!(decoded_rider.body, "from-v065-rider");
        assert_eq!(
            x0x::dm::effective_dm_history_sent_at_ms(&legacy_rider_bytes, false, 1_500, 2_000),
            1_500
        );

        let legacy_owner = LegacyOwnerRiderDmEnvelope {
            v: x0x::dm::OWNER_RIDER_DM_VERSION,
            target_sub_agent_id: target_sub_hex.clone(),
            body_b64: Some(BASE64.encode(b"from-v065-owner")),
            body: None,
            owner_provenance: owner_prov.clone(),
        };
        let mut legacy_owner_bytes = x0x::dm::OWNER_RIDER_DM_PREFIX.to_vec();
        legacy_owner_bytes.extend_from_slice(&serde_json::to_vec(&legacy_owner).unwrap());
        let (decoded_owner, _) =
            x0x::dm::decode_owner_rider_dm_envelope(&legacy_owner_bytes).unwrap();
        assert_eq!(decoded_owner.sent_at_ms, None);
        assert!(x0x::dm::verify_owner_rider_dm_envelope_classified(
            &legacy_owner_bytes,
            &target_sub_hex,
            &sender_daemon_hex,
            &owner_hex,
            now,
        )
        .is_ok());

        let new_rider = RiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: target_sub_hex.clone(),
            body: "from-v067-rider".to_string(),
            rider_provenance: provenance.clone(),
            sent_at_ms: Some(1_700_000_123_456),
        };
        let new_rider_bytes = serde_json::to_vec(&new_rider).unwrap();
        let old_rx_rider: LegacyRiderDmEnvelope = serde_json::from_slice(&new_rider_bytes).unwrap();
        assert_eq!(old_rx_rider.body, "from-v067-rider");
        assert_eq!(old_rx_rider.target_sub_agent_id, target_sub_hex);

        let none_rider = RiderDmEnvelope {
            sent_at_ms: None,
            ..new_rider.clone()
        };
        let none_json = serde_json::to_string(&none_rider).unwrap();
        assert!(
            !none_json.contains("sent_at_ms"),
            "sent_at_ms: None must be omitted from JSON: {none_json}"
        );

        let new_owner = x0x::dm::OwnerRiderDmEnvelope {
            v: x0x::dm::OWNER_RIDER_DM_VERSION,
            target_sub_agent_id: target_sub_hex.clone(),
            body_b64: Some(BASE64.encode(b"from-v067-owner")),
            body: None,
            owner_provenance: owner_prov,
            sent_at_ms: Some(1_700_000_654_321),
        };
        let new_owner_bytes = x0x::dm::encode_owner_rider_dm_envelope(&new_owner).unwrap();
        let old_rx_owner: LegacyOwnerRiderDmEnvelope = serde_json::from_slice(
            new_owner_bytes
                .strip_prefix(x0x::dm::OWNER_RIDER_DM_PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(old_rx_owner.target_sub_agent_id, target_sub_hex);

        let seen_ms: i64 = 1_700_001_000_000;
        let outer_ms: i64 = 1_700_000_999_000;
        assert_eq!(
            x0x::dm::effective_dm_history_sent_at_ms(&new_rider_bytes, false, outer_ms, seen_ms),
            1_700_000_123_456
        );
        let whitespace_led = [b" \n\t\r".as_slice(), &new_rider_bytes].concat();
        assert_eq!(
            x0x::dm::effective_dm_history_sent_at_ms(&whitespace_led, false, outer_ms, seen_ms),
            1_700_000_123_456
        );
        let future_bytes = serde_json::to_vec(&RiderDmEnvelope {
            sent_at_ms: Some(u64::try_from(seen_ms).unwrap() + 3_600_000),
            ..new_rider.clone()
        })
        .unwrap();
        assert_eq!(
            x0x::dm::effective_dm_history_sent_at_ms(&future_bytes, false, outer_ms, seen_ms),
            seen_ms,
            "future-skewed sent_at_ms must clamp to local seen_at_ms"
        );
        let zero_bytes = serde_json::to_vec(&RiderDmEnvelope {
            sent_at_ms: Some(0),
            ..new_rider.clone()
        })
        .unwrap();
        assert_eq!(
            x0x::dm::effective_dm_history_sent_at_ms(&zero_bytes, false, outer_ms, seen_ms),
            outer_ms,
            "sent_at_ms == 0 must be ignored"
        );
        let overflow_bytes = serde_json::to_vec(&RiderDmEnvelope {
            sent_at_ms: Some(u64::MAX),
            ..new_rider
        })
        .unwrap();
        assert_eq!(
            x0x::dm::effective_dm_history_sent_at_ms(&overflow_bytes, false, outer_ms, seen_ms),
            outer_ms,
            "overflow sent_at_ms > i64::MAX must be ignored"
        );
        let mut malformed_val: serde_json::Value =
            serde_json::from_slice(&new_rider_bytes).unwrap();
        malformed_val["sent_at_ms"] = serde_json::json!(-42);
        let neg_bytes = serde_json::to_vec(&malformed_val).unwrap();
        let neg_decoded: RiderDmEnvelope = serde_json::from_slice(&neg_bytes).unwrap();
        assert_eq!(neg_decoded.sent_at_ms, None);
        assert_eq!(
            x0x::dm::effective_dm_history_sent_at_ms(&neg_bytes, false, outer_ms, seen_ms),
            outer_ms
        );
    }

    #[tokio::test]
    async fn serialize_inbox_row_exposes_verified_rider_sender_owner_and_separates_self_reported_name(
    ) {
        let local_owner = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&local_owner).await.unwrap();

        let foreign_owner = x0x::identity::UserKeypair::generate().unwrap();
        let foreign_owner_id = foreign_owner.user_id();
        let foreign_owner_hex = hex::encode(foreign_owner_id.as_bytes());
        let sender_sub = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_daemon = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_sub_hex = hex::encode(sender_sub.agent_id().as_bytes());
        let sender_daemon_hex = hex::encode(sender_daemon.agent_id().as_bytes());
        let target_sub_hex = "dd".repeat(32);

        let now = unix_now_secs();
        let cert = x0x::identity::AgentCertificate::issue(&foreign_owner, &sender_sub).unwrap();
        let cert_b64 = BASE64.encode(cert.to_storage_bytes().unwrap());
        let (payload_b64, signature) = x0x::groups::sign_rider_delegation_v2(
            &sender_sub,
            &sender_daemon_hex,
            &["g1".to_string()],
            &["inbox:read".to_string(), "dm:send".to_string()],
            1,
            0,
            0,
            now + 3_600,
        )
        .unwrap();

        let env = RiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: target_sub_hex.clone(),
            body: "hello from verified foreign rider".to_string(),
            rider_provenance: x0x::groups::RiderProvenance {
                sub_agent_id: sender_sub_hex.clone(),
                rider_token_id: 7,
                rider_token_hash: "ee".repeat(32),
                scope: format!("dm:{target_sub_hex}"),
                delegation: x0x::groups::RiderDelegation {
                    cert_b64,
                    payload_b64,
                    signature,
                },
            },
            sent_at_ms: None,
        };
        let payload = serde_json::to_vec(&env).unwrap();
        let row = StoredRecord {
            id: 55,
            record: x0x::history::HistoryRecord {
                msg_id: [9u8; 32],
                scope: Scope::Dm(sender_daemon_hex.clone()),
                author_agent: Some(sender_daemon_hex.clone()),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: i64::try_from(now * 1_000).unwrap(),
                seen_at_ms: i64::try_from(now * 1_000).unwrap(),
                direction: x0x::history::Direction::Inbound,
                content_type: "application/json".to_string(),
                payload,
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::VerifiedEnvelope,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            },
        };

        let acked = HashSet::new();
        let mut card = x0x::groups::card::AgentCard::new(
            "Peer Chosen".to_string(),
            &sender_daemon.agent_id(),
            &"44".repeat(32),
        );
        card.sign(&sender_daemon).unwrap();
        let import_card = || {
            let state = Arc::clone(&state);
            let request =
                serde_json::from_value(serde_json::json!({ "card": card.to_link() })).unwrap();
            async move {
                let response = crate::server::routes::identity::import_agent_card(
                    State(state),
                    None,
                    Json(request),
                )
                .await
                .into_response();
                let (status, body) = read_json_response(response).await;
                assert_eq!(status, StatusCode::OK, "{body}");
            }
        };
        import_card().await;
        assert_eq!(
            state
                .contacts
                .read()
                .await
                .get(&sender_daemon.agent_id())
                .unwrap()
                .label
                .as_deref(),
            Some("Peer Chosen")
        );
        let item_after_import = serialize_inbox_row(
            &state,
            &row,
            &target_sub_hex,
            0,
            &acked,
            &mut StandingCache::default(),
        )
        .await;
        assert!(
            item_after_import.get("sender_local_label").is_none(),
            "card display_name must not populate sender_local_label: {item_after_import}"
        );
        assert_eq!(
            item_after_import["sender_self_reported_name"],
            "Peer Chosen"
        );
        let expected_row_ms = u64::try_from(row.record.seen_at_ms).unwrap();
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(
                item_after_import["sent_at_utc"].as_str().unwrap()
            ),
            Some(expected_row_ms)
        );
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(
                item_after_import["seen_at_utc"].as_str().unwrap()
            ),
            Some(expected_row_ms)
        );

        let defaults = x0x::names::GrantNameDefaults {
            owner: foreign_owner_id,
            owner_name: Some("Alice SelfReported".to_string()),
            machines: Vec::new(),
            verified_hosts: BTreeSet::new(),
        };
        state
            .names
            .apply_grant_names(&defaults, false, now)
            .await
            .unwrap();

        let item_without_local_label = serialize_inbox_row(
            &state,
            &row,
            &target_sub_hex,
            0,
            &acked,
            &mut StandingCache::default(),
        )
        .await;
        assert_eq!(item_without_local_label["same_owner"], false);
        assert!(
            item_without_local_label.get("owner_provenance").is_none(),
            "rider DM must not set owner_provenance: {item_without_local_label}"
        );
        assert_eq!(
            item_without_local_label["sender_owner_provenance"]["owner_user_id"],
            foreign_owner_hex
        );
        assert_eq!(
            item_without_local_label["sender_owner_provenance"]["verified_at_ingest"],
            true
        );
        assert!(
            item_without_local_label.get("sender_local_label").is_none(),
            "self-reported grant name must not populate sender_local_label: {item_without_local_label}"
        );
        assert_eq!(
            item_without_local_label["sender_self_reported_name"],
            "Alice SelfReported"
        );

        let (status, _) = read_json_response(
            crate::server::routes::contacts::add_contact(
                State(Arc::clone(&state)),
                None,
                Json(
                    serde_json::from_value(serde_json::json!({
                        "agent_id": sender_daemon_hex,
                        "trust_level": "trusted",
                        "label": "Alice Mac",
                    }))
                    .unwrap(),
                ),
            )
            .await
            .into_response(),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        import_card().await;
        let item_with_local_label = serialize_inbox_row(
            &state,
            &row,
            &target_sub_hex,
            0,
            &acked,
            &mut StandingCache::default(),
        )
        .await;
        assert_eq!(item_with_local_label["sender_local_label"], "Alice Mac");
        assert_eq!(
            item_with_local_label["sender_self_reported_name"],
            "Alice SelfReported"
        );
        assert_eq!(
            item_with_local_label["sender_owner_provenance"]["owner_user_id"],
            foreign_owner_hex
        );
    }

    #[tokio::test]
    async fn rider_events_sse_streams_scope_gated_task_changed_with_monotonic_cursor_and_live_revocation(
    ) {
        use futures::StreamExt as _;

        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let local_agent = state.agent.agent_id();

        let granted_group = "g1".to_string();
        let ungranted_group = "g2".to_string();
        {
            let mut groups = state.named_groups.write().await;
            groups.insert(
                granted_group.clone(),
                x0x::groups::GroupInfo::new(
                    "g1".to_string(),
                    "granted".to_string(),
                    local_agent,
                    granted_group.clone(),
                ),
            );
            groups.insert(
                ungranted_group.clone(),
                x0x::groups::GroupInfo::new(
                    "g2".to_string(),
                    "ungranted".to_string(),
                    local_agent,
                    ungranted_group.clone(),
                ),
            );
        }

        // Stream still requires `inbox:read` even when `tasks:read` is held.
        let sub_no_inbox = "aa".repeat(32);
        let no_inbox_rec = issue_rider_token_for_test(&state, &sub_no_inbox, &["tasks:read"]).await;
        let denied = rider_events_sse(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&no_inbox_rec)),
            Query(RiderEventsParams::default()),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        // Malformed `?cursor=...` is rejected with 400.
        let sub_hex = "bb".repeat(32);
        let now = unix_now_secs();
        let (_tok, record) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                vec![granted_group.clone()],
                Some("task-rider".to_string()),
                3_600,
                "00".repeat(32),
                None,
                None,
                now,
                vec!["inbox:read".to_string(), "tasks:read".to_string()],
            )
            .await
            .expect("issue task rider");
        let bad_cursor = rider_events_sse(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&record)),
            Query(RiderEventsParams {
                after_id: None,
                cursor: Some("not-a-cursor".to_string()),
            }),
        )
        .await;
        assert_eq!(bad_cursor.status(), StatusCode::BAD_REQUEST);

        let resp = rider_events_sse(
            State(Arc::clone(&state)),
            axum::extract::Extension(rider_actor_from_record(&record)),
            Query(RiderEventsParams::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut stream = resp.into_body().into_data_stream();

        let mut parser = crate::cli::commands::harness::SseFrameParser::default();
        let next_frame = async |stream: &mut axum::body::BodyDataStream,
                                parser: &mut crate::cli::commands::harness::SseFrameParser,
                                wait: Duration| {
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let chunk = tokio::time::timeout(rem, stream.next()).await.ok()??.ok()?;
                let frames = parser.push_chunk(&chunk).ok()?;
                if let Some(frame) = frames.into_iter().next() {
                    return Some(frame);
                }
            }
        };

        // Wait briefly for the stream task to subscribe to `broadcast_tx`.
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 1. Personal list, malformed id, and ungranted group must NEVER be emitted.
        for forbidden_list in [
            "personal-board",
            "x0x.group..symphony.board",
            "x0x.group.g2.symphony.board",
        ] {
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: "task:changed".to_string(),
                data: serde_json::json!({
                    "list_id": forbidden_list,
                    "origins": ["local"],
                    "extra_secret": "must-not-leak",
                }),
            });
        }
        assert!(
            next_frame(&mut stream, &mut parser, Duration::from_millis(120))
                .await
                .is_none(),
            "personal, malformed, and ungranted task lists must never be emitted"
        );

        // 2. Granted group list IS emitted as metadata only `{list_id, origins}` with monotonic cursor.
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: "task:changed".to_string(),
            data: serde_json::json!({
                "list_id": "x0x.group.g1.symphony.board",
                "origins": ["remote"],
                "extra_secret": "stripped",
            }),
        });
        let f1 = next_frame(&mut stream, &mut parser, Duration::from_secs(2))
            .await
            .expect("granted task:changed frame");
        assert_eq!(f1.event, "task:changed");
        let c1 =
            parse_rider_sse_cursor(f1.id.as_deref().expect("cursor id")).expect("opaque r1 cursor");
        let d1: serde_json::Value = serde_json::from_str(&f1.data).unwrap();
        assert_eq!(
            d1,
            serde_json::json!({
                "list_id": "x0x.group.g1.symphony.board",
                "origins": ["remote"],
            })
        );

        // 3. CRDT lagged event IS emitted and advances monotonic cursor.
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: "task:changed".to_string(),
            data: serde_json::json!({ "list_id": null, "lagged": true }),
        });
        let f2 = next_frame(&mut stream, &mut parser, Duration::from_secs(2))
            .await
            .expect("lagged task:changed frame");
        assert_eq!(f2.event, "task:changed");
        let c2 = parse_rider_sse_cursor(f2.id.as_deref().expect("cursor id")).unwrap();
        assert!(
            c2 > c1,
            "cursor must be strictly monotonic: {c1:?} -> {c2:?}"
        );
        let d2: serde_json::Value = serde_json::from_str(&f2.data).unwrap();
        assert_eq!(d2, serde_json::json!({ "list_id": null, "lagged": true }));

        // 4. Revoke group `g1` mid-stream -> stops delivery immediately.
        state
            .rider_tokens
            .lock()
            .await
            .mutate_record_for_test(record.token_id, |rec| rec.groups.clear());
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: "task:changed".to_string(),
            data: serde_json::json!({
                "list_id": "x0x.group.g1.symphony.board",
                "origins": ["local"],
            }),
        });
        assert!(
            next_frame(&mut stream, &mut parser, Duration::from_millis(120))
                .await
                .is_none(),
            "revoking group mid-stream must stop task:changed delivery"
        );

        // 5. Restore group `g1`, then revoke `tasks:read` scope mid-stream -> stops delivery.
        state
            .rider_tokens
            .lock()
            .await
            .mutate_record_for_test(record.token_id, |rec| {
                rec.groups = vec![granted_group.clone()];
                rec.scopes = vec!["inbox:read".to_string()];
            });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: "task:changed".to_string(),
            data: serde_json::json!({
                "list_id": "x0x.group.g1.symphony.board",
                "origins": ["local"],
            }),
        });
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: "task:changed".to_string(),
            data: serde_json::json!({ "list_id": null, "lagged": true }),
        });
        assert!(
            next_frame(&mut stream, &mut parser, Duration::from_millis(120))
                .await
                .is_none(),
            "revoking tasks:read scope mid-stream must stop task:changed and lag delivery"
        );

        // 6. `tasks:write` also authorizes `task:changed`.
        state
            .rider_tokens
            .lock()
            .await
            .mutate_record_for_test(record.token_id, |rec| {
                rec.scopes = vec!["inbox:read".to_string(), "tasks:write".to_string()];
            });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = state.broadcast_tx.send(SseEvent {
            event_type: "task:changed".to_string(),
            data: serde_json::json!({
                "list_id": "x0x.group.g1.symphony.board",
                "origins": ["local"],
            }),
        });
        let f3 = next_frame(&mut stream, &mut parser, Duration::from_secs(2))
            .await
            .expect("tasks:write must authorize task:changed");
        let c3 = parse_rider_sse_cursor(f3.id.as_deref().expect("cursor id")).unwrap();
        assert!(
            c3 > c2,
            "cursor must stay strictly monotonic: {c2:?} -> {c3:?}"
        );
    }

    #[test]
    fn parse_rider_sse_cursor_requires_canonical_decimal_parts() {
        assert_eq!(parse_rider_sse_cursor("r1:0:0"), Some((0, 0)));
        assert_eq!(parse_rider_sse_cursor("r1:10:5"), Some((10, 5)));
        assert_eq!(parse_canonical_u64("0"), Some(0));
        assert_eq!(parse_canonical_u64("42"), Some(42));
        for bad_cursor in [
            "",
            "r1:",
            "r1:10",
            "r1:10:",
            "r1::5",
            "r1:+10:5",
            "r1:10:+5",
            "r1:-1:5",
            "r1:00:0",
            "r1:01:5",
            "r1:10:05",
            "r1:10:5:1",
            "r1:99999999999999999999999:1",
            "v1:10:5",
            "10",
        ] {
            assert_eq!(
                parse_rider_sse_cursor(bad_cursor),
                None,
                "must reject {bad_cursor:?}"
            );
        }
        for bad_num in ["", "+0", "+10", "-1", "00", "01", " 1", "1 ", "10a"] {
            assert_eq!(
                parse_canonical_u64(bad_num),
                None,
                "must reject {bad_num:?}"
            );
        }
    }

    #[tokio::test]
    async fn rider_events_cursor_resume_resync_and_inbox_oldest_retained() {
        use axum::body::to_bytes;
        use futures::StreamExt as _;

        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let local_agent = state.agent.agent_id();
        let granted_group = "g-cursor".to_string();
        let other_group = "g-other".to_string();
        {
            let mut groups = state.named_groups.write().await;
            groups.insert(
                granted_group.clone(),
                x0x::groups::GroupInfo::new(
                    "g-cursor".to_string(),
                    "granted".to_string(),
                    local_agent,
                    granted_group.clone(),
                ),
            );
        }

        let sub_hex = "cc".repeat(32);
        let now = unix_now_secs();
        let (_tok, record) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                vec![granted_group.clone()],
                Some("cursor-rider".to_string()),
                3_600,
                "00".repeat(32),
                None,
                None,
                now,
                vec!["inbox:read".to_string(), "tasks:read".to_string()],
            )
            .await
            .expect("issue cursor rider");
        let actor = rider_actor_from_record(&record);

        let read_inbox = || {
            let state = Arc::clone(&state);
            let actor = actor.clone();
            async move {
                let resp = rider_inbox(
                    State(state),
                    axum::extract::Extension(actor),
                    Query(RiderInboxParams {
                        after_id: None,
                        limit: None,
                        scope: None,
                        include_acked: None,
                    }),
                )
                .await;
                assert_eq!(resp.status(), StatusCode::OK);
                let body = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
                serde_json::from_slice::<serde_json::Value>(&body).unwrap()
            }
        };

        // Empty inbox reports `oldest_retained: null`.
        let empty = read_inbox().await;
        assert_eq!(empty["oldest_retained"], serde_json::Value::Null);
        assert_eq!(empty["count"], 0);

        // Non-canonical `?cursor=` values (`+`, leading zeros) are rejected with 400.
        for bad in ["+1", "01", "00", "r1:+1:0", "r1:1:+0", "r1:01:0", "r1:1:00"] {
            let resp = rider_events_sse(
                State(Arc::clone(&state)),
                axum::extract::Extension(actor.clone()),
                Query(RiderEventsParams {
                    after_id: None,
                    cursor: Some(bad.to_string()),
                }),
            )
            .await;
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "must reject non-canonical cursor {bad:?}"
            );
        }

        let insert_group_row = |group: &str, body: &str| {
            let state = Arc::clone(&state);
            let group = group.to_string();
            let body = body.as_bytes().to_vec();
            let author = hex::encode(local_agent.as_bytes());
            let seen_at_ms = i64::try_from(now.saturating_add(1) * 1_000).unwrap();
            async move {
                let msg_id = x0x::history::HistoryRecord::compute_msg_id(None, &body);
                let rec = x0x::history::HistoryRecord {
                    msg_id,
                    scope: Scope::Group(group),
                    author_agent: Some(author),
                    author_machine: None,
                    author_pubkey: None,
                    sent_at_ms: seen_at_ms,
                    seen_at_ms,
                    direction: x0x::history::Direction::Inbound,
                    content_type: "text/plain".to_string(),
                    payload: body,
                    signed_artifact: None,
                    signature: None,
                    sig_context: None,
                    provenance: x0x::history::Provenance::VerifiedEnvelope,
                    replace_key: None,
                    thread_root: None,
                    thread_parent: None,
                    ingress_sender_agent: None,
                    logical_request_id: None,
                };
                state
                    .agent
                    .history()
                    .expect("history enabled")
                    .record_committed(rec)
                    .await
                    .expect("commit group row")
            }
        };

        // Advance row IDs with rows in an ungranted group so `oldest_retained` > 2.
        for i in 0..3 {
            insert_group_row(&other_group, &format!("other-{i}")).await;
        }
        insert_group_row(&granted_group, "msg-a").await;
        insert_group_row(&granted_group, "msg-b").await;
        insert_group_row(&granted_group, "msg-c").await;

        let populated = read_inbox().await;
        let items = populated["items"].as_array().expect("items array");
        assert_eq!(items.len(), 3);
        let id_a = items[0]["id"].as_u64().unwrap();
        let id_b = items[1]["id"].as_u64().unwrap();
        let id_c = items[2]["id"].as_u64().unwrap();
        assert!(id_a > 2, "expected oldest visible row > 2, got {id_a}");
        assert_eq!(populated["oldest_retained"].as_u64(), Some(id_a));

        let next_frames = async |stream: &mut axum::body::BodyDataStream,
                                 parser: &mut crate::cli::commands::harness::SseFrameParser,
                                 want: usize| {
            let mut out = Vec::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while out.len() < want {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let chunk = tokio::time::timeout(rem, stream.next())
                    .await
                    .expect("timed out waiting for SSE frame")
                    .expect("stream ended early")
                    .expect("stream chunk ok");
                out.extend(parser.push_chunk(&chunk).expect("parse SSE chunk"));
            }
            out
        };

        // 1. Gap resync for `inbox`: resuming with `hw = 1` when `oldest_retained = id_a > 2`
        // emits `resync` (`stream: "inbox"`) with strictly greater cursor, then rows a..=c.
        {
            let resp = rider_events_sse(
                State(Arc::clone(&state)),
                axum::extract::Extension(actor.clone()),
                Query(RiderEventsParams {
                    after_id: None,
                    cursor: Some("r1:1:7".to_string()),
                }),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let mut stream = resp.into_body().into_data_stream();
            let mut parser = crate::cli::commands::harness::SseFrameParser::default();
            let frames = next_frames(&mut stream, &mut parser, 4).await;
            assert_eq!(frames[0].event, "resync");
            let resync_data: serde_json::Value = serde_json::from_str(&frames[0].data).unwrap();
            assert_eq!(
                resync_data,
                serde_json::json!({ "type": "resync", "stream": "inbox" })
            );
            let c0 = parse_rider_sse_cursor(frames[0].id.as_deref().unwrap()).unwrap();
            assert_eq!(c0, (1, 8));
            assert!(c0 > (1, 7));

            let mut prev = c0;
            for (frame, expected_id) in frames[1..4].iter().zip([id_a, id_b, id_c]) {
                assert_eq!(frame.event, "inbox");
                let row: serde_json::Value = serde_json::from_str(&frame.data).unwrap();
                assert_eq!(row["id"].as_u64(), Some(expected_id));
                let cur = parse_rider_sse_cursor(frame.id.as_deref().unwrap()).unwrap();
                assert!(cur > prev, "cursor must advance: {prev:?} -> {cur:?}");
                prev = cur;
            }
        }

        // 2. Valid `?cursor=r1:<hw>:<seq>` resume seeds `event_seq` from `seq`, so a non-inbox
        // event at the same `hw` moves strictly forward (`r1:<id_c>:26 > r1:<id_c>:25`).
        {
            let resp = rider_events_sse(
                State(Arc::clone(&state)),
                axum::extract::Extension(actor.clone()),
                Query(RiderEventsParams {
                    after_id: None,
                    cursor: Some(format!("r1:{id_c}:25")),
                }),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let mut stream = resp.into_body().into_data_stream();
            let mut parser = crate::cli::commands::harness::SseFrameParser::default();
            let _ = state.broadcast_tx.send(SseEvent {
                event_type: "task:changed".to_string(),
                data: serde_json::json!({
                    "list_id": format!("x0x.group.{granted_group}.symphony.board"),
                    "origins": ["local"],
                }),
            });
            let frames = next_frames(&mut stream, &mut parser, 1).await;
            assert_eq!(frames[0].event, "task:changed");
            let c = parse_rider_sse_cursor(frames[0].id.as_deref().unwrap()).unwrap();
            assert_eq!(c, (id_c, 26));
            assert!(c > (id_c, 25));
        }

        // 3. Valid numeric `?cursor=<id_b>` skips rows `<= id_b`, seeds `seq = 0`, and emits row `id_c`.
        {
            let resp = rider_events_sse(
                State(Arc::clone(&state)),
                axum::extract::Extension(actor.clone()),
                Query(RiderEventsParams {
                    after_id: None,
                    cursor: Some(id_b.to_string()),
                }),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let mut stream = resp.into_body().into_data_stream();
            let mut parser = crate::cli::commands::harness::SseFrameParser::default();
            let frames = next_frames(&mut stream, &mut parser, 1).await;
            assert_eq!(frames[0].event, "inbox");
            let row: serde_json::Value = serde_json::from_str(&frames[0].data).unwrap();
            assert_eq!(row["id"].as_u64(), Some(id_c));
            assert_eq!(
                parse_rider_sse_cursor(frames[0].id.as_deref().unwrap()),
                Some((id_c, 1))
            );
        }

        // 4. Broadcast lag emits `resync` with `stream: "tasks"` and a strictly monotonic cursor.
        {
            let resp = rider_events_sse(
                State(Arc::clone(&state)),
                axum::extract::Extension(actor.clone()),
                Query(RiderEventsParams {
                    after_id: None,
                    cursor: Some(format!("r1:{id_c}:10")),
                }),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            // Overflow `bcast_rx` (already subscribed inside `rider_events_sse`) before polling.
            for idx in 0..(crate::server::push_bridges::EVENT_CHANNEL_CAPACITY + 16) {
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: "status".to_string(),
                    data: serde_json::json!({ "n": idx }),
                });
            }
            let mut stream = resp.into_body().into_data_stream();
            let mut parser = crate::cli::commands::harness::SseFrameParser::default();
            let frames = next_frames(&mut stream, &mut parser, 1).await;
            assert_eq!(frames[0].event, "resync");
            let data: serde_json::Value = serde_json::from_str(&frames[0].data).unwrap();
            assert_eq!(
                data,
                serde_json::json!({ "type": "resync", "stream": "tasks" })
            );
            let c = parse_rider_sse_cursor(frames[0].id.as_deref().unwrap()).unwrap();
            assert_eq!(c, (id_c, 11));
            assert!(c > (id_c, 10));
        }
    }

    #[tokio::test]
    async fn rider_inbox_rows_of_one_page_share_the_sender_standing() {
        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let sender = x0x::identity::AgentKeypair::generate().unwrap();
        let sender_id = sender.agent_id();
        let machine = x0x::identity::MachineKeypair::generate()
            .unwrap()
            .machine_id();
        {
            let mut contacts = state.contacts.write().await;
            contacts.set_trust(&sender_id, x0x::contacts::TrustLevel::Trusted);
            contacts.add_machine(&sender_id, x0x::contacts::MachineRecord::new(machine, None));
        }
        let msg = x0x::groups::GroupPublicMessage::sign(
            "g1".to_string(),
            "00".repeat(32),
            1,
            &sender,
            None,
            x0x::groups::GroupPublicMessageKind::Chat,
            "hello".to_string(),
            42,
            None,
            None,
            None,
        )
        .unwrap();
        let artifact = serde_json::to_vec(&msg).unwrap();
        let payload = msg.body.as_bytes().to_vec();
        let row = StoredRecord {
            id: 1,
            record: x0x::history::HistoryRecord {
                msg_id: x0x::history::HistoryRecord::compute_msg_id(Some(&artifact), &payload),
                scope: Scope::Group("g1".to_string()),
                author_agent: Some(hex::encode(sender_id.as_bytes())),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms: 42,
                seen_at_ms: 42,
                direction: x0x::history::Direction::Inbound,
                content_type: "text/plain".to_string(),
                payload,
                signed_artifact: Some(artifact),
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::VerifiedEnvelope,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            },
        };
        let rider = "dd".repeat(32);
        let acked = HashSet::new();
        let mut page = StandingCache::default();
        tokio::time::pause();

        let first = serialize_inbox_row(&state, &row, &rider, 0, &acked, &mut page).await;
        assert_eq!(first["sender_standing"], "trusted", "{first}");

        // A trust change is the probe: a reused answer does not see it.
        state
            .contacts
            .write()
            .await
            .set_trust(&sender_id, x0x::contacts::TrustLevel::Known);
        let same_page = serialize_inbox_row(&state, &row, &rider, 0, &acked, &mut page).await;
        assert_eq!(same_page["sender_standing"], "trusted", "{same_page}");
        let next_page = serialize_inbox_row(
            &state,
            &row,
            &rider,
            0,
            &acked,
            &mut StandingCache::default(),
        )
        .await;
        assert_eq!(next_page["sender_standing"], "stranger", "{next_page}");
    }

    #[tokio::test]
    async fn issue2475_rider_events_carry_sender_standing() {
        use futures::StreamExt as _;

        let owner_kp = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&owner_kp).await.unwrap();
        let local_daemon_hex = hex::encode(state.agent.agent_id().as_bytes());
        let sub_kp = x0x::identity::AgentKeypair::generate().unwrap();
        let sub_hex = hex::encode(sub_kp.agent_id().as_bytes());
        let group_id = "g-events-standing";
        let (_tok, record) = state
            .rider_tokens
            .lock()
            .await
            .issue(
                sub_hex.clone(),
                vec![group_id.to_string()],
                Some("events-standing-rider".to_string()),
                3_600,
                "00".repeat(32),
                None,
                None,
                unix_now_secs(),
                vec!["inbox:read".to_string()],
            )
            .await
            .expect("issue rider token");
        let actor = rider_actor_from_record(&record);

        // A locally decrypted secure-group envelope authored by the local
        // daemon: tagged same_owner.
        let env = crate::server::routes::named_groups::SecureGroupMessageEnvelope {
            version: 1,
            content_type: crate::server::routes::named_groups::SECURE_GROUP_MSG_CONTENT_TYPE
                .to_string(),
            body: "events standing row".to_string(),
            mentions: Vec::new(),
            sender_daemon_id: local_daemon_hex.clone(),
            sent_at_ms: 42,
            rider_provenance: None,
        };
        let payload = serde_json::to_vec(&env).unwrap();
        let rec = x0x::history::HistoryRecord {
            msg_id: x0x::history::HistoryRecord::compute_msg_id(None, &payload),
            scope: Scope::Group(group_id.to_string()),
            author_agent: Some(local_daemon_hex.clone()),
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: i64::try_from(unix_now_secs() * 1_000).unwrap(),
            seen_at_ms: i64::try_from(unix_now_secs() * 1_000).unwrap(),
            direction: x0x::history::Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: x0x::history::Provenance::LocalAppDecrypt,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };
        state
            .agent
            .history()
            .expect("history enabled")
            .record_committed(rec)
            .await
            .unwrap();

        let resp = rider_events_sse(
            State(Arc::clone(&state)),
            axum::extract::Extension(actor),
            Query(RiderEventsParams {
                after_id: Some(0),
                cursor: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mut stream = resp.into_body().into_data_stream();
        let mut text = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !(text.contains("event: inbox") && text.contains("\n\n")) {
            let next = tokio::time::timeout_at(deadline, stream.next())
                .await
                .expect("timed out waiting for rider event");
            let Some(chunk) = next else { break };
            text.push_str(&String::from_utf8_lossy(&chunk.expect("sse chunk")));
        }
        assert!(text.contains("event: inbox"), "{text}");
        let data_line = text
            .lines()
            .find(|l| l.starts_with("data:"))
            .expect("sse data line");
        let event: serde_json::Value =
            serde_json::from_str(data_line.trim_start_matches("data:").trim()).unwrap();
        assert_eq!(event["scope"], format!("group:{group_id}"), "{event}");
        assert_eq!(event["sender_standing"], "same_owner", "{event}");
        let seen_ms = event["seen_at_ms"].as_u64().expect("seen_at_ms u64");
        let seen_utc = event["seen_at_utc"].as_str().expect("seen_at_utc str");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(seen_utc),
            Some(seen_ms),
            "rider/events inbox seen_at_utc must match seen_at_ms: {event}"
        );
    }

    #[tokio::test]
    async fn xx318_serialize_inbox_row_emits_utc_siblings_and_null_for_unknown_sent_at() {
        const SENT_MS: i64 = 1_798_645_440_000;
        const SEEN_MS: i64 = 1_798_645_440_123;

        let local_owner = x0x::identity::UserKeypair::generate().unwrap();
        let (state, _dir) = owner_certified_test_state(&local_owner).await.unwrap();
        let target_sub_hex = "dd".repeat(32);
        let acked = HashSet::new();

        let make_row = |sent_at_ms: i64| StoredRecord {
            id: 91,
            record: x0x::history::HistoryRecord {
                msg_id: [0x31; 32],
                scope: Scope::Dm("aa".repeat(32)),
                author_agent: Some("aa".repeat(32)),
                author_machine: None,
                author_pubkey: None,
                sent_at_ms,
                seen_at_ms: SEEN_MS,
                direction: x0x::history::Direction::Inbound,
                content_type: "text/plain".to_string(),
                payload: b"hello".to_vec(),
                signed_artifact: None,
                signature: None,
                sig_context: None,
                provenance: x0x::history::Provenance::VerifiedEnvelope,
                replace_key: None,
                thread_root: None,
                thread_parent: None,
                ingress_sender_agent: None,
                logical_request_id: None,
            },
        };

        let valid = serialize_inbox_row(
            &state,
            &make_row(SENT_MS),
            &target_sub_hex,
            0,
            &acked,
            &mut StandingCache::default(),
        )
        .await;
        assert_eq!(valid["sent_at_ms"], SENT_MS);
        assert_eq!(valid["sent_at_utc"], "2026-12-30T15:44:00.000Z");
        assert_eq!(valid["seen_at_ms"], SEEN_MS);
        assert_eq!(valid["seen_at_utc"], "2026-12-30T15:44:00.123Z");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(valid["sent_at_utc"].as_str().unwrap()),
            Some(SENT_MS as u64)
        );
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(valid["seen_at_utc"].as_str().unwrap()),
            Some(SEEN_MS as u64)
        );

        for bad_sent in [0_i64, -10, i64::MAX] {
            let item = serialize_inbox_row(
                &state,
                &make_row(bad_sent),
                &target_sub_hex,
                0,
                &acked,
                &mut StandingCache::default(),
            )
            .await;
            assert_eq!(item["sent_at_ms"], bad_sent);
            assert!(
                item["sent_at_utc"].is_null(),
                "expected null sent_at_utc for sent_at_ms={bad_sent}: {item}"
            );
            assert_eq!(item["seen_at_utc"], "2026-12-30T15:44:00.123Z");
        }
    }
}
