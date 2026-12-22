use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;

use crate as x0x;
use crate::server::rider_auth::RiderTokenRecord;
use crate::server::sse::{
    SseEvent, GROUP_EPOCH_CHANGED_EVENT, GROUP_JOIN_REQUEST_OUTCOME_EVENT, GROUP_JOIN_STATUS_EVENT,
    GROUP_KEYS_READY_EVENT, GROUP_MEMBER_CHANGED_EVENT, GROUP_UPDATED_EVENT,
};
use crate::server::state::AppState;

use super::{
    display_join_pending_cause, join_result_key, keys_state_label, last_join_outcome_json,
    local_join_membership_and_keys_state, treekem_map_holds_keys,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::server) struct ComparableJoinStatus {
    pub join_state: String,
    pub membership_state: String,
    pub keys_state: Option<String>,
    pub pending_cause: serde_json::Value,
    pub last_join_outcome: serde_json::Value,
}

#[derive(Debug, Clone)]
pub(in crate::server) struct TrackedJoinStatus {
    pub stable_group_id: String,
    pub mls_group_id: String,
    pub active_join: bool,
    last_emitted: Option<ComparableJoinStatus>,
}

#[derive(Debug, Clone)]
pub(in crate::server) struct InviteRedemptionOrigin {
    pub agent_id: String,
    pub invite_id: String,
    pub inviter: String,
}

#[derive(Debug, Clone, Default)]
pub(in crate::server) struct ApplyLifecycleContext {
    pub invite_redemption: Option<InviteRedemptionOrigin>,
    pub reseat_subject: Option<String>,
    pub defer_join_status: bool,
}

tokio::task_local! {
    static APPLY_LIFECYCLE_CTX: ApplyLifecycleContext;
    static SUPPRESS_LIFECYCLE_EVENTS: bool;
}

pub(in crate::server) async fn with_apply_lifecycle_context<F: Future>(
    ctx: ApplyLifecycleContext,
    fut: F,
) -> F::Output {
    APPLY_LIFECYCLE_CTX.scope(ctx, fut).await
}

pub(in crate::server) async fn with_deferred_join_status<F: Future>(fut: F) -> F::Output {
    let mut ctx = current_apply_ctx();
    ctx.defer_join_status = true;
    APPLY_LIFECYCLE_CTX.scope(ctx, fut).await
}

pub(in crate::server) async fn with_suppressed_lifecycle_events<F: Future>(fut: F) -> F::Output {
    SUPPRESS_LIFECYCLE_EVENTS.scope(true, fut).await
}

fn current_apply_ctx() -> ApplyLifecycleContext {
    APPLY_LIFECYCLE_CTX
        .try_with(Clone::clone)
        .unwrap_or_default()
}

fn events_suppressed() -> bool {
    crate::server::reseat_scope::in_any_reseat_scope()
        || SUPPRESS_LIFECYCLE_EVENTS.try_with(|v| *v).unwrap_or(false)
}

#[must_use]
pub(in crate::server) fn invite_id_from_secret(invite_secret: &str) -> String {
    blake3::hash(invite_secret.as_bytes()).to_hex().to_string()
}

pub(in crate::server) fn notify_secure_group_listener(state: &AppState) {
    state.secure_group_listener_notify.notify_one();
}

fn emit_broadcast(state: &AppState, event_type: &str, data: serde_json::Value) {
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: event_type.to_string(),
        data,
    });
}

pub(in crate::server) fn emit_mls_keys_ready(state: &AppState, group_id: &str, epoch: u64) {
    emit_broadcast(
        state,
        GROUP_KEYS_READY_EVENT,
        serde_json::json!({
            "group_id": group_id,
            "mls_group_id": group_id,
            "secure_plane": "mls",
            "secret_epoch": epoch,
            "keys_state": "ready",
        }),
    );
}

pub(in crate::server) fn emit_mls_epoch_changed(state: &AppState, group_id: &str, epoch: u64) {
    emit_broadcast(
        state,
        GROUP_EPOCH_CHANGED_EVENT,
        serde_json::json!({
            "group_id": group_id,
            "secure_plane": "mls",
            "secret_epoch": epoch,
            "keys_state": "ready",
        }),
    );
}

pub(in crate::server) fn emit_treekem_keys_ready(
    state: &AppState,
    info: &x0x::groups::GroupInfo,
    epoch: u64,
) {
    if events_suppressed() {
        return;
    }
    emit_broadcast(
        state,
        GROUP_KEYS_READY_EVENT,
        serde_json::json!({
            "group_id": info.stable_group_id(),
            "mls_group_id": info.mls_group_id,
            "secure_plane": "treekem",
            "secret_epoch": epoch,
            "keys_state": "ready",
        }),
    );
}

fn emit_treekem_epoch_changed(state: &AppState, info: &x0x::groups::GroupInfo) {
    emit_broadcast(
        state,
        GROUP_EPOCH_CHANGED_EVENT,
        serde_json::json!({
            "group_id": info.stable_group_id(),
            "secure_plane": "treekem",
            "secret_epoch": info.secret_epoch,
            "keys_state": keys_state_label(info, true),
        }),
    );
}

pub(in crate::server) fn emit_treekem_reinstalled(
    state: &AppState,
    info: &x0x::groups::GroupInfo,
    previous_epoch: Option<u64>,
) {
    if events_suppressed()
        || previous_epoch == Some(info.secret_epoch)
        || info.policy.confidentiality != x0x::groups::GroupConfidentiality::MlsEncrypted
    {
        return;
    }
    if previous_epoch.is_none() {
        emit_treekem_keys_ready(state, info, info.secret_epoch);
    } else {
        emit_treekem_epoch_changed(state, info);
    }
}

pub(in crate::server) async fn emit_join_request_refused(
    state: &AppState,
    group_id: &str,
    request_id: &str,
    reason: &str,
    retryable: bool,
) {
    if events_suppressed() {
        return;
    }
    let mls_group_id = {
        let groups = state.named_groups.read().await;
        crate::server::resolve_group_entry_locked(&groups, group_id)
            .map(|(_, info)| info.mls_group_id.clone())
    };
    emit_broadcast(
        state,
        GROUP_JOIN_REQUEST_OUTCOME_EVENT,
        serde_json::json!({
            "group_id": group_id,
            "mls_group_id": mls_group_id,
            "request_id": request_id,
            "outcome": "refused",
            "reason": reason,
            "retryable": retryable,
        }),
    );
}

pub(in crate::server) fn emit_reseat_swapped(
    state: &AppState,
    info: &x0x::groups::GroupInfo,
    local_agent_hex: &str,
    quarantine_cleared: bool,
    has_treekem_keys: bool,
    treekem_epoch: Option<u64>,
) {
    if events_suppressed() {
        return;
    }
    let stable_id = info.stable_group_id();
    let role = info.members_v2.get(local_agent_hex).map(|m| m.role);
    emit_broadcast(
        state,
        GROUP_MEMBER_CHANGED_EVENT,
        serde_json::json!({
            "group_id": stable_id,
            "action": "reseated",
            "agent_id": local_agent_hex,
            "role": role,
            "state_revision": info.state_revision,
            "roster_revision": info.roster_revision,
        }),
    );
    if quarantine_cleared {
        emit_broadcast(
            state,
            GROUP_UPDATED_EVENT,
            serde_json::json!({
                "group_id": stable_id,
                "kind": "quarantine_cleared",
                "fork_quarantined": false,
                "state_revision": info.state_revision,
            }),
        );
    }
    if info.policy.confidentiality == x0x::groups::GroupConfidentiality::MlsEncrypted
        && !info.withdrawn
    {
        if info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem && has_treekem_keys {
            emit_treekem_keys_ready(state, info, treekem_epoch.unwrap_or(info.secret_epoch));
        } else if info.secure_plane == x0x::mls::SecureGroupPlane::Gss
            && info.shared_secret.is_some()
        {
            emit_broadcast(
                state,
                GROUP_KEYS_READY_EVENT,
                serde_json::json!({
                    "group_id": stable_id,
                    "mls_group_id": info.mls_group_id,
                    "secure_plane": "gss",
                    "secret_epoch": info.secret_epoch,
                    "keys_state": "ready",
                }),
            );
        }
        if info.has_active_member(local_agent_hex) {
            notify_secure_group_listener(state);
        }
    }
}

pub(in crate::server) fn begin_join_tracking(
    state: &AppState,
    stable_group_id: &str,
    mls_group_id: &str,
) {
    if events_suppressed() {
        return;
    }
    let mut tracker = state
        .join_status_tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = tracker
        .entry(stable_group_id.to_string())
        .or_insert_with(|| TrackedJoinStatus {
            stable_group_id: stable_group_id.to_string(),
            mls_group_id: mls_group_id.to_string(),
            active_join: true,
            last_emitted: None,
        });
    entry.mls_group_id = mls_group_id.to_string();
    entry.active_join = true;
    entry.last_emitted = None;
}

pub(in crate::server) fn ensure_join_tracking_if_untracked(
    state: &AppState,
    stable_group_id: &str,
    mls_group_id: &str,
) {
    if events_suppressed() {
        return;
    }
    let mut tracker = state
        .join_status_tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = tracker
        .entry(stable_group_id.to_string())
        .or_insert_with(|| TrackedJoinStatus {
            stable_group_id: stable_group_id.to_string(),
            mls_group_id: mls_group_id.to_string(),
            active_join: true,
            last_emitted: None,
        });
    entry.mls_group_id = mls_group_id.to_string();
    if !entry.active_join {
        entry.active_join = true;
        if entry
            .last_emitted
            .as_ref()
            .is_some_and(|prev| prev.keys_state.as_deref() == Some("ready"))
        {
            entry.last_emitted = None;
        }
    }
}

pub(in crate::server) fn observe_non_idle_join_status(
    state: &AppState,
    stable_group_id: &str,
    mls_group_id: &str,
    status: ComparableJoinStatus,
) {
    if events_suppressed() || status.join_state == "idle" {
        return;
    }
    let mut tracker = state
        .join_status_tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let entry = tracker
        .entry(stable_group_id.to_string())
        .or_insert_with(|| TrackedJoinStatus {
            stable_group_id: stable_group_id.to_string(),
            mls_group_id: mls_group_id.to_string(),
            active_join: true,
            last_emitted: None,
        });
    entry.mls_group_id = mls_group_id.to_string();
    if !entry.active_join {
        entry.active_join = true;
    }
    if entry.last_emitted.is_none() {
        entry.last_emitted = Some(status);
    }
}

pub(in crate::server) async fn seed_join_status_tracker(state: &AppState) {
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let snapshot: Vec<(String, x0x::groups::GroupInfo)> = {
        let groups = state.named_groups.read().await;
        collapse_by_stable_id(&groups)
            .into_values()
            .map(|(k, info)| (k, info.clone()))
            .collect()
    };
    for (map_key, info) in snapshot {
        if info.withdrawn {
            continue;
        }
        let stable_id = info.stable_group_id().to_string();
        let mls_id = if info.mls_group_id.is_empty() {
            map_key.clone()
        } else {
            info.mls_group_id.clone()
        };
        let open_join_pending = has_pending_open_join_for_group(state, &stable_id);
        let (js, label, ks) =
            effective_join_and_keys_state(state, &map_key, &info, &local_hex, open_join_pending)
                .await;
        if js != "idle" {
            observe_non_idle_join_status(
                state,
                &stable_id,
                &mls_id,
                ComparableJoinStatus {
                    join_state: js.to_string(),
                    membership_state: label.to_string(),
                    keys_state: Some(ks.to_string()),
                    pending_cause: serde_json::Value::Null,
                    last_join_outcome: serde_json::Value::Null,
                },
            );
        }
    }
}

pub(in crate::server) fn cancel_join_tracking(state: &AppState, stable_group_id: &str) {
    let mut tracker = state
        .join_status_tracker
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    tracker.remove(stable_group_id);
}

pub(in crate::server) fn has_pending_open_join_for_group(
    state: &AppState,
    stable_group_id: &str,
) -> bool {
    let now = std::time::Instant::now();
    let mut pending = state
        .pending_open_joins
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    pending.retain(|_, ts| now.saturating_duration_since(*ts) < super::PENDING_OPEN_JOIN_TTL);
    pending.keys().any(|(gid, _)| gid == stable_group_id)
}

fn clear_pending_open_joins_for_group(state: &AppState, stable_group_id: &str) {
    let mut pending = state
        .pending_open_joins
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    pending.retain(|(gid, _), _| gid != stable_group_id);
}

// Mirrors `join_status_body` (#1166 S5 body-field derivation, not route admission),
// and additionally reflects GSS shared-secret readiness on `MlsEncrypted` groups so
// `group.join_status` and `--wait` never signal ready before `SecureShareDelivered` arrives.
#[allow(clippy::disallowed_methods)]
pub(in crate::server) async fn effective_join_and_keys_state(
    state: &AppState,
    map_key: &str,
    info: &x0x::groups::GroupInfo,
    local_hex: &str,
    open_join_pending: bool,
) -> (&'static str, &'static str, &'static str) {
    let (raw_label, raw_ks) =
        local_join_membership_and_keys_state(state, map_key, info, local_hex).await;
    let (label, ks) = if info.policy.confidentiality
        == x0x::groups::GroupConfidentiality::MlsEncrypted
        && info.secure_plane == x0x::mls::SecureGroupPlane::Gss
    {
        if info.shared_secret.is_some() && info.has_active_member(local_hex) {
            (raw_label, "ready")
        } else {
            let lbl = if raw_label == "active" {
                "awaiting_keys"
            } else {
                raw_label
            };
            (lbl, "awaiting_keys")
        }
    } else {
        (raw_label, raw_ks)
    };
    let js = match label {
        "pending_authority_commit" | "awaiting_keys" => label,
        "not_member" if open_join_pending => "pending_authority_commit",
        _ => "idle",
    };
    (js, label, ks)
}

pub(in crate::server) async fn refresh_join_status_for_group(state: &AppState, group_hint: &str) {
    if events_suppressed() || current_apply_ctx().defer_join_status {
        return;
    }
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let resolved = {
        let groups = state.named_groups.read().await;
        groups
            .get(group_hint)
            .map(|info| (group_hint.to_string(), info.clone()))
            .or_else(|| {
                groups
                    .iter()
                    .find(|(_, info)| {
                        info.stable_group_id() == group_hint || info.mls_group_id == group_hint
                    })
                    .map(|(k, info)| (k.clone(), info.clone()))
            })
    };

    let (stable_id, mls_id) = match &resolved {
        Some((map_key, info)) => (
            info.stable_group_id().to_string(),
            if info.mls_group_id.is_empty() {
                map_key.clone()
            } else {
                info.mls_group_id.clone()
            },
        ),
        None => {
            let tracker = state
                .join_status_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(t) = tracker.get(group_hint).or_else(|| {
                tracker
                    .values()
                    .find(|t| t.mls_group_id == group_hint || t.stable_group_id == group_hint)
            }) {
                (t.stable_group_id.clone(), t.mls_group_id.clone())
            } else {
                (group_hint.to_string(), group_hint.to_string())
            }
        }
    };

    let open_join_pending = has_pending_open_join_for_group(state, &stable_id);
    let stub_pending = {
        let stubs = state
            .pending_join_stubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stubs.contains(&mls_id) || stubs.contains(&stable_id) || stubs.contains(group_hint)
    };
    let attempt_pending = {
        let attempts = state
            .pending_join_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [stable_id.as_str(), mls_id.as_str(), group_hint]
            .into_iter()
            .any(|g| attempts.contains_key(&join_result_key(g, &local_hex)))
    };
    let outcome = {
        let outcomes = state
            .last_join_outcomes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [mls_id.as_str(), stable_id.as_str(), group_hint]
            .into_iter()
            .find_map(|g| outcomes.get(g).cloned())
    };
    let tracked_active = {
        let tracker = state
            .join_status_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tracker.get(&stable_id).is_some_and(|t| t.active_join)
    };

    let (join_state, membership_state, keys_state) = match resolved.as_ref() {
        Some((map_key, info)) => {
            let (js, label, ks) =
                effective_join_and_keys_state(state, map_key, info, &local_hex, open_join_pending)
                    .await;
            (js, label, Some(ks.to_string()))
        }
        None if open_join_pending => ("pending_authority_commit", "not_member", None),
        None => ("idle", "not_member", None),
    };

    if join_state == "idle"
        && !tracked_active
        && !open_join_pending
        && !stub_pending
        && !attempt_pending
        && outcome.is_none()
    {
        return;
    }

    let pending_cause = if join_state != "idle" {
        let attempts = state
            .pending_join_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        [stable_id.as_str(), mls_id.as_str(), group_hint]
            .into_iter()
            .find_map(|g| attempts.get(&join_result_key(g, &local_hex)))
            .and_then(|entry| entry.held_pending_notice.as_ref())
            .map(|held| {
                let (cause, raw_cause) = display_join_pending_cause(&held.cause);
                let mut value = serde_json::json!({
                    "cause": cause,
                    "detail": held.detail,
                    "issued_at_ms": held.issued_at_ms,
                    "signer_agent_id": held.signer_agent_id,
                });
                if let Some(raw) = raw_cause {
                    value["raw_cause"] = serde_json::Value::String(raw.to_string());
                }
                value
            })
            .unwrap_or(serde_json::Value::Null)
    } else {
        serde_json::Value::Null
    };

    let outcome_json = last_join_outcome_json(outcome.as_ref());
    let comparable = ComparableJoinStatus {
        join_state: join_state.to_string(),
        membership_state: membership_state.to_string(),
        keys_state: keys_state.clone(),
        pending_cause: pending_cause.clone(),
        last_join_outcome: outcome_json.clone(),
    };

    let is_terminal = outcome.is_some()
        || (membership_state == "active"
            && matches!(keys_state.as_deref(), Some("ready" | "not_applicable")));

    let should_emit = {
        let mut tracker = state
            .join_status_tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = tracker
            .entry(stable_id.clone())
            .or_insert_with(|| TrackedJoinStatus {
                stable_group_id: stable_id.clone(),
                mls_group_id: mls_id.clone(),
                active_join: !is_terminal,
                last_emitted: None,
            });
        entry.mls_group_id = mls_id.clone();
        if entry.last_emitted.as_ref() == Some(&comparable) {
            if is_terminal {
                entry.active_join = false;
            }
            false
        } else {
            entry.last_emitted = Some(comparable);
            entry.active_join = !is_terminal;
            true
        }
    };

    if should_emit {
        emit_broadcast(
            state,
            GROUP_JOIN_STATUS_EVENT,
            serde_json::json!({
                "group_id": stable_id,
                "mls_group_id": mls_id,
                "join_state": join_state,
                "membership_state": membership_state,
                "keys_state": keys_state,
                "pending_cause": pending_cause,
                "last_join_outcome": outcome_json,
            }),
        );
    }
}

fn collapse_by_stable_id(
    map: &HashMap<String, x0x::groups::GroupInfo>,
) -> BTreeMap<String, (String, &x0x::groups::GroupInfo)> {
    let mut out: BTreeMap<String, (String, &x0x::groups::GroupInfo)> = BTreeMap::new();
    for (key, info) in map {
        let stable = info.stable_group_id().to_string();
        let replace = match out.get(&stable) {
            None => true,
            Some((existing_key, existing_info)) => {
                (info.state_revision, key == &info.mls_group_id)
                    > (
                        existing_info.state_revision,
                        existing_key == &existing_info.mls_group_id,
                    )
            }
        };
        if replace {
            out.insert(stable, (key.clone(), info));
        }
    }
    out
}

pub(in crate::server) async fn emit_durable_group_transitions(
    state: &AppState,
    before_map: &HashMap<String, x0x::groups::GroupInfo>,
    after_map: &HashMap<String, x0x::groups::GroupInfo>,
) {
    if events_suppressed() {
        return;
    }
    let local_hex = hex::encode(state.agent.agent_id().as_bytes());
    let local_id = state.agent.agent_id();
    let apply_ctx = current_apply_ctx();

    let before_by_stable = collapse_by_stable_id(before_map);
    let after_by_stable = collapse_by_stable_id(after_map);

    let all_stable_ids: BTreeSet<String> = before_by_stable
        .keys()
        .chain(after_by_stable.keys())
        .cloned()
        .collect();

    if all_stable_ids.is_empty() {
        return;
    }

    // A deferring install may race a holder of the TreeKEM map lock and announces
    // its own TreeKEM events after its map write, so this must not wait on that lock.
    let treekem_keys: BTreeSet<String> = if apply_ctx.defer_join_status {
        BTreeSet::new()
    } else {
        let tk = state.treekem_groups.read().await;
        tk.keys().cloned().collect()
    };

    for stable_id in all_stable_ids {
        let prev_entry = before_by_stable.get(&stable_id);
        let curr_entry = after_by_stable.get(&stable_id);

        match (prev_entry, curr_entry) {
            (Some((_, prev)), Some((_, curr))) if *prev == *curr => continue,
            (None, None) => continue,
            (Some((_, prev)), None) => {
                if !prev.withdrawn && prev.has_active_member(&local_hex) {
                    emit_broadcast(
                        state,
                        GROUP_MEMBER_CHANGED_EVENT,
                        serde_json::json!({
                            "group_id": stable_id,
                            "action": "removed",
                            "agent_id": local_hex,
                            "state_revision": prev.state_revision,
                            "roster_revision": prev.roster_revision,
                        }),
                    );
                }
                refresh_join_status_for_group(state, &stable_id).await;
            }
            (None, Some((curr_key, curr))) => {
                let holds_tk = treekem_keys.contains(curr_key)
                    || treekem_keys.contains(&curr.mls_group_id)
                    || treekem_keys.contains(curr.stable_group_id());
                if curr.policy.confidentiality == x0x::groups::GroupConfidentiality::MlsEncrypted
                    && !curr.withdrawn
                    && curr.has_active_member(&local_hex)
                {
                    if curr.secure_plane == x0x::mls::SecureGroupPlane::TreeKem && holds_tk {
                        emit_treekem_keys_ready(state, curr, curr.secret_epoch);
                    } else if curr.secure_plane == x0x::mls::SecureGroupPlane::Gss
                        && curr.shared_secret.is_some()
                    {
                        emit_broadcast(
                            state,
                            GROUP_KEYS_READY_EVENT,
                            serde_json::json!({
                                "group_id": stable_id,
                                "mls_group_id": curr.mls_group_id,
                                "secure_plane": "gss",
                                "secret_epoch": curr.secret_epoch,
                                "keys_state": "ready",
                            }),
                        );
                    }
                    notify_secure_group_listener(state);
                }
                if curr.has_active_member(&local_hex) && curr.creator != local_id {
                    ensure_join_tracking_if_untracked(state, &stable_id, &curr.mls_group_id);
                    let role = curr.members_v2.get(&local_hex).map(|m| m.role);
                    emit_broadcast(
                        state,
                        GROUP_MEMBER_CHANGED_EVENT,
                        serde_json::json!({
                            "group_id": stable_id,
                            "action": "added",
                            "agent_id": local_hex,
                            "role": role,
                            "state_revision": curr.state_revision,
                            "roster_revision": curr.roster_revision,
                        }),
                    );
                }
                refresh_join_status_for_group(state, &stable_id).await;
                if curr.has_active_member(&local_hex) {
                    clear_pending_open_joins_for_group(state, &stable_id);
                }
            }
            (Some((_, prev)), Some((curr_key, curr))) => {
                if curr.has_active_member(&local_hex)
                    && curr.policy.confidentiality
                        == x0x::groups::GroupConfidentiality::MlsEncrypted
                    && !curr.withdrawn
                {
                    notify_secure_group_listener(state);
                }

                for req in prev.join_requests.values() {
                    if !req.requester_agent_id.eq_ignore_ascii_case(&local_hex) || !req.is_pending()
                    {
                        continue;
                    }
                    let after_status = curr.join_requests.get(&req.request_id).map(|r| r.status);
                    if after_status == Some(x0x::groups::JoinRequestStatus::Rejected) {
                        emit_broadcast(
                            state,
                            GROUP_JOIN_REQUEST_OUTCOME_EVENT,
                            serde_json::json!({
                                "group_id": stable_id,
                                "mls_group_id": curr.mls_group_id,
                                "request_id": req.request_id,
                                "outcome": "rejected",
                                "reason": serde_json::Value::Null,
                                "retryable": false,
                            }),
                        );
                    } else if after_status == Some(x0x::groups::JoinRequestStatus::Approved) {
                        emit_broadcast(
                            state,
                            GROUP_JOIN_REQUEST_OUTCOME_EVENT,
                            serde_json::json!({
                                "group_id": stable_id,
                                "mls_group_id": curr.mls_group_id,
                                "request_id": req.request_id,
                                "outcome": "approved",
                                "reason": serde_json::Value::Null,
                                "retryable": false,
                            }),
                        );
                    }
                }

                emit_member_diffs(state, &stable_id, prev, curr, &local_hex, &apply_ctx);
                emit_group_update_diffs(state, &stable_id, prev, curr);

                if curr.policy.confidentiality == x0x::groups::GroupConfidentiality::MlsEncrypted
                    && !curr.withdrawn
                {
                    let holds_tk = treekem_map_holds_keys(
                        &treekem_keys
                            .iter()
                            .map(|k| (k.clone(), ()))
                            .collect::<HashMap<_, _>>(),
                        curr_key,
                        curr,
                    );
                    match curr.secure_plane {
                        x0x::mls::SecureGroupPlane::TreeKem => {
                            if holds_tk && prev.secret_epoch != curr.secret_epoch {
                                emit_treekem_epoch_changed(state, curr);
                            }
                        }
                        x0x::mls::SecureGroupPlane::Gss => {
                            if prev.shared_secret.is_none() && curr.shared_secret.is_some() {
                                if curr.has_active_member(&local_hex) {
                                    ensure_join_tracking_if_untracked(
                                        state,
                                        &stable_id,
                                        &curr.mls_group_id,
                                    );
                                }
                                emit_broadcast(
                                    state,
                                    GROUP_KEYS_READY_EVENT,
                                    serde_json::json!({
                                        "group_id": stable_id,
                                        "mls_group_id": curr.mls_group_id,
                                        "secure_plane": "gss",
                                        "secret_epoch": curr.secret_epoch,
                                        "keys_state": "ready",
                                    }),
                                );
                            } else if prev.secret_epoch != curr.secret_epoch {
                                let ks = if curr.shared_secret.is_some() {
                                    "ready"
                                } else {
                                    "awaiting_keys"
                                };
                                emit_broadcast(
                                    state,
                                    GROUP_EPOCH_CHANGED_EVENT,
                                    serde_json::json!({
                                        "group_id": stable_id,
                                        "secure_plane": "gss",
                                        "secret_epoch": curr.secret_epoch,
                                        "keys_state": ks,
                                    }),
                                );
                            }
                        }
                        x0x::mls::SecureGroupPlane::Unknown => {}
                    }
                }

                refresh_join_status_for_group(state, &stable_id).await;
                if curr.has_active_member(&local_hex) {
                    clear_pending_open_joins_for_group(state, &stable_id);
                }
            }
        }
    }
}

fn find_invite_origin_for_member(
    state: &AppState,
    stable_id: &str,
    prev: &x0x::groups::GroupInfo,
    curr: &x0x::groups::GroupInfo,
    agent_id: &str,
    local_hex: &str,
    apply_ctx: &ApplyLifecycleContext,
) -> Option<(String, String)> {
    for (secret, rec) in &curr.issued_invites {
        let newly_consumed = rec
            .consumed_by
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(agent_id))
            && !prev
                .issued_invites
                .get(secret)
                .and_then(|p| p.consumed_by.as_deref())
                .is_some_and(|c| c.eq_ignore_ascii_case(agent_id));
        if newly_consumed {
            let inviter = curr
                .members_v2
                .get(agent_id)
                .and_then(|m| m.added_by.clone())
                .unwrap_or_else(|| local_hex.to_string());
            return Some((invite_id_from_secret(secret), inviter));
        }
    }

    if let Some(origin) = apply_ctx.invite_redemption.as_ref() {
        if origin.agent_id.eq_ignore_ascii_case(agent_id) {
            return Some((origin.invite_id.clone(), origin.inviter.clone()));
        }
    }

    if agent_id.eq_ignore_ascii_case(local_hex) {
        let attempts = state
            .pending_join_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(attempt) = [stable_id, curr.mls_group_id.as_str()]
            .into_iter()
            .find_map(|g| attempts.get(&join_result_key(g, local_hex)))
        {
            if let Some(resend) = attempt.stored_resend.as_ref() {
                if let super::NamedGroupMetadataEvent::MemberJoined {
                    invite_secret,
                    inviter_agent_id,
                    ..
                } = &resend.event
                {
                    if !invite_secret.is_empty() {
                        return Some((
                            invite_id_from_secret(invite_secret),
                            inviter_agent_id.clone(),
                        ));
                    }
                }
            }
        }
    }

    None
}

fn emit_member_diffs(
    state: &AppState,
    stable_id: &str,
    prev: &x0x::groups::GroupInfo,
    curr: &x0x::groups::GroupInfo,
    local_hex: &str,
    apply_ctx: &ApplyLifecycleContext,
) {
    use x0x::groups::GroupMemberState;

    let agent_ids: BTreeSet<&String> = prev
        .members_v2
        .keys()
        .chain(curr.members_v2.keys())
        .collect();

    for agent_id in agent_ids {
        let prev_m = prev
            .members_v2
            .get(agent_id)
            .filter(|_| !prev.join_seat_key_marker_only(agent_id));
        let curr_m = curr
            .members_v2
            .get(agent_id)
            .filter(|_| !curr.join_seat_key_marker_only(agent_id));

        let prev_state = prev_m.map(|m| m.state);
        let curr_state = curr_m.map(|m| m.state);

        match (prev_state, curr_state) {
            (prev_s, Some(GroupMemberState::Active))
                if prev_s != Some(GroupMemberState::Active) =>
            {
                let Some(cm) = curr_m else { continue };
                let is_unban = prev_s == Some(GroupMemberState::Banned) && cm.removed_by.is_none();
                let is_reseat = apply_ctx
                    .reseat_subject
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(agent_id));

                let action = if is_unban {
                    "unbanned"
                } else if is_reseat {
                    "reseated"
                } else {
                    "added"
                };

                let mut payload = serde_json::json!({
                    "group_id": stable_id,
                    "action": action,
                    "agent_id": agent_id,
                    "role": cm.role,
                    "state_revision": curr.state_revision,
                    "roster_revision": curr.roster_revision,
                });

                if action == "added" {
                    if let Some((invite_id, inviter)) = find_invite_origin_for_member(
                        state, stable_id, prev, curr, agent_id, local_hex, apply_ctx,
                    ) {
                        payload["origin"] = serde_json::Value::String("invite".to_string());
                        payload["invite_id"] = serde_json::Value::String(invite_id);
                        payload["inviter"] = serde_json::Value::String(inviter);
                    }
                }

                emit_broadcast(state, GROUP_MEMBER_CHANGED_EVENT, payload);
            }
            (Some(GroupMemberState::Active), Some(GroupMemberState::Removed) | None) => {
                emit_broadcast(
                    state,
                    GROUP_MEMBER_CHANGED_EVENT,
                    serde_json::json!({
                        "group_id": stable_id,
                        "action": "removed",
                        "agent_id": agent_id,
                        "state_revision": curr.state_revision,
                        "roster_revision": curr.roster_revision,
                    }),
                );
            }
            (prev_s, Some(GroupMemberState::Banned))
                if prev_s != Some(GroupMemberState::Banned) =>
            {
                emit_broadcast(
                    state,
                    GROUP_MEMBER_CHANGED_EVENT,
                    serde_json::json!({
                        "group_id": stable_id,
                        "action": "banned",
                        "agent_id": agent_id,
                        "state_revision": curr.state_revision,
                        "roster_revision": curr.roster_revision,
                    }),
                );
            }
            (Some(GroupMemberState::Banned), Some(GroupMemberState::Removed)) => {
                emit_broadcast(
                    state,
                    GROUP_MEMBER_CHANGED_EVENT,
                    serde_json::json!({
                        "group_id": stable_id,
                        "action": "unbanned",
                        "agent_id": agent_id,
                        "state_revision": curr.state_revision,
                        "roster_revision": curr.roster_revision,
                    }),
                );
            }
            (Some(GroupMemberState::Active), Some(GroupMemberState::Active)) => {
                if let (Some(pm), Some(cm)) = (prev_m, curr_m) {
                    if pm.role != cm.role {
                        emit_broadcast(
                            state,
                            GROUP_MEMBER_CHANGED_EVENT,
                            serde_json::json!({
                                "group_id": stable_id,
                                "action": "role_changed",
                                "agent_id": agent_id,
                                "old_role": pm.role,
                                "role": cm.role,
                                "state_revision": curr.state_revision,
                                "roster_revision": curr.roster_revision,
                            }),
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn emit_group_update_diffs(
    state: &AppState,
    stable_id: &str,
    prev: &x0x::groups::GroupInfo,
    curr: &x0x::groups::GroupInfo,
) {
    if !prev.withdrawn && curr.withdrawn {
        emit_broadcast(
            state,
            GROUP_UPDATED_EVENT,
            serde_json::json!({
                "group_id": stable_id,
                "kind": "withdrawn",
                "withdrawn": true,
                "state_revision": curr.state_revision,
            }),
        );
    }
    if !prev.is_fork_quarantined() && curr.is_fork_quarantined() {
        emit_broadcast(
            state,
            GROUP_UPDATED_EVENT,
            serde_json::json!({
                "group_id": stable_id,
                "kind": "quarantined",
                "fork_quarantined": true,
                "state_revision": curr.state_revision,
            }),
        );
    } else if prev.is_fork_quarantined() && !curr.is_fork_quarantined() {
        emit_broadcast(
            state,
            GROUP_UPDATED_EVENT,
            serde_json::json!({
                "group_id": stable_id,
                "kind": "quarantine_cleared",
                "fork_quarantined": false,
                "state_revision": curr.state_revision,
            }),
        );
    }
    if prev.policy != curr.policy {
        emit_broadcast(
            state,
            GROUP_UPDATED_EVENT,
            serde_json::json!({
                "group_id": stable_id,
                "kind": "policy",
                "policy": curr.policy,
                "policy_revision": curr.policy_revision,
                "state_revision": curr.state_revision,
            }),
        );
    }
    if prev.name != curr.name
        || prev.description != curr.description
        || prev.tags != curr.tags
        || prev.avatar_url != curr.avatar_url
        || prev.banner_url != curr.banner_url
    {
        emit_broadcast(
            state,
            GROUP_UPDATED_EVENT,
            serde_json::json!({
                "group_id": stable_id,
                "kind": "metadata",
                "name": curr.name,
                "description": curr.description,
                "state_revision": curr.state_revision,
            }),
        );
    }
}

/// Project a `group.*` broadcast event onto `GET /rider/events` for a rider
/// explicitly granted that group, redacting fields riders are forbidden to read
/// on `GET /groups/:id` and `GET /groups/:id/members` (ADR-0039).
pub(in crate::server) async fn project_group_lifecycle_event_for_rider(
    state: &AppState,
    record: &RiderTokenRecord,
    event: &SseEvent,
) -> Option<SseEvent> {
    if !matches!(
        event.event_type.as_str(),
        GROUP_JOIN_STATUS_EVENT
            | GROUP_KEYS_READY_EVENT
            | GROUP_EPOCH_CHANGED_EVENT
            | GROUP_JOIN_REQUEST_OUTCOME_EVENT
            | GROUP_MEMBER_CHANGED_EVENT
            | GROUP_UPDATED_EVENT
    ) {
        return None;
    }
    if event
        .data
        .get("secure_plane")
        .and_then(|v| v.as_str())
        .is_some_and(|p| p == "mls")
    {
        return None;
    }
    let raw_gid = event.data.get("group_id").and_then(|v| v.as_str())?;
    let granted = if record.groups.iter().any(|g| g == raw_gid) {
        true
    } else {
        let groups = state.named_groups.read().await;
        crate::server::resolve_group_entry_locked(&groups, raw_gid).is_some_and(|(key, info)| {
            record
                .groups
                .iter()
                .any(|g| g == key || g == info.stable_group_id() || g == &info.mls_group_id)
        })
    };
    if !granted {
        return None;
    }

    match event.event_type.as_str() {
        GROUP_JOIN_STATUS_EVENT
        | GROUP_KEYS_READY_EVENT
        | GROUP_EPOCH_CHANGED_EVENT
        | GROUP_JOIN_REQUEST_OUTCOME_EVENT => Some(event.clone()),
        GROUP_UPDATED_EVENT => {
            let kind = event.data.get("kind").and_then(|v| v.as_str())?;
            let mut data = serde_json::json!({
                "group_id": raw_gid,
                "kind": kind,
                "state_revision": event.data.get("state_revision").cloned().unwrap_or(serde_json::Value::Null),
            });
            if let Some(w) = event.data.get("withdrawn") {
                data["withdrawn"] = w.clone();
            }
            if let Some(fq) = event.data.get("fork_quarantined") {
                data["fork_quarantined"] = fq.clone();
            }
            Some(SseEvent {
                event_type: event.event_type.clone(),
                data,
            })
        }
        GROUP_MEMBER_CHANGED_EVENT => {
            let target = event.data.get("agent_id").and_then(|v| v.as_str())?;
            let local_hex = hex::encode(state.agent.agent_id().as_bytes());
            if !target.eq_ignore_ascii_case(&local_hex)
                && !target.eq_ignore_ascii_case(&record.sub_agent_id)
            {
                return None;
            }
            let mut data = serde_json::json!({
                "group_id": raw_gid,
                "action": event.data.get("action").cloned().unwrap_or(serde_json::Value::Null),
                "agent_id": target,
                "state_revision": event.data.get("state_revision").cloned().unwrap_or(serde_json::Value::Null),
                "roster_revision": event.data.get("roster_revision").cloned().unwrap_or(serde_json::Value::Null),
            });
            if let Some(role) = event.data.get("role") {
                data["role"] = role.clone();
            }
            Some(SseEvent {
                event_type: event.event_type.clone(),
                data,
            })
        }
        _ => None,
    }
}
