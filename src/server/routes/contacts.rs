//! Contact route handlers (`category: "contacts"`) for the x0x daemon:
//! `/contacts` CRUD, `/contacts/trust`, `/contacts/prune`,
//! `/contacts/:agent_id/revoke`, `/contacts/:agent_id/revocations`,
//! `/contacts/:agent_id/dm-allow`.
//!
//! Extracted verbatim from `server/mod.rs` (#125 / WS1.4 routes-1).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate as x0x;

use super::super::state::AppState;
use super::super::{api_error, not_found, parse_agent_id_hex};
use crate::contacts::{DmAllowError, IdentityType, TrustLevel};
use crate::dm_admission::DmAcceptReason;
use crate::owner_trust::NonblockingEval;
use crate::trust::TrustDecision;

/// Re-evaluate attribution after a contact add, change, or delete.
///
/// The contact bit is re-read on each attempt. The probe does not run
/// while the contacts lock is held. Group membership and a live grant
/// still protect the peer when the contact itself does not.
pub(in crate::server) async fn sync_contact_relationship(
    state: &Arc<AppState>,
    agent_id: x0x::identity::AgentId,
) {
    crate::dm_inbox::with_contact_standing(
        &state.agent.authenticated_machine_bindings(),
        &state.contacts,
        agent_id,
        |_| (),
    )
    .await;
    drop_queued_sends_if_blocked(state, agent_id).await;
}

/// #1109: a blocked or revoked contact gets no queued send. Its held
/// obligations end as `failed` (`recipient_blocked`). The worker also
/// checks before each attempt, so a block set elsewhere is caught too.
pub(in crate::server) async fn drop_queued_sends_if_blocked(
    state: &AppState,
    agent_id: x0x::identity::AgentId,
) {
    let blocked = {
        let contacts = state.contacts.read().await;
        contacts.trust_level(&agent_id) == TrustLevel::Blocked || contacts.is_revoked(&agent_id)
    };
    if blocked {
        state.file_requests.remove_for_sender(&agent_id);
        // The periodic sweep retries this for a blocked or revoked agent.
        if let Err(error) = purge_connect_requests(state, agent_id).await {
            tracing::warn!(%error, "cannot purge the contact requests of a blocked contact");
        }
        let dropped = state
            .direct_send_outbox
            .drop_recipient(&agent_id, super::direct_outbox::RECIPIENT_BLOCKED)
            .await;
        if dropped > 0 {
            tracing::info!(
                dropped,
                "#1109: dropped queued direct sends to a blocked contact"
            );
        }
    }
}

/// Forget the contact requests exchanged with an agent that lost its access, so
/// that a late accept cannot give the access back.
async fn purge_connect_requests(
    state: &AppState,
    agent_id: x0x::identity::AgentId,
) -> Result<(), x0x::connect_requests::ConnectError> {
    use x0x::connect_requests::ConnectError;
    match state.agent.purge_connect_requests(agent_id).await {
        Err(ConnectError::NotInstalled) => Ok(()),
        purged => purged,
    }
}

pub(super) async fn maybe_release_queued_dms(
    state: &Arc<AppState>,
    actor: Option<&axum::extract::Extension<crate::server::rider_auth::ActorContext>>,
    agent_id: x0x::identity::AgentId,
    requested_trusted: bool,
) -> usize {
    if !requested_trusted || !actor.is_some_and(|axum::extract::Extension(a)| a.is_durable_owner())
    {
        return 0;
    }
    // Re-check stored trust: revoked keys are forced to Blocked by ContactStore.
    if state.contacts.read().await.trust_level(&agent_id) != TrustLevel::Trusted {
        return 0;
    }
    super::direct::release_queued_dms_for_trusted_sender(state, agent_id).await
}

/// Give the contact `agent_id` the machine record that its next identity
/// announcement would give it.
///
/// An announcement does not create a contact (#2384), so an agent that the
/// owner has just made a contact has no machine record yet. The discovery
/// cache names its machine: from its last authenticated announcement, or
/// from a card that the owner imported. Any other agent is left as it is.
pub(in crate::server) async fn seed_contact_machine(
    state: &AppState,
    agent_id: x0x::identity::AgentId,
) {
    let machine = {
        let cache = state.agent.identity_discovery_cache();
        let cache = cache.read().await;
        cache.get(&agent_id).map(|seen| seen.machine_id)
    };
    if let Some(machine) = machine.filter(|machine| machine.0 != [0; 32]) {
        let mut contacts = state.contacts.write().await;
        if contacts.contains(&agent_id) {
            contacts.add_machine(&agent_id, x0x::contacts::MachineRecord::new(machine, None));
        }
    }
}

/// Make `agent_id` a contact because this daemon sent it a direct message
/// or the owner accepted one from it (#2384).
///
/// A new contact is `Unknown`: a direct message is not a trust decision.
/// The daemon's own agent is never a contact (#145).
pub(in crate::server) async fn note_dm_interaction(
    state: &AppState,
    agent_id: x0x::identity::AgentId,
) {
    if agent_id == state.agent.agent_id() {
        return;
    }
    {
        let contacts = state.contacts.read().await;
        if contacts.contains(&agent_id) && contacts.has_interaction(&agent_id) {
            return;
        }
    }
    state.contacts.write().await.note_interaction(&agent_id);
    seed_contact_machine(state, agent_id).await;
}

/// The members of `candidates` with no machine record that names a revoked
/// machine.
///
/// The DM inbox refuses an unattested message from an agent that it can
/// link to a revoked machine (#1659). After a restart, a contact's machine
/// record can be the only such link, so a prune keeps that contact.
async fn without_revoked_machine(
    state: &AppState,
    candidates: Vec<x0x::identity::AgentId>,
) -> Vec<x0x::identity::AgentId> {
    let machines: Vec<(x0x::identity::AgentId, Vec<x0x::identity::MachineId>)> = {
        let contacts = state.contacts.read().await;
        candidates
            .into_iter()
            .map(|agent| {
                let machines = contacts
                    .machines(&agent)
                    .iter()
                    .map(|record| record.machine_id)
                    .collect();
                (agent, machines)
            })
            .collect()
    };
    let revoked = state.agent.revocation_set();
    let revoked = revoked.read().await;
    machines
        .into_iter()
        .filter(|(_, machines)| {
            !machines
                .iter()
                .any(|machine| revoked.is_machine_revoked(machine))
        })
        .map(|(agent, _)| agent)
        .collect()
}

/// The members of `candidates` that have no direct-message history.
///
/// The contact store records an interaction only for a message that a
/// daemon with #2384 handled. For an older one, the history rows are the
/// only record.
async fn without_dm_history(
    state: &AppState,
    candidates: Vec<x0x::identity::AgentId>,
) -> Result<Vec<x0x::identity::AgentId>, String> {
    let Some(history) = state.agent.history() else {
        return Ok(candidates);
    };
    let history = history.clone();
    tokio::task::spawn_blocking(move || {
        let mut kept = Vec::with_capacity(candidates.len());
        for agent in candidates {
            let rows = history
                .query(&x0x::history::HistoryQuery {
                    scope: Some(x0x::history::Scope::Dm(hex::encode(agent.0))),
                    limit: 1,
                    ..Default::default()
                })
                .map_err(|e| format!("history query: {e}"))?;
            if rows.is_empty() {
                kept.push(agent);
            }
        }
        Ok(kept)
    })
    .await
    .map_err(|e| format!("history query task: {e}"))?
}

/// The one-time removal of the contacts that identity announcements created
/// on a daemon older than #2384.
///
/// It runs at the first start with this rule and never again: the contacts
/// file records that it ran. It removes only what
/// [`x0x::contacts::ContactStore::prune_candidates`] lists and that has no
/// revoked machine and no direct-message history. A daemon that keeps no
/// direct-message history cannot tell which `Unknown` contacts it messaged,
/// so it removes nothing here; the owner can review them with
/// `POST /contacts/prune`.
pub(in crate::server) async fn prune_announce_contacts_once(state: &AppState) {
    if state.contacts.read().await.announce_prune_done() {
        return;
    }
    let records_dms = state
        .agent
        .history()
        .is_some_and(|history| !history.policy().suppresses_ordinary_dms());
    if !records_dms {
        tracing::info!(
            "contacts: the one-time removal of announce-created contacts did not run, because this daemon keeps no direct-message history; review them with POST /contacts/prune"
        );
        return;
    }
    let listed = state.contacts.read().await.prune_candidates(None);
    let listed_count = listed.len();
    let unrevoked = without_revoked_machine(state, listed).await;
    let unrevoked_count = unrevoked.len();
    let candidates = match without_dm_history(state, unrevoked).await {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::warn!(
                %error,
                "contacts: the one-time removal of announce-created contacts did not run; it runs again at the next start"
            );
            return;
        }
    };
    let (removed, remaining) = {
        let mut store = state.contacts.write().await;
        let removed = store.prune(&candidates, None);
        store.mark_announce_prune_done();
        (removed, store.len())
    };
    tracing::info!(
        removed,
        kept_with_revoked_machine = listed_count - unrevoked_count,
        kept_with_dm_history = unrevoked_count - candidates.len(),
        remaining,
        "contacts: removed the Unknown contacts that identity announcements created (#2384); this runs once"
    );
}

/// POST /contacts/prune request body.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct PruneContactsRequest {
    /// Report the candidates and remove nothing. Defaults to `true`.
    dry_run: Option<bool>,
    /// Keep a contact that was added less than this many seconds ago.
    older_than_secs: Option<u64>,
}

/// POST /contacts/prune — remove the contacts that hold nothing the owner
/// or a direct message put there (durable owner token only).
///
/// A candidate is `Unknown`, with no label, no trust or identity-type
/// change, no pinned, labelled or revoked machine, no imported card, no
/// revocation, no recorded interaction and no direct-message history.
/// `candidates` is their count, `removed` the number this call removed (`0`
/// for a dry run), and `remaining` the number of contacts in the store after
/// the call.
pub(in crate::server) async fn prune_contacts(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    body: axum::body::Bytes,
) -> axum::response::Response {
    if let Some(refusal) = not_durable_owner(&actor) {
        return refusal;
    }
    let req: PruneContactsRequest = if body.iter().all(u8::is_ascii_whitespace) {
        PruneContactsRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(req) => req,
            Err(e) => {
                return super::super::api_error(
                    StatusCode::BAD_REQUEST,
                    format!("invalid JSON request body: {e}"),
                )
                .into_response();
            }
        }
    };
    let dry_run = req.dry_run.unwrap_or(true);

    let listed = state
        .contacts
        .read()
        .await
        .prune_candidates(req.older_than_secs);
    let unrevoked = without_revoked_machine(&state, listed).await;
    let candidates = match without_dm_history(&state, unrevoked).await {
        Ok(candidates) => candidates,
        Err(error) => {
            return super::super::api_error(StatusCode::INTERNAL_SERVER_ERROR, error)
                .into_response();
        }
    };
    let (removed, remaining) = if dry_run {
        (0, state.contacts.read().await.len())
    } else {
        let mut store = state.contacts.write().await;
        let removed = store.prune(&candidates, req.older_than_secs);
        (removed, store.len())
    };
    if removed > 0 {
        tracing::info!(
            removed,
            remaining,
            "contacts: pruned by POST /contacts/prune"
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "candidates": candidates.len(),
            "removed": removed,
            "remaining": remaining,
            "dry_run": dry_run,
        })),
    )
        .into_response()
}

/// POST /contacts request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct AddContactRequest {
    /// Agent ID as 64-character hex string.
    agent_id: String,
    /// Trust level: "blocked", "unknown", "known", or "trusted".
    /// Defaults to "known" when omitted.
    #[serde(default = "default_trust_level")]
    trust_level: String,
    /// Optional human-readable label.
    label: Option<String>,
}

pub(in crate::server) fn default_trust_level() -> String {
    "known".to_string()
}

/// PATCH /contacts/:agent_id request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct UpdateContactRequest {
    /// New trust level: "blocked", "unknown", "known", or "trusted".
    trust_level: Option<String>,
    /// New identity type: "anonymous", "known", "trusted", or "pinned".
    identity_type: Option<String>,
    /// New local label. An empty string clears the label.
    label: Option<String>,
}

/// POST /contacts/trust request body (quick trust shorthand).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::server) struct QuickTrustRequest {
    /// Agent ID as 64-character hex string.
    agent_id: String,
    /// Trust level: "blocked", "unknown", "known", or "trusted".
    level: String,
}

/// GET /contacts — list all contacts with trust levels.
pub(in crate::server) async fn list_contacts(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let contacts: Vec<x0x::contacts::Contact> = state
        .contacts
        .read()
        .await
        .list()
        .into_iter()
        .cloned()
        .collect();
    let mut entries = Vec::with_capacity(contacts.len());
    let mut evidence_busy = false;
    let discovery_snapshot: std::collections::HashMap<
        x0x::identity::AgentId,
        x0x::DiscoveredAgent,
    > = {
        let cache = state.agent.identity_discovery_cache();
        let cache = cache.read().await;
        contacts
            .iter()
            .filter_map(|c| {
                cache
                    .get(&c.agent_id)
                    .cloned()
                    .map(|seen| (c.agent_id, seen))
            })
            .collect()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let revoked_agents: std::collections::HashSet<x0x::identity::AgentId> = {
        let revocations = state.agent.revocation_set();
        let set = revocations.read().await;
        contacts
            .iter()
            .filter(|c| set.is_agent_revoked(&c.agent_id))
            .map(|c| c.agent_id)
            .collect()
    };
    for c in contacts {
        // One busy read can take the whole evidence budget, so the rest of
        // the list must not each wait for it again.
        let standing = if evidence_busy {
            DmStanding::EvidenceBusy
        } else {
            dm_standing(&state, &c.agent_id).await
        };
        evidence_busy |= standing == DmStanding::EvidenceBusy;
        let seen = discovery_snapshot.get(&c.agent_id);
        let self_name = seen
            .and_then(|s| s.self_name.clone())
            .filter(|s| !s.trim().is_empty());
        let user_id_raw = seen.and_then(|s| s.user_id);
        let user_id = user_id_raw.map(|u| hex::encode(u.as_bytes()));
        let machine_id = seen
            .map(|s| s.machine_id)
            .filter(|m| m.0 != [0u8; 32])
            .map(|m| hex::encode(m.0));
        let owner_label = match (user_id_raw, seen.and_then(|s| s.agent_certificate.as_ref())) {
            (Some(uid), Some(cert))
                if x0x::owner_trust::certificate_chains_to_owner(
                    &uid,
                    &c.agent_id,
                    cert,
                    revoked_agents.contains(&c.agent_id),
                    now,
                ) =>
            {
                state.names.label_for(&uid).await.ok().flatten()
            }
            _ => None,
        };
        entries.push(ContactEntry {
            agent_id: hex::encode(c.agent_id.0),
            trust_level: c.trust_level.to_string(),
            identity_type: c.identity_type.to_string(),
            label: c.label,
            added_at: c.added_at,
            last_seen: c.last_seen,
            dm_allowed: standing.allows_dm(),
            dm_standing: standing,
            self_name,
            user_id,
            machine_id,
            owner_label,
        });
    }
    Json(serde_json::json!({ "ok": true, "contacts": entries }))
}

/// POST /contacts — add a new contact.
pub(in crate::server) async fn add_contact(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::extract::Extension<crate::server::rider_auth::ActorContext>>,
    Json(req): Json<AddContactRequest>,
) -> impl IntoResponse {
    let agent_id = match parse_agent_id_hex(&req.agent_id) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    let trust_level: TrustLevel = match req.trust_level.parse() {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let contact = x0x::contacts::Contact {
        agent_id,
        trust_level,
        label: req.label,
        added_at: now,
        last_seen: None,
        identity_type: x0x::contacts::IdentityType::default(),
        machines: Vec::new(),
        dm_capabilities: None,
    };

    state.contacts.write().await.add_with_local_label(contact);
    seed_contact_machine(&state, agent_id).await;
    sync_contact_relationship(&state, agent_id).await;
    let released = maybe_release_queued_dms(
        &state,
        actor.as_ref(),
        agent_id,
        trust_level == TrustLevel::Trusted,
    )
    .await;

    let mut body = serde_json::json!({ "ok": true, "agent_id": hex::encode(agent_id.0) });
    if released > 0 {
        body["released_queued_dms"] = serde_json::json!(released);
    }

    (StatusCode::CREATED, Json(body))
}

/// PATCH /contacts/:agent_id — update trust level and/or identity type for a contact.
pub(in crate::server) async fn update_contact(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::extract::Extension<crate::server::rider_auth::ActorContext>>,
    Path(agent_id_hex): Path<String>,
    Json(req): Json<UpdateContactRequest>,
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

    let mut store = state.contacts.write().await;

    let trust_level = if let Some(ref tl_str) = req.trust_level {
        match tl_str.parse::<TrustLevel>() {
            Ok(level) => Some(level),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": e })),
                );
            }
        }
    } else {
        None
    };
    let identity_type = if let Some(ref it_str) = req.identity_type {
        match it_str.parse::<IdentityType>() {
            Ok(kind) => Some(kind),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": e })),
                );
            }
        }
    } else {
        None
    };

    let validated_label = if let Some(ref raw) = req.label {
        match x0x::contacts::validate_contact_label(raw) {
            Ok(cleaned) => Some(cleaned),
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "ok": false, "error": e })),
                );
            }
        }
    } else {
        None
    };

    if let Some(trust_level) = trust_level {
        store.set_trust(&agent_id, trust_level);
    }
    if let Some(identity_type) = identity_type {
        store.set_identity_type(&agent_id, identity_type);
    }
    if let Some(label) = validated_label {
        if let Err(e) = store.set_label(&agent_id, label) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    }

    drop(store);
    seed_contact_machine(&state, agent_id).await;
    sync_contact_relationship(&state, agent_id).await;
    let released = maybe_release_queued_dms(
        &state,
        actor.as_ref(),
        agent_id,
        trust_level == Some(TrustLevel::Trusted),
    )
    .await;

    let mut body = serde_json::json!({ "ok": true });
    if released > 0 {
        body["released_queued_dms"] = serde_json::json!(released);
    }

    (StatusCode::OK, Json(body))
}

/// DELETE /contacts/:agent_id — remove a contact.
pub(in crate::server) async fn delete_contact(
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

    let exists = state.contacts.read().await.get(&agent_id).is_some();
    if !exists {
        return not_found("contact not found");
    }
    if let Err(error) = purge_connect_requests(&state, agent_id).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "ok": false,
                "error": format!(
                    "cannot remove the open contact requests; the contact is still present; retry: {error}"
                ),
            })),
        );
    }
    let removed = state.contacts.write().await.remove(&agent_id);
    if removed.is_some() {
        sync_contact_relationship(&state, agent_id).await;
        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
    } else {
        not_found("contact not found")
    }
}

/// POST /contacts/trust — quick trust shorthand.
pub(in crate::server) async fn quick_trust(
    State(state): State<Arc<AppState>>,
    actor: Option<axum::extract::Extension<crate::server::rider_auth::ActorContext>>,
    Json(req): Json<QuickTrustRequest>,
) -> impl IntoResponse {
    let agent_id = match parse_agent_id_hex(&req.agent_id) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    let trust_level: TrustLevel = match req.level.parse() {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": e })),
            );
        }
    };

    state
        .contacts
        .write()
        .await
        .set_trust(&agent_id, trust_level);
    seed_contact_machine(&state, agent_id).await;
    sync_contact_relationship(&state, agent_id).await;
    let released = maybe_release_queued_dms(
        &state,
        actor.as_ref(),
        agent_id,
        trust_level == TrustLevel::Trusted,
    )
    .await;

    let mut body = serde_json::json!({ "ok": true });
    if released > 0 {
        body["released_queued_dms"] = serde_json::json!(released);
    }

    (StatusCode::OK, Json(body))
}

/// POST /contacts/:agent_id/revoke — permanently revoke an agent's key.
pub(in crate::server) async fn revoke_contact(
    State(state): State<Arc<AppState>>,
    Path(agent_id_hex): Path<String>,
    Json(req): Json<RevokeContactRequest>,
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

    let mut store = state.contacts.write().await;
    store.revoke(&agent_id, &req.reason);
    drop(store);
    seed_contact_machine(&state, agent_id).await;
    sync_contact_relationship(&state, agent_id).await;
    (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
}

/// GET /contacts/:agent_id/revocations — list revocation records.
pub(in crate::server) async fn list_revocations(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let store = state.contacts.read().await;
    let revocations: Vec<serde_json::Value> = store
        .revocations()
        .iter()
        .map(|r| {
            serde_json::json!({
                "agent_id": hex::encode(r.agent_id.0),
                "reason": r.reason,
                "timestamp": r.timestamp,
                "revoker_id": r.revoker_id.map(|id| hex::encode(id.0))
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "revocations": revocations })),
    )
}

/// Contact entry for API responses.
#[derive(Debug, Serialize)]
pub(in crate::server) struct ContactEntry {
    agent_id: String,
    trust_level: String,
    identity_type: String,
    label: Option<String>,
    added_at: u64,
    last_seen: Option<u64>,
    /// Whether this daemon delivers direct messages from the contact now.
    dm_allowed: bool,
    dm_standing: DmStanding,
    #[serde(skip_serializing_if = "Option::is_none")]
    self_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_label: Option<String>,
}

/// Why direct messages from a contact are, or are not, delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::server) enum DmStanding {
    SameOwner,
    Trusted,
    ShareGrant,
    /// A local DM-allow record.
    DmAllow,
    /// A local DM-allow record exists, but its owner is not the agent's
    /// verified owner now.
    DmAllowInactive,
    /// Held as a request, or refused.
    None,
    Blocked,
    Revoked,
    /// Pinned, and the machine the agent runs on is not a pinned one.
    MachineMismatch,
    /// The evidence store is loading or contended; ask again.
    EvidenceBusy,
}

impl DmStanding {
    fn allows_dm(self) -> bool {
        matches!(
            self,
            Self::SameOwner | Self::Trusted | Self::ShareGrant | Self::DmAllow
        )
    }
}

/// The standing of `agent` on the DM allow ladder, for the machine that an
/// authority store names or, failing that, the discovery cache.
async fn dm_standing(state: &AppState, agent: &x0x::identity::AgentId) -> DmStanding {
    {
        let contacts = state.contacts.read().await;
        if contacts.is_revoked(agent) {
            return DmStanding::Revoked;
        }
        if contacts.is_blocked(agent) {
            return DmStanding::Blocked;
        }
    }
    let revoked = state.agent.revocation_set();
    if revoked.read().await.is_agent_revoked(agent) {
        return DmStanding::Revoked;
    }
    let owner_trust = state.agent.owner_trust();
    let machine = match candidate_machine(state, agent).await {
        NonblockingEval::Done(machine) => machine,
        NonblockingEval::Busy => return DmStanding::EvidenceBusy,
    };
    let Some(machine) = machine else {
        let contacts = state.contacts.read().await;
        let pinned = contacts
            .get(agent)
            .is_some_and(|c| c.identity_type == IdentityType::Pinned);
        return match contacts.dm_allow(agent) {
            _ if contacts.is_trusted(agent) => DmStanding::Trusted,
            Some(record) if record.owner.is_none() && !pinned => DmStanding::DmAllow,
            Some(_) => DmStanding::DmAllowInactive,
            None => DmStanding::None,
        };
    };
    {
        let revoked = revoked.read().await;
        if revoked.is_machine_revoked(&machine) || revoked.is_binding_revoked(agent, &machine) {
            return DmStanding::Revoked;
        }
    }
    let admission = state
        .agent
        .dm_allow_decision_nonblocking(agent, &machine)
        .await;
    if admission.evidence_busy {
        return DmStanding::EvidenceBusy;
    }
    match (admission.reason, admission.decision) {
        (Some(DmAcceptReason::SameOwner), _) => return DmStanding::SameOwner,
        (Some(DmAcceptReason::Trusted), _) => return DmStanding::Trusted,
        (Some(DmAcceptReason::ShareGrant), _) => return DmStanding::ShareGrant,
        (Some(DmAcceptReason::LocalDmAllow), _) => return DmStanding::DmAllow,
        (None, TrustDecision::RejectBlocked) => return DmStanding::Blocked,
        (None, TrustDecision::RejectMachineMismatch) => return DmStanding::MachineMismatch,
        (None, _) => {}
    }
    if state.contacts.read().await.dm_allow(agent).is_none() {
        return DmStanding::None;
    }
    // A sender proves its machine with each message, so a machine known only
    // from discovery does not make the record inactive.
    match owner_trust
        .local_dm_allow_eval(
            &state.contacts,
            state.agent.identity_discovery_cache().as_ref(),
            revoked.as_ref(),
            agent,
            &machine,
            true,
        )
        .await
    {
        NonblockingEval::Done(true) => DmStanding::DmAllow,
        NonblockingEval::Done(false) => DmStanding::DmAllowInactive,
        NonblockingEval::Busy => DmStanding::EvidenceBusy,
    }
}

/// The machine an authority store names for `agent` or, failing that, the one
/// in the discovery cache. A candidate only: it proves nothing.
async fn candidate_machine(
    state: &AppState,
    agent: &x0x::identity::AgentId,
) -> NonblockingEval<Option<x0x::identity::MachineId>> {
    match state.agent.owner_trust().try_authority_machine(agent).await {
        NonblockingEval::Done(None) => {}
        found => return found,
    }
    let cache = state.agent.identity_discovery_cache();
    let cache = cache.read().await;
    NonblockingEval::Done(
        cache
            .get(agent)
            .map(|seen| seen.machine_id)
            .filter(|machine| machine.0 != [0; 32]),
    )
}

/// The refusal for a caller that does not hold the durable owner token.
pub(super) fn not_durable_owner(
    actor: &crate::server::rider_auth::ActorContext,
) -> Option<axum::response::Response> {
    (!actor.is_durable_owner()).then(|| {
        api_error(
            StatusCode::FORBIDDEN,
            "owner-admin endpoints require the durable API token (not a session token)",
        )
        .into_response()
    })
}

/// POST /contacts/:agent_id/dm-allow — accept direct messages from an agent
/// without trusting it (durable owner token only, #2877).
///
/// It needs no `user.key` and no earlier message from the agent, so two
/// daemons without an owner can start a conversation. The record is bound to
/// the agent's verified owner, if it has one now. Requests that the agent
/// already has in the queue are released.
pub(in crate::server) async fn allow_contact_dm(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Path(agent_id_hex): Path<String>,
) -> axum::response::Response {
    if let Some(refusal) = not_durable_owner(&actor) {
        return refusal;
    }
    let agent_id = match parse_agent_id_hex(&agent_id_hex) {
        Ok(id) => id,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e).into_response(),
    };
    if agent_id == state.agent.agent_id() {
        return api_error(StatusCode::BAD_REQUEST, "this is the daemon's own agent")
            .into_response();
    }
    let revoked = state.agent.revocation_set();
    if revoked.read().await.is_agent_revoked(&agent_id) {
        return api_error(StatusCode::FORBIDDEN, "the agent is revoked").into_response();
    }
    let owner = match candidate_machine(&state, &agent_id).await {
        NonblockingEval::Done(Some(machine)) => {
            state
                .agent
                .owner_trust()
                .try_verified_sender_owner(
                    state.agent.identity_discovery_cache().as_ref(),
                    revoked.as_ref(),
                    &agent_id,
                    &machine,
                )
                .await
        }
        NonblockingEval::Done(None) => NonblockingEval::Done(None),
        NonblockingEval::Busy => NonblockingEval::Busy,
    };
    let NonblockingEval::Done(owner) = owner else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "owner trust evidence is busy; retry",
        )
        .into_response();
    };
    let allowed = state.contacts.write().await.allow_dm(&agent_id, owner);
    if let Err(error) = allowed {
        let status = match error {
            DmAllowError::Blocked => StatusCode::CONFLICT,
            DmAllowError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        return api_error(status, error.to_string()).into_response();
    }
    seed_contact_machine(&state, agent_id).await;
    sync_contact_relationship(&state, agent_id).await;
    let released = super::direct::release_queued_dms_for_dm_allow(&state, agent_id).await;
    let standing = dm_standing(&state, &agent_id).await;

    let mut body = serde_json::json!({
        "ok": true,
        "agent_id": hex::encode(agent_id.0),
        "owner_user_id": owner.map(|owner| hex::encode(owner.0)),
        "dm_allowed": standing.allows_dm(),
        "dm_standing": standing,
    });
    if released > 0 {
        body["released_queued_dms"] = serde_json::json!(released);
    }
    (StatusCode::OK, Json(body)).into_response()
}

/// DELETE /contacts/:agent_id/dm-allow — remove the local DM-allow record
/// (durable owner token only, #2877).
///
/// `dm_standing` in the response names whatever still admits the agent, for
/// example a `Dm` ShareGrant, which `DELETE /grants/:id` revokes.
pub(in crate::server) async fn revoke_contact_dm(
    State(state): State<Arc<AppState>>,
    axum::extract::Extension(actor): axum::extract::Extension<
        crate::server::rider_auth::ActorContext,
    >,
    Path(agent_id_hex): Path<String>,
) -> axum::response::Response {
    if let Some(refusal) = not_durable_owner(&actor) {
        return refusal;
    }
    let agent_id = match parse_agent_id_hex(&agent_id_hex) {
        Ok(id) => id,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e).into_response(),
    };
    let removed = match state.contacts.write().await.remove_dm_allow(&agent_id) {
        Ok(removed) => removed,
        Err(error) => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("cannot save the contacts file: {error}"),
            )
            .into_response();
        }
    };
    if let Err(error) = purge_connect_requests(&state, agent_id).await {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("the record is removed, but not the open contact requests; retry: {error}"),
        )
        .into_response();
    }
    let standing = dm_standing(&state, &agent_id).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "agent_id": hex::encode(agent_id.0),
            "removed": removed,
            "dm_allowed": standing.allows_dm(),
            "dm_standing": standing,
        })),
    )
        .into_response()
}

/// POST /contacts/:agent_id/revoke request body.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct RevokeContactRequest {
    /// Reason for revocation.
    reason: String,
}

#[cfg(test)]
mod tests;
