//! Route handlers (`category: "stores"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::crdt_subscriptions;
use super::super::rider_auth::ActorContext;
use super::super::sse::SseEvent;
use super::super::state::AppState;
use super::super::{
    api_error, api_error_with_reason, bad_request, direct_message_send_config, forbidden,
    not_found, parse_agent_id_hex,
};
use super::named_groups::GROUP_BACKGROUND_PUBLISH_DELAY;
use crate as x0x;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use x0x::contacts::TrustLevel;
use x0x::identity::AgentId;
use x0x::kv::encrypted::KvSecureContext;
use x0x::logging::LogHexId;

const LEGACY_PAGE_SNAPSHOT_MAX_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Debug, Deserialize)]
pub(in crate::server) struct ImportLegacyStoreRequest {
    source_digest: String,
    idempotency_key: String,
}

#[derive(Debug, Serialize)]
struct LegacyStoreCandidate {
    target_group_id: String,
    source_store_id: String,
    topic: String,
    owner: String,
    source_digest: String,
    active_keys: usize,
    keys: Vec<String>,
    ambiguous_group_prefix: bool,
    conflicts: Vec<String>,
    imported: bool,
    import_pending: bool,
    publish_pending: bool,
    publish_accepted: bool,
    import_idempotency_key: Option<String>,
    can_import: bool,
    import_refusal_reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct LegacyDownloadQuery {
    idempotency_key: Option<String>,
}

struct LoadedLegacyStore {
    store: x0x::kv::KvStore,
    store_id_hex: String,
    topic: String,
    owner: AgentId,
    digest: String,
    bytes: Vec<u8>,
}

pub(in crate::server) const KV_STORE_DELTA_DM_PREFIX: &[u8] = b"X0X-KV-DELTA-V1\n";
pub(in crate::server) use x0x::kv::KvStoreDirectDelta;

/// #1041 r2: send JSON FIRST, and fall back to bincode only when JSON
/// encoding fails.
///
/// WHY JSON first: the JSON encoding shipped in 0.37-0.45, and the
/// ordinary shapes (puts, deletes, fresh-name deltas) encode fine as
/// JSON — only a RENAMED store's name clock (`HashMap<PeerId, u64>`,
/// inside the LWW register) is unrepresentable. Always sending bincode
/// would make every 0.45 peer silently drop EVERY fallback delta during
/// a mixed rollout; JSON-first keeps them reading the 99% case and only
/// the rename clock (which they already could not read) moves to
/// bincode.
///
/// The receiver accepts both encodings (bincode first, JSON legacy), so
/// the fallback shape reaches the upgraded peers that can apply it.
fn encode_kv_store_delta_direct_payload(
    store_id: &str,
    peer_id: saorsa_gossip_types::PeerId,
    delta: &x0x::kv::KvStoreDelta,
) -> Result<Vec<u8>, String> {
    let msg = KvStoreDirectDelta {
        store_id: store_id.to_string(),
        peer_id,
        delta: delta.clone(),
    };
    let bytes = serde_json::to_vec(&msg)
        .or_else(|json_error| {
            bincode::serialize(&msg)
                .map_err(|bincode_error| format!("json: {json_error}; bincode: {bincode_error}"))
        })
        .map_err(|e| format!("no encoding fits this delta: {e}"))?;
    let mut payload = Vec::with_capacity(KV_STORE_DELTA_DM_PREFIX.len() + bytes.len());
    payload.extend_from_slice(KV_STORE_DELTA_DM_PREFIX);
    payload.extend_from_slice(&bytes);
    Ok(payload)
}

fn kv_store_delta_direct_delivery_config() -> x0x::dm::DmSendConfig {
    let mut config = direct_message_send_config();
    config.require_gossip = true;
    // #976 / #1964: keep the ACK. A plain store has no anti-entropy after
    // its bootstrap converges, and on the #976 path (the gossip publish
    // failed) this DM is the only copy, so the ACK wait, the retries and
    // the compatibility-bus fallback stay.
    config.require_gossip_ack = true;
    config
}

/// Send one kv-store delta DM; send it a second time, after `retry_delay`,
/// only when the first send returned an error (no ACK in its budget, or a
/// local failure). Returns how many sends ran.
///
/// #1964 / PR #2103: before, every delta went to every contact twice, the
/// second copy 8 s later even when the first was acknowledged.
async fn send_kv_store_delta_with_retry_on_failure<F, Fut, T, E>(
    mut send: F,
    retry_delay: Duration,
    store_id: &str,
    recipient_hex: &str,
) -> usize
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
    E: std::fmt::Display,
{
    match send().await {
        Ok(_) => 1,
        Err(first) => {
            tracing::debug!(
                store_id,
                recipient = %LogHexId::agent(&recipient_hex),
                "kv-store delta DM not acknowledged; one resend after {retry_delay:?}: {first}"
            );
            tokio::time::sleep(retry_delay).await;
            if let Err(e) = send().await {
                tracing::warn!(
                    store_id,
                    recipient = %LogHexId::agent(&recipient_hex),
                    "failed to direct-deliver kv-store delta: {e}"
                );
            }
            2
        }
    }
}

async fn kv_store_delta_direct_recipients(
    state: &AppState,
    handle: &x0x::KvStoreHandle,
) -> Vec<String> {
    let joined_peers = handle.joined_peers();
    if joined_peers.is_empty() {
        return Vec::new();
    }
    let local_agent_id = state.agent.agent_id();
    let contacts = state.contacts.read().await;
    let mut recipients: Vec<String> = joined_peers
        .into_iter()
        .filter(|peer| *peer != local_agent_id)
        .filter_map(|peer| {
            let contact = contacts.get(&peer);
            if contact.is_some_and(|c| c.trust_level == TrustLevel::Blocked) {
                return None;
            }
            let has_inbox_in_caps = state
                .agent
                .capability_store()
                .lookup_binding(&peer)
                .is_some_and(|b| {
                    b.capabilities.gossip_inbox && !b.capabilities.kem_public_key.is_empty()
                });
            let has_inbox_in_contact = contact
                .and_then(|c| c.dm_capabilities.as_ref())
                .is_some_and(|caps| caps.gossip_inbox && !caps.kem_public_key.is_empty());
            if !has_inbox_in_caps && !has_inbox_in_contact {
                return None;
            }
            Some(hex::encode(peer.as_bytes()))
        })
        .collect();
    recipients.sort();
    recipients
}

fn spawn_kv_store_delta_delivery_one(
    state: &AppState,
    recipient_hex: &str,
    store_id: &str,
    peer_id: saorsa_gossip_types::PeerId,
    delta: &x0x::kv::KvStoreDelta,
) {
    let recipient = match parse_agent_id_hex(recipient_hex) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(
                recipient = %LogHexId::agent(&recipient_hex),
                "cannot direct-deliver kv-store delta: invalid recipient id: {e}"
            );
            return;
        }
    };
    let payload = match encode_kv_store_delta_direct_payload(store_id, peer_id, delta) {
        Ok(payload) => payload,
        Err(e) => {
            tracing::warn!(
                store_id,
                "failed to serialize kv-store delta for direct delivery: {e}"
            );
            return;
        }
    };
    let agent = Arc::clone(&state.agent);
    let recipient_label = recipient_hex.to_string();
    let store_label = store_id.to_string();
    // #1274: a copy of a delta the local store has already written, so the
    // task only sends. It is detached (`AppState::spawn_detached`) and the
    // shutdown drain may abort it, which loses no more than a process exit
    // would; the drain does not wait out the resend delay.
    state.spawn_detached(async move {
        send_kv_store_delta_with_retry_on_failure(
            || {
                agent.send_direct_with_config(
                    &recipient,
                    payload.clone(),
                    kv_store_delta_direct_delivery_config(),
                )
            },
            GROUP_BACKGROUND_PUBLISH_DELAY,
            &store_label,
            &recipient_label,
        )
        .await;
    });
}

fn spawn_kv_store_delta_delivery(
    state: &AppState,
    recipients: Vec<String>,
    store_id: &str,
    peer_id: saorsa_gossip_types::PeerId,
    delta: &x0x::kv::KvStoreDelta,
) {
    // One acknowledged DM per recipient; the second copy is sent only when
    // that DM failed (`send_kv_store_delta_with_retry_on_failure`).
    for recipient in recipients {
        spawn_kv_store_delta_delivery_one(state, &recipient, store_id, peer_id, delta);
    }
}

pub(in crate::server) async fn apply_direct_kv_store_delta(
    state: &AppState,
    sender: x0x::identity::AgentId,
    delta_msg: KvStoreDirectDelta,
) {
    let store_id = delta_msg.store_id.clone();
    let handle = {
        let stores = state.kv_stores.read().await;
        stores.get(&store_id).cloned()
    };
    let Some(handle) = handle else {
        tracing::debug!(
            store_id = %store_id,
            sender = %hex::encode(sender.as_bytes()),
            "ignoring direct kv-store delta for unjoined store"
        );
        return;
    };
    if let Err(e) = handle
        .apply_remote_delta(delta_msg.peer_id, &delta_msg.delta, Some(sender))
        .await
    {
        tracing::warn!(
            store_id = %store_id,
            "failed to apply direct kv-store delta: {e}"
        );
    }
}

/// Request body for POST /stores.
///
/// `policy` selects the access policy: `"signed"` (default — owner-only
/// writes), `"append_only"` (owner-only writes AND existing keys are
/// immutable, even to the owner), or `"self_keyed"` (owner-free open
/// directory: any joiner writes only keys prefixed by its own AgentId).
#[derive(Debug, Deserialize)]
pub(in crate::server) struct CreateStoreRequest {
    name: String,
    topic: String,
    policy: Option<String>,
}

/// Request body for PUT /stores/:id/:key.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct PutValueRequest {
    pub(in crate::server) value: String,
    pub(in crate::server) content_type: Option<String>,
}

/// Maximum server-side wait budget for `POST /stores/:id/join` (`wait_ms`).
pub(crate) const MAX_STORE_JOIN_WAIT_MS: u64 = 30_000;

/// Clamp a caller-supplied store-join wait budget to [`MAX_STORE_JOIN_WAIT_MS`].
pub(crate) fn clamp_store_join_wait_ms(wait_ms: u64) -> u64 {
    wait_ms.min(MAX_STORE_JOIN_WAIT_MS)
}

/// Query parameters for POST /stores/:id/join.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct JoinStoreQuery {
    /// Optional server-side wait in milliseconds for initial store sync to
    /// arrive before returning (clamped to 30,000 ms).
    wait_ms: Option<u64>,
}

/// Request body for POST /stores/:id/join.
///
/// `expected_owner` is the optional hex-encoded AgentId of the authoritative
/// owner, supplied out-of-band (the local user/operator is the trust root).
/// Omitting it yields a permanently read-only replica (no permissive
/// fallback) — EXCEPT under `policy: "self_keyed"`, the owner-free directory
/// policy, which requires joining WITHOUT an owner.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct JoinStoreRequest {
    expected_owner: Option<String>,
    /// Optional policy discriminator for the join. `"self_keyed"` selects
    /// the owner-free directory join (no `expected_owner` allowed); any
    /// other value is ignored in favor of the owner-anchored path.
    policy: Option<String>,
    /// Optional server-side wait in milliseconds for initial store sync to
    /// arrive before returning (clamped to 30,000 ms). Default (`None`)
    /// returns immediately without waiting.
    wait_ms: Option<u64>,
}

/// Response entry for GET /stores.
#[derive(Debug, Serialize)]
pub(in crate::server) struct StoreListEntry {
    id: String,
    topic: String,
    /// Hex-encoded anchored owner, or `null` for a read-only no-anchor store.
    owner: Option<String>,
    /// Access policy string.
    policy: String,
    /// Store version.
    version: u64,
    /// Owner-announce policy freshness counter.
    policy_version: u64,
    /// Strongly-typed ownership discriminant.
    ownership_status: x0x::kv::OwnershipStatus,
    /// True while snapshot persistence is failing (local writes refused
    /// until a snapshot succeeds).
    durability_degraded: bool,
    /// #1970: retained-image status of a group store; `null` otherwise.
    image: Option<x0x::kv::ImageStatus>,
}

/// GET /stores
pub(in crate::server) async fn list_kv_stores(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    // Snapshot (id, handle) pairs without holding the read lock across the
    // per-store ownership_info() awaits.
    let pairs: Vec<(String, x0x::KvStoreHandle)> = {
        let stores = state.kv_stores.read().await;
        stores
            .iter()
            .map(|(id, h)| (id.clone(), h.clone()))
            .collect()
    };
    let mut entries = Vec::with_capacity(pairs.len());
    for (id, handle) in pairs {
        let info = handle.ownership_info().await;
        entries.push(StoreListEntry {
            topic: id.clone(),
            id,
            owner: info.owner,
            policy: info.policy,
            version: info.version,
            policy_version: info.policy_version,
            ownership_status: info.ownership_status,
            durability_degraded: info.durability_degraded,
            image: handle.image_status().await,
        });
    }
    Json(serde_json::json!({ "ok": true, "stores": entries }))
}

/// POST /stores
pub(in crate::server) async fn create_kv_store(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateStoreRequest>,
) -> impl IntoResponse {
    let id = req.topic.clone();
    // Resolve the requested access policy before any state is reserved.
    let policy = match req.policy.as_deref() {
        None | Some("signed") => x0x::kv::AccessPolicy::Signed,
        Some("append_only") => x0x::kv::AccessPolicy::AppendOnly,
        Some("self_keyed") => x0x::kv::AccessPolicy::SelfKeyed,
        Some(other) => {
            return bad_request(format!(
            "unsupported policy {other:?}: expected \"signed\", \"append_only\", or \"self_keyed\""
        ))
        }
    };
    // Reserve the entire handle+manifest transaction for this (kind,id) so
    // a concurrent create/rehydrate for the same id cannot interleave handle
    // insertion with failure rollback, or spawn a duplicate listener.
    let reservation =
        crdt_subscriptions::handle_reservation(&state, crdt_subscriptions::KIND_KV_STORE, &id)
            .await;
    let _guard = reservation.lock().await;
    // Under the reservation: if a handle already exists (created by a prior
    // successful request or rehydration), return conflict rather than
    // overwriting it and leaking the existing sync listener.
    if state.kv_stores.read().await.contains_key(&id) {
        return api_error(StatusCode::CONFLICT, "store already exists");
    }
    let policy_str = policy.to_string();
    // A self_keyed directory is owner-free for life: no expected_owner is
    // recorded for it (I3/I4) — rehydrate derives everything from the topic.
    let is_self_keyed = matches!(policy, x0x::kv::AccessPolicy::SelfKeyed);
    match state
        .agent
        .create_kv_store_persistent(&req.name, &req.topic, policy, &state.kv_store_state_dir)
        .await
    {
        Ok(handle) => {
            let info = handle.ownership_info().await;
            state.kv_stores.write().await.insert(id.clone(), handle);
            // Persist the registration so it survives a daemon restart
            // (rehydrated after join_network — see crdt_subscriptions).
            // Record the owner so a restarted creator re-anchors on itself.
            let mut extra = serde_json::Map::new();
            if !is_self_keyed {
                let owner_hex = hex::encode(state.agent.agent_id().as_bytes());
                extra.insert(
                    "expected_owner".to_string(),
                    serde_json::Value::String(owner_hex),
                );
            }
            // Persist the policy so a restarted creator rehydrates with the
            // same policy (an append-only store must never come back Signed).
            extra.insert("policy".to_string(), serde_json::Value::String(policy_str));
            if let Err(e) = crdt_subscriptions::record(
                &state,
                crdt_subscriptions::CrdtSubscriptionEntry {
                    kind: crdt_subscriptions::KIND_KV_STORE.to_string(),
                    id: id.clone(),
                    name: req.name.clone(),
                    topic: req.topic.clone(),
                    role: crdt_subscriptions::ROLE_CREATED.to_string(),
                    extra,
                },
            )
            .await
            {
                // Durable write failed: roll back the live handle so success is
                // not acknowledged for an un-persisted registration, and STOP
                // its sync — the discarded handle's bootstrap requester is
                // infinite while unconverged (issue #238) and would otherwise
                // chatter until daemon shutdown.
                tracing::error!("failed to persist kv store registration {id}: {e}");
                let removed = { state.kv_stores.write().await.remove(&id) };
                if let Some(h) = removed {
                    h.retire_and_drain().await;
                }
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to persist subscription registration: {e}"),
                );
            }
            let mut resp = serde_json::to_value(&info).unwrap_or_else(|_| serde_json::json!({}));
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("ok".to_string(), serde_json::Value::Bool(true));
                obj.insert("id".to_string(), serde_json::Value::String(id));
            }
            (StatusCode::CREATED, Json(resp))
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// Build the 200 OK response for `POST /stores/:id/join`, optionally awaiting
/// initial sync on `handle` when `wait_ms` is present.
async fn finalize_join_store_response(
    handle: x0x::KvStoreHandle,
    id: String,
    wait_ms: Option<u64>,
) -> (StatusCode, Json<serde_json::Value>) {
    let wait_outcome = if let Some(requested_ms) = wait_ms {
        let effective_ms = clamp_store_join_wait_ms(requested_ms);
        let started = tokio::time::Instant::now();
        let synced = handle
            .wait_for_initial_sync(Duration::from_millis(effective_ms))
            .await;
        let waited_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Some((synced, effective_ms, waited_ms))
    } else {
        None
    };
    let info = handle.ownership_info().await;
    let mut resp = serde_json::to_value(&info).unwrap_or_else(|_| serde_json::json!({}));
    if let Some(obj) = resp.as_object_mut() {
        obj.insert("ok".to_string(), serde_json::Value::Bool(true));
        obj.insert("id".to_string(), serde_json::Value::String(id));
        if let Some((synced, effective_ms, waited_ms)) = wait_outcome {
            obj.insert("synced".to_string(), serde_json::Value::Bool(synced));
            obj.insert("timed_out".to_string(), serde_json::Value::Bool(!synced));
            obj.insert("wait_ms".to_string(), serde_json::json!(effective_ms));
            obj.insert("waited_ms".to_string(), serde_json::json!(waited_ms));
        }
    }
    (StatusCode::OK, Json(resp))
}

/// POST /stores/:id/join
pub(in crate::server) async fn join_kv_store(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<JoinStoreQuery>,
    body: Option<Json<JoinStoreRequest>>,
) -> impl IntoResponse {
    let body = body.map(|Json(r)| r).unwrap_or_default();
    let wait_ms = body.wait_ms.or(query.wait_ms);
    // The `self_keyed` directory policy is the one owner-free join: knowing
    // only the topic is enough (I4). An `expected_owner` anchor is not
    // merely unnecessary there — it is contradictory (the store has no owner
    // for life, I3), so supplying one is a 422 rather than a silent ignore.
    if body.policy.as_deref() == Some("self_keyed") {
        if body.expected_owner.is_some() {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "owner_not_allowed: policy \"self_keyed\" stores have no owner — join without expected_owner",
            );
        }
        return join_self_keyed_store(state, id, wait_ms).await;
    }
    // The out-of-band owner anchor is REQUIRED for every owner-anchored
    // policy: a replica with no anchor can never accept policy-restricted
    // data, so an unanchored join is a dead replica, not a successful join.
    // The local user/operator is the trust root for this param.
    let owner: AgentId = match body.expected_owner {
        Some(hex_owner) => match parse_agent_id_hex(&hex_owner) {
            Ok(agent) => agent,
            Err(e) => return bad_request(format!("invalid expected_owner: {e}")),
        },
        None => {
            return api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                "owner_required: an expected_owner anchor is required to join a store",
            )
        }
    };
    // Reserve the entire handle+manifest transaction for this (kind,id) so
    // a concurrent join/rehydrate for the same id cannot interleave handle
    // insertion with failure rollback, or spawn a duplicate listener.
    let reservation =
        crdt_subscriptions::handle_reservation(&state, crdt_subscriptions::KIND_KV_STORE, &id)
            .await;
    let guard = reservation.lock().await;
    // Under the reservation: if a handle already exists (created by a prior
    // successful request or rehydration), return conflict rather than
    // overwriting it and leaking the existing sync listener.
    if state.kv_stores.read().await.contains_key(&id) {
        return api_error(StatusCode::CONFLICT, "store already joined");
    }
    match state
        .agent
        .join_kv_store_persistent(
            &id,
            owner,
            x0x::kv::store::AnchorChannel::RestParam,
            &state.kv_store_state_dir,
        )
        .await
    {
        Ok(handle) => {
            state
                .kv_stores
                .write()
                .await
                .insert(id.clone(), handle.clone());
            // Persist the registration so it survives a daemon restart
            // (rehydrated after join_network — see crdt_subscriptions). The
            // join path only knows the topic, so it doubles as the name.
            // Record the anchor so rehydrate re-anchors on the same owner.
            let mut extra = serde_json::Map::new();
            extra.insert(
                "expected_owner".to_string(),
                serde_json::Value::String(hex::encode(owner.as_bytes())),
            );
            if let Err(e) = crdt_subscriptions::record(
                &state,
                crdt_subscriptions::CrdtSubscriptionEntry {
                    kind: crdt_subscriptions::KIND_KV_STORE.to_string(),
                    id: id.clone(),
                    name: id.clone(),
                    topic: id.clone(),
                    role: crdt_subscriptions::ROLE_JOINED.to_string(),
                    extra,
                },
            )
            .await
            {
                // Durable write failed: roll back the live handle so success is
                // not acknowledged for an un-persisted registration, and STOP
                // its sync — the discarded handle's bootstrap requester is
                // infinite while unconverged (issue #238) and would otherwise
                // chatter until daemon shutdown.
                tracing::error!("failed to persist kv store join {id}: {e}");
                let removed = { state.kv_stores.write().await.remove(&id) };
                if let Some(h) = removed {
                    h.retire_and_drain().await;
                }
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to persist subscription registration: {e}"),
                );
            }
            // Release the reservation before any optional sync wait so the
            // wait never holds the handle lock across network I/O.
            drop(guard);
            finalize_join_store_response(handle, id, wait_ms).await
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// Owner-free join for `self_keyed` directory stores (issue #340).
///
/// Shared tail of `POST /stores/:id/join` for the `policy: "self_keyed"`
/// body: reserves the (kind,id), joins by topic alone, and persists a
/// manifest entry whose `extra` records the policy but deliberately OMITS
/// `expected_owner` (the store has none — rehydrate must not require one).
async fn join_self_keyed_store(
    state: Arc<AppState>,
    id: String,
    wait_ms: Option<u64>,
) -> (StatusCode, Json<serde_json::Value>) {
    let reservation =
        crdt_subscriptions::handle_reservation(&state, crdt_subscriptions::KIND_KV_STORE, &id)
            .await;
    let guard = reservation.lock().await;
    if state.kv_stores.read().await.contains_key(&id) {
        return api_error(StatusCode::CONFLICT, "store already joined");
    }
    match state
        .agent
        .join_self_keyed_kv_store_persistent(&id, &state.kv_store_state_dir)
        .await
    {
        Ok(handle) => {
            state
                .kv_stores
                .write()
                .await
                .insert(id.clone(), handle.clone());
            let mut extra = serde_json::Map::new();
            // No expected_owner: a self_keyed store is owner-free for life.
            extra.insert(
                "policy".to_string(),
                serde_json::Value::String("self_keyed".to_string()),
            );
            if let Err(e) = crdt_subscriptions::record(
                &state,
                crdt_subscriptions::CrdtSubscriptionEntry {
                    kind: crdt_subscriptions::KIND_KV_STORE.to_string(),
                    id: id.clone(),
                    name: id.clone(),
                    topic: id.clone(),
                    role: crdt_subscriptions::ROLE_JOINED.to_string(),
                    extra,
                },
            )
            .await
            {
                tracing::error!("failed to persist kv store join {id}: {e}");
                let removed = { state.kv_stores.write().await.remove(&id) };
                if let Some(h) = removed {
                    h.retire_and_drain().await;
                }
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to persist subscription registration: {e}"),
                );
            }
            drop(guard);
            finalize_join_store_response(handle, id, wait_ms).await
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// The refusal for a rider that may not use this store. `None` admits.
async fn rider_store_refusal(
    state: &AppState,
    actor: Option<&Extension<ActorContext>>,
    store_id: &str,
    write: bool,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let Some(Extension(actor @ ActorContext::Rider { .. })) = actor else {
        return None;
    };
    let host = hex::encode(state.agent.agent_id().as_bytes());
    let groups = state.named_groups.read().await;
    crate::server::group_access::admit_rider_store_key(&groups, actor, &host, store_id, write).err()
}

/// GET /stores/:id/keys
pub(in crate::server) async fn list_kv_keys(
    actor: Option<Extension<ActorContext>>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = rider_store_refusal(&state, actor.as_ref(), &id, false).await {
        return refusal;
    }
    let handle = {
        let stores = state.kv_stores.read().await;
        let Some(handle) = stores.get(&id) else {
            return not_found("store not found");
        };
        handle.clone()
    };

    match handle.keys().await {
        Ok(entries) => {
            let keys: Vec<serde_json::Value> = entries
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "key": e.key,
                        "content_type": e.content_type,
                        "content_hash": e.content_hash,
                        "size": e.value.len(),
                        "updated_at": e.updated_at,
                    })
                })
                .collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({ "ok": true, "keys": keys })),
            )
        }
        Err(e) if matches!(e, x0x::error::IdentityError::Unauthorized(_)) => {
            api_error(StatusCode::FORBIDDEN, format!("{e}"))
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// PUT /stores/:id/:key
/// ADR 0110 §4 and §4b(3): a put or delete on a group's store (topic
/// `x0x/group/<gid>/kv/<id>`) is a member send on every plane. While
/// verified revocations cover every admin seat of that group, the route
/// refuses it with the typed state, before the store's plane decides how
/// to publish it (#1508 r6: a `SignedPublic` store took the write).
async fn group_store_write_refusal(
    state: &AppState,
    topic: &str,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let (group_id, _) = topic.strip_prefix("x0x/group/")?.split_once("/kv/")?;
    super::named_groups::s4_no_eligible_admin_refusal(state, group_id).await
}

pub(in crate::server) async fn put_kv_value(
    actor: Option<Extension<ActorContext>>,
    State(state): State<Arc<AppState>>,
    Path((id, key)): Path<(String, String)>,
    Json(req): Json<PutValueRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = rider_store_refusal(&state, actor.as_ref(), &id, true).await {
        return refusal;
    }
    // #1094 P2: a rider's write is marked with its sub-agent id.
    let rider = match actor {
        Some(Extension(ActorContext::Rider { sub_agent_id, .. })) => Some(sub_agent_id),
        _ => None,
    };
    if let Some(refusal) = group_store_write_refusal(&state, &id).await {
        return refusal;
    }
    let handle = {
        let stores = state.kv_stores.read().await;
        let Some(handle) = stores.get(&id) else {
            return not_found("store not found");
        };
        handle.clone()
    };

    use base64::Engine;
    let value = match BASE64.decode(&req.value) {
        Ok(v) => v,
        Err(e) => {
            return bad_request(format!("invalid base64: {e}"));
        }
    };

    let content_type = req
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_string());

    match handle
        .put_with_outcome_by(key.clone(), value, content_type, rider.as_deref())
        .await
    {
        Ok(x0x::KvPutOutcome {
            delta,
            evicted_keys,
            published,
            publish_error,
        }) => {
            // #341 Phase B: encrypted stores replicate ONLY via the sealed
            // gossip path — never ship the plaintext local delta over the
            // DM direct-delivery side channel. #976 ruling: the fallback
            // runs on the UNPUBLISHED path too — congested gossip is
            // exactly what it exists for.
            let mut direct_attempted = 0usize;
            if !x0x::gossip::pubsub::is_local_topic(&id)
                && !handle.is_encrypted().await
                && !handle.is_group_signed().await
            {
                let recipients = kv_store_delta_direct_recipients(&state, &handle).await;
                direct_attempted = recipients.len();
                spawn_kv_store_delta_delivery(&state, recipients, &id, handle.peer_id(), &delta);
            }
            // #849: a SelfKeyed put can evict the writer's lex-highest keys
            // under ADR-0047 lowest-N admission. Tell the writer which ones
            // (on the unpublished path too — the eviction IS durable).
            if !evicted_keys.is_empty() {
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: "kv:evicted".to_string(),
                    data: serde_json::json!({
                        "store_id": id,
                        "key": key,
                        "evicted_keys": evicted_keys,
                    }),
                });
            }
            if published {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "ok": true, "evicted_keys": evicted_keys })),
                )
            } else {
                // #976 ruling: the write happened — report it as saved
                // locally but not yet published (202, never 503).
                (
                    StatusCode::ACCEPTED,
                    Json(serde_json::json!({
                        "ok": true,
                        "published": false,
                        "reason": publish_error,
                        "direct_attempted": direct_attempted,
                        "evicted_keys": evicted_keys,
                    })),
                )
            }
        }
        Err(e) => {
            let status = if matches!(e, x0x::error::IdentityError::ImmutableKey(_)) {
                // AppendOnly store: the key already exists and existing keys
                // are immutable, even to the owner.
                StatusCode::CONFLICT
            } else if matches!(e, x0x::error::IdentityError::Unauthorized(_)) {
                // Local write rejected by the store's access policy — the
                // caller is not the owner (or an allowlisted writer), or the
                // joined replica has not yet learned the authoritative owner.
                StatusCode::FORBIDDEN
            } else if format!("{e}").contains("value too large") {
                StatusCode::PAYLOAD_TOO_LARGE
            } else if format!("{e}").contains("store full") {
                // #1094 P1: the store's image would pass the retained-image
                // limit.
                StatusCode::INSUFFICIENT_STORAGE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (
                status,
                Json(serde_json::json!({ "ok": false, "error": format!("{e}") })),
            )
        }
    }
}

/// #1094 P2: the `writer` field of `GET /stores/:id/:key`. Only a verified
/// mark names a writer: `{"verified": true, "agent": <hex>, "rider":
/// <sub-agent hex or null>}`. Anything else is `{"verified": false}`,
/// "writer unknown": an older writer, an unknown key, or a replaced mark.
/// It is not evidence of tampering (A10).
fn writer_json(writer: Option<&x0x::kv::provenance::EntryWriter>) -> serde_json::Value {
    match writer.and_then(x0x::kv::provenance::EntryWriter::verified_writer) {
        Some((agent, rider)) => serde_json::json!({
            "verified": true,
            "agent": hex::encode(agent.as_bytes()),
            "rider": rider,
        }),
        None => serde_json::json!({ "verified": false }),
    }
}

/// GET /stores/:id/:key
pub(in crate::server) async fn get_kv_value(
    actor: Option<Extension<ActorContext>>,
    State(state): State<Arc<AppState>>,
    Path((id, key)): Path<(String, String)>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = rider_store_refusal(&state, actor.as_ref(), &id, false).await {
        return refusal;
    }
    let handle = {
        let stores = state.kv_stores.read().await;
        let Some(handle) = stores.get(&id) else {
            return not_found("store not found");
        };
        handle.clone()
    };

    match handle.get_with_writer(&key).await {
        Ok(Some((mut entry, writer))) => {
            use base64::Engine;
            let value_b64 = BASE64.encode(&entry.value);
            // #1094 P2: the writer mark is shown as `writer`, not as raw
            // metadata. It comes from the same snapshot as the value.
            x0x::kv::provenance::strip(&mut entry.metadata);
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "key": entry.key,
                    "value": value_b64,
                    "content_type": entry.content_type,
                    "content_hash": entry.content_hash,
                    "metadata": entry.metadata,
                    "writer": writer_json(Some(&writer)),
                    "created_at": entry.created_at,
                    "updated_at": entry.updated_at,
                })),
            )
        }
        Ok(None) => not_found("key not found"),
        Err(e) if matches!(e, x0x::error::IdentityError::Unauthorized(_)) => {
            api_error(StatusCode::FORBIDDEN, format!("{e}"))
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

/// Query of `DELETE /stores/:id/:key`.
#[derive(Debug, Default, Deserialize)]
pub(in crate::server) struct DeleteValueQuery {
    /// `publish`: when this replica does not hold the key, publish the
    /// removal for the replicas that do (#2110).
    absent: Option<String>,
}

fn kv_store_id_from_manifest_entry(
    state: &AppState,
    entry: &crdt_subscriptions::CrdtSubscriptionEntry,
) -> Option<x0x::kv::KvStoreId> {
    if let Some(stable_group_id) = entry.extra.get("stable_group_id").and_then(|v| v.as_str()) {
        return Some(x0x::kv::encrypted::group_store_identity(stable_group_id, &entry.name).0);
    }
    if entry.extra.get("policy").and_then(|v| v.as_str()) == Some("self_keyed") {
        return Some(x0x::kv::KvStoreId::for_self_keyed_topic(&entry.topic));
    }
    match entry.role.as_str() {
        crdt_subscriptions::ROLE_CREATED => Some(x0x::kv::KvStoreId::for_topic_owner(
            &entry.topic,
            &state.agent.agent_id(),
        )),
        crdt_subscriptions::ROLE_JOINED => entry
            .extra
            .get("expected_owner")
            .and_then(|v| v.as_str())
            .and_then(|s| parse_agent_id_hex(s).ok())
            .map(|owner| x0x::kv::KvStoreId::for_topic_owner(&entry.topic, &owner)),
        _ => None,
    }
}

/// DELETE /stores/:id
///
/// Leave and remove a local KV store: stop and drain its sync loops,
/// permanently revoke its snapshot persistence, unsubscribe its gossip topics
/// when unused, remove its persisted snapshot file, durably drop its
/// subscription manifest entry, remove in-memory state, and emit a
/// `kv:deleted` SSE event.
pub(in crate::server) async fn delete_kv_store(
    actor: Option<Extension<ActorContext>>,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    if matches!(actor, Some(Extension(ActorContext::Rider { .. }))) {
        return forbidden("rider tokens cannot delete stores");
    }
    let reservation =
        crdt_subscriptions::handle_reservation(&state, crdt_subscriptions::KIND_KV_STORE, &id)
            .await;
    let _guard = reservation.lock().await;
    let live_handle = state.kv_stores.read().await.get(&id).cloned();
    let manifest_entry =
        crdt_subscriptions::find(&state, crdt_subscriptions::KIND_KV_STORE, &id).await;
    if live_handle.is_none() && manifest_entry.is_none() {
        return not_found("store not found");
    }

    let store_id = match live_handle.as_ref() {
        Some(handle) => Some(handle.store_id().await),
        None => manifest_entry
            .as_ref()
            .and_then(|entry| kv_store_id_from_manifest_entry(&state, entry)),
    };

    if let Some(handle) = live_handle.as_ref() {
        handle.retire_and_unsubscribe().await;
    }

    if let Some(store_id) = store_id {
        let snapshot_path = x0x::kv_snapshot_path(&state.kv_store_state_dir, &store_id);
        match tokio::fs::remove_file(&snapshot_path).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::error!(
                    store_id = %id,
                    path = %snapshot_path.display(),
                    "failed to remove kv store snapshot during delete: {e}"
                );
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to remove kv store snapshot: {e}"),
                );
            }
        }
    }

    if let Err(e) = crdt_subscriptions::remove(&state, crdt_subscriptions::KIND_KV_STORE, &id).await
    {
        tracing::error!("failed to remove kv store registration {id}: {e}");
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to persist subscription removal: {e}"),
        );
    }
    state.kv_stores.write().await.remove(&id);
    super::super::data_watch::remove_topic(&state, &id).await;
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: "kv:deleted".to_string(),
        data: serde_json::json!({ "store_id": id }),
    });
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "id": id })),
    )
}

/// DELETE /stores/:id/:key
pub(in crate::server) async fn delete_kv_value(
    actor: Option<Extension<ActorContext>>,
    State(state): State<Arc<AppState>>,
    Path((id, key)): Path<(String, String)>,
    Query(query): Query<DeleteValueQuery>,
) -> (StatusCode, Json<serde_json::Value>) {
    if let Some(refusal) = rider_store_refusal(&state, actor.as_ref(), &id, true).await {
        return refusal;
    }
    let publish_absent = match query.absent.as_deref() {
        None => false,
        Some("publish") => true,
        Some(other) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!("absent must be \"publish\", got {other:?}"),
            )
        }
    };
    if let Some(refusal) = group_store_write_refusal(&state, &id).await {
        return refusal;
    }
    let handle = {
        let stores = state.kv_stores.read().await;
        let Some(handle) = stores.get(&id) else {
            return not_found("store not found");
        };
        handle.clone()
    };

    let outcome = if publish_absent {
        handle.remove_absent_with_outcome(&key).await
    } else {
        handle.remove_with_outcome(&key).await
    };
    match outcome {
        Ok(x0x::KvRemoveOutcome {
            delta,
            held,
            published,
            publish_error,
        }) => {
            // #341 Phase B: see put_kv_value — no plaintext DM fallback for
            // encrypted stores. #976: the fallback runs on the unpublished
            // path too, and direct_attempted is reported (attempts, not
            // confirmations).
            let mut direct_attempted = 0usize;
            if !x0x::gossip::pubsub::is_local_topic(&id)
                && !handle.is_encrypted().await
                && !handle.is_group_signed().await
            {
                let recipients = kv_store_delta_direct_recipients(&state, &handle).await;
                direct_attempted = recipients.len();
                spawn_kv_store_delta_delivery(&state, recipients, &id, handle.peer_id(), &delta);
            }
            if !held && !published && direct_attempted == 0 {
                // Nothing changed here, nothing was sent and the removal is
                // not replayed: it did nothing anywhere.
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "the removal was not published and not sent",
                        "held": false,
                        "published": false,
                        "reason": publish_error,
                        "direct_attempted": direct_attempted,
                    })),
                );
            }
            if published {
                (
                    StatusCode::OK,
                    Json(serde_json::json!({ "ok": true, "held": held })),
                )
            } else {
                // #976 ruling: the remove happened — 202, saved locally,
                // not yet published. No replay.
                (
                    StatusCode::ACCEPTED,
                    Json(serde_json::json!({
                        "ok": true,
                        "held": held,
                        "published": false,
                        "reason": publish_error,
                        "direct_attempted": direct_attempted,
                    })),
                )
            }
        }
        Err(x0x::error::IdentityError::KeyNotFound(_)) => not_found("key not found"),
        Err(e) if matches!(e, x0x::error::IdentityError::ImmutableKey(_)) => {
            // AppendOnly store: keys can never be deleted, even by the owner.
            api_error(StatusCode::CONFLICT, format!("{e}"))
        }
        Err(e) if matches!(e, x0x::error::IdentityError::Unauthorized(_)) => {
            api_error(StatusCode::FORBIDDEN, format!("{e}"))
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")),
    }
}

// ---------------------------------------------------------------------------
// Group-scoped encrypted stores (#341 Phase B)
// ---------------------------------------------------------------------------

/// Request body for `POST /groups/:id/stores`.
#[derive(Debug, Deserialize)]
pub(in crate::server) struct CreateGroupStoreRequest {
    name: String,
}

type GroupStoreResponse = (StatusCode, Json<serde_json::Value>);

/// Creation-fixed identity; app names retain the existing trim-only semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GssGroupStoreBinding {
    group_key: String,
    stable_group_id: String,
    creator: AgentId,
    name: String,
    store_id: x0x::kv::KvStoreId,
    topic: String,
}

/// Live TreeKEM adapter for one deterministic group store.
///
/// The group mutex covers crypto and the durable snapshot write. A failed
/// write restores the pre-operation ratchet before releasing the mutex, so a
/// record is never acknowledged or published from state that only existed in
/// memory. After `encrypt_message` advances the send ratchet, that commit
/// keeps the membership and group locks until the snapshot rename or its
/// rollback finishes, even when the caller is cancelled.
///
/// The protector holds the daemon state only weakly (#1250, #1269): the
/// store's sync owns the protector, and the daemon state owns the store
/// (`kv_stores`, or `task_lists` for a group task list), so a strong capture
/// is a cycle that keeps the state, the Agent and its history database alive
/// after shutdown. Once the state is gone every operation fails closed.
struct TreeKemGroupStoreProtector {
    state: std::sync::Weak<AppState>,
    group_key: String,
    stable_group_id: String,
    authorization: Arc<x0x::groups::TreeKemKvAuthorizationContext>,
    invalid: Arc<std::sync::atomic::AtomicBool>,
}

/// #895: the live TreeKEM protector for a group-scoped task list — the same
/// adapter this group's encrypted KV stores seal with, so a task list rides
/// the same ratchet, roster/policy binding and durability rules. `None` when
/// the group is not an eligible TreeKEM group.
pub(in crate::server) fn treekem_task_list_protector(
    state: &Arc<AppState>,
    group_key: &str,
    info: &x0x::groups::GroupInfo,
) -> Option<x0x::kv::SharedTreeKemKvProtector> {
    let authorization = Arc::new(x0x::groups::TreeKemKvAuthorizationContext::from_group(
        info,
    )?);
    Some(Arc::new(TreeKemGroupStoreProtector {
        state: Arc::downgrade(state),
        group_key: group_key.to_string(),
        stable_group_id: info.stable_group_id().to_string(),
        authorization,
        invalid: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    }))
}

#[cfg(test)]
struct TreeKemSealPersistPause {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[cfg(test)]
fn treekem_seal_persist_pauses() -> &'static std::sync::Mutex<
    std::collections::HashMap<String, std::sync::Arc<TreeKemSealPersistPause>>,
> {
    static PAUSES: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<String, std::sync::Arc<TreeKemSealPersistPause>>,
        >,
    > = std::sync::OnceLock::new();
    PAUSES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Park the next send-ratchet snapshot write for `group_key` after the
/// ratchet has advanced and before the rename. One-shot.
#[cfg(test)]
fn arm_treekem_seal_persist_pause(group_key: &str) -> std::sync::Arc<TreeKemSealPersistPause> {
    let pause = std::sync::Arc::new(TreeKemSealPersistPause {
        entered: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
    });
    treekem_seal_persist_pauses()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(group_key.to_string(), std::sync::Arc::clone(&pause));
    pause
}

#[cfg(test)]
fn take_treekem_seal_persist_pause(
    group_key: &str,
) -> Option<std::sync::Arc<TreeKemSealPersistPause>> {
    treekem_seal_persist_pauses()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(group_key)
}

impl TreeKemGroupStoreProtector {
    fn new(
        state: &Arc<AppState>,
        binding: &GssGroupStoreBinding,
        authorization: Arc<x0x::groups::TreeKemKvAuthorizationContext>,
    ) -> Self {
        Self {
            state: Arc::downgrade(state),
            group_key: binding.group_key.clone(),
            stable_group_id: binding.stable_group_id.clone(),
            authorization,
            invalid: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// The daemon state, or a fail-closed refusal once it is gone.
    fn state(&self) -> x0x::kv::Result<Arc<AppState>> {
        self.state.upgrade().ok_or_else(|| {
            x0x::kv::KvError::Unauthorized("TreeKEM group store is retired".to_string())
        })
    }

    async fn current_info(&self) -> x0x::kv::Result<x0x::groups::GroupInfo> {
        if self.invalid.load(std::sync::atomic::Ordering::Acquire) {
            return Err(x0x::kv::KvError::Unauthorized(
                "TreeKEM group store is retired".to_string(),
            ));
        }
        let state = self.state()?;
        let groups = state.named_groups.read().await;
        // ADR-0067 hard requirement: BOTH spellings. This was a bare
        // `groups.get(&self.group_key)`. It failed closed rather than open
        // (the `stable_group_id()` comparison below catches a mismatch), but a
        // protector bound under one alias while the roster is keyed by the
        // other then reports "unavailable" for a perfectly live group — and a
        // gate that resolves only one spelling is exactly the defect
        // ADR-0066 slice 3 review r1 found. One shared resolver now.
        let info = crate::server::resolve_group_entry_locked(&groups, &self.group_key)
            .map(|(_, info)| info.clone())
            .ok_or_else(|| {
                x0x::kv::KvError::Unauthorized("TreeKEM group is unavailable".to_string())
            })?;
        if info.withdrawn
            || info.is_fork_quarantined()
            || info.stable_group_id() != self.stable_group_id
            || info.policy.confidentiality != x0x::groups::GroupConfidentiality::MlsEncrypted
            || info.secure_plane != x0x::mls::SecureGroupPlane::TreeKem
        {
            return Err(x0x::kv::KvError::Unauthorized(
                "TreeKEM group binding is no longer eligible".to_string(),
            ));
        }
        self.authorization.update_from_group(&info);
        Ok(info)
    }

    fn permits(info: &x0x::groups::GroupInfo, agent: &AgentId, writer: bool) -> bool {
        let Some(member) = info.members_v2.get(&hex::encode(agent.as_bytes())) else {
            return false;
        };
        if !member.is_active() {
            return false;
        }
        if !writer {
            return true;
        }
        match info.policy.write_access {
            x0x::groups::GroupWriteAccess::MembersOnly => true,
            x0x::groups::GroupWriteAccess::AdminOnly => {
                member.role.at_least(x0x::groups::GroupRole::Admin)
            }
            // #1604: an unknown write policy authorizes no writer.
            x0x::groups::GroupWriteAccess::ModeratedPublic
            | x0x::groups::GroupWriteAccess::Unknown => false,
        }
    }

    fn authorization_binding(info: &x0x::groups::GroupInfo) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"x0x.kv.treekem-roster-policy.v1");
        hasher.update(info.stable_group_id().as_bytes());
        hasher.update(&info.state_revision.to_le_bytes());
        hasher.update(x0x::groups::compute_roster_root(&info.members_v2).as_bytes());
        if let Some(binding) = info.security_binding.as_deref() {
            hasher.update(binding.as_bytes());
        }
        hasher.update(&[match info.policy.read_access {
            x0x::groups::GroupReadAccess::Public => 0,
            x0x::groups::GroupReadAccess::MembersOnly => 1,
            x0x::groups::GroupReadAccess::Unknown => u8::MAX,
        }]);
        hasher.update(&[match info.policy.write_access {
            x0x::groups::GroupWriteAccess::MembersOnly => 0,
            x0x::groups::GroupWriteAccess::ModeratedPublic => 1,
            x0x::groups::GroupWriteAccess::AdminOnly => 2,
            x0x::groups::GroupWriteAccess::Unknown => u8::MAX,
        }]);
        *hasher.finalize().as_bytes()
    }

    async fn live_group(
        &self,
    ) -> x0x::kv::Result<Arc<tokio::sync::Mutex<x0x::mls::TreeKemMlsGroup>>> {
        let state = self.state()?;
        let live = state
            .treekem_groups
            .read()
            .await
            .get(&self.group_key)
            .cloned();
        live.ok_or_else(|| {
            x0x::kv::KvError::SecureRecord("live TreeKEM ratchet is unavailable".to_string())
        })
    }

    fn map_crypto_error(error: impl std::fmt::Display) -> x0x::kv::KvError {
        x0x::kv::KvError::SecureRecord(format!("TreeKEM group-store crypto failed: {error}"))
    }

    async fn rollback(
        &self,
        info: &x0x::groups::GroupInfo,
        snapshot: &[u8],
        group: &mut x0x::mls::TreeKemMlsGroup,
    ) {
        let Ok(state) = self.state() else {
            // The daemon is gone: nothing can use this ratchet again.
            self.invalid
                .store(true, std::sync::atomic::Ordering::Release);
            return;
        };
        match super::named_groups::restore_local_treekem_group_from_snapshot(&state, info, snapshot)
        {
            Ok(restored) => *group = restored,
            Err(error) => {
                self.invalid
                    .store(true, std::sync::atomic::Ordering::Release);
                tracing::error!("failed to rollback TreeKEM store ratchet: {error}");
            }
        }
    }
}

#[async_trait::async_trait]
impl x0x::kv::TreeKemKvProtector for TreeKemGroupStoreProtector {
    fn group_id(&self) -> Vec<u8> {
        self.stable_group_id.as_bytes().to_vec()
    }

    async fn seal_record(
        &self,
        signing: &x0x::kv::AuthorSigning,
        kind: x0x::kv::KvMutationKind,
        store_id: &x0x::kv::KvStoreId,
        payload: &[u8],
        reader_only: bool,
    ) -> x0x::kv::Result<x0x::kv::TreeKemKvStoreRecordV1> {
        let state = self.state()?;
        let membership = super::named_groups::group_membership_lock(&state, &self.group_key).await;
        // Lock waits stay on this future, so cancel_sync drops them.
        let membership_guard = membership.lock_owned().await;
        let live = self.live_group().await?;
        let mut group = live.lock_owned().await;
        // Re-read authority only after acquiring the ratchet mutex. Membership
        // commits use the same mutex, so this snapshot cannot predate a commit
        // that won while this operation was waiting.
        let info = self.current_info().await?;
        let reader_admission = kind == x0x::kv::KvMutationKind::Control && reader_only;
        if !Self::permits(&info, &signing.agent_id, !reader_admission) {
            return Err(x0x::kv::KvError::Unauthorized(
                "TreeKEM mutation author is not currently authorized".to_string(),
            ));
        }
        let rollback = group.to_snapshot_bytes().map_err(Self::map_crypto_error)?;
        let epoch = group.epoch();
        let group_id = self.group_id();
        let inner = x0x::kv::treekem::sign_inner_mutation(
            signing,
            kind,
            payload,
            x0x::kv::treekem::TreeKemInnerBinding {
                group_id: group_id.clone(),
                epoch,
                store_id,
                authorization_binding: Self::authorization_binding(&info),
                reader_only,
            },
        )?;
        // The same ciphertext boundary as REST encrypt: the self-leave hold
        // and ADR 0110 §4 (no eligible admin). TreeKEM task-list seals come
        // through here too. The ratchet has not moved. Do not edit
        // persist_treekem_snapshot_bound; this return never reaches it.
        if let Some(hold) =
            super::named_groups::group_ciphertext_withheld(&state, &self.group_key, Some(&*group))
                .await
        {
            return Err(x0x::kv::KvError::SecureRecord(hold.reason().to_string()));
        }
        let ciphertext = match group.encrypt_message(&inner) {
            Ok(ciphertext) => ciphertext,
            Err(error) => {
                self.rollback(&info, &rollback, &mut group).await;
                return Err(Self::map_crypto_error(error));
            }
        };
        let record = x0x::kv::TreeKemKvStoreRecordV1 {
            version: 1,
            group_id,
            store_id: *store_id.as_bytes(),
            epoch,
            reader_only,
            ciphertext,
        };
        // The send ratchet has moved. A dropped caller must not release
        // these locks while the snapshot rename is still running: that
        // rename keeps going in Tokio's blocking pool and can replace a
        // newer generation written after the locks were freed.
        let group_key = self.group_key.clone();
        let invalid = Arc::clone(&self.invalid);
        let (tx, rx) = tokio::sync::oneshot::channel();
        // Detach. Dropping this caller must not abort the commit.
        drop(tokio::spawn(async move {
            let _membership_guard = membership_guard;
            #[cfg(test)]
            if let Some(pause) = take_treekem_seal_persist_pause(&group_key) {
                pause.entered.notify_one();
                pause.release.notified().await;
            }
            let outcome = match super::named_groups::persist_treekem_snapshot_bound(
                &state, &group_key, &group,
            )
            .await
            {
                Ok(()) => Ok(record),
                Err(error) => {
                    match super::named_groups::restore_local_treekem_group_from_snapshot(
                        &state, &info, &rollback,
                    ) {
                        Ok(restored) => *group = restored,
                        Err(restore_error) => {
                            invalid.store(true, std::sync::atomic::Ordering::Release);
                            tracing::error!(
                                "failed to rollback TreeKEM store ratchet: {restore_error}"
                            );
                        }
                    }
                    Err(x0x::kv::KvError::Gossip(format!(
                        "persist TreeKEM send ratchet: {error}"
                    )))
                }
            };
            drop(group);
            let _ = tx.send(outcome);
        }));
        rx.await.map_err(|_| {
            x0x::kv::KvError::Gossip(
                "TreeKEM send ratchet commit ended before the snapshot write".to_string(),
            )
        })?
    }

    async fn open_record(
        &self,
        store_id: &x0x::kv::KvStoreId,
        record: &x0x::kv::TreeKemKvStoreRecordV1,
    ) -> x0x::kv::Result<x0x::kv::treekem::OpenedTreeKemKvRecord> {
        if record.version != 1
            || record.group_id != self.group_id()
            || record.store_id != *store_id.as_bytes()
        {
            return Err(x0x::kv::KvError::SecureRecord(
                "TreeKEM record binding mismatch".to_string(),
            ));
        }
        let state = self.state()?;
        let membership = super::named_groups::group_membership_lock(&state, &self.group_key).await;
        let _membership_guard = membership.lock().await;
        let live = self.live_group().await?;
        let mut group = live.lock().await;
        let info = self.current_info().await?;
        if record.epoch != group.epoch() {
            // #1427: a record from a later epoch means a missed commit.
            if record.epoch > group.epoch() {
                super::named_groups::spawn_treekem_epoch_ahead_catchup(
                    &state,
                    &self.group_key,
                    record.epoch,
                );
            }
            return Err(x0x::kv::KvError::SecureRecord(
                "TreeKEM record epoch is stale or ahead".to_string(),
            ));
        }
        let rollback = group.to_snapshot_bytes().map_err(Self::map_crypto_error)?;
        let plaintext = match group.decrypt_message(&record.ciphertext) {
            Ok(plaintext) => plaintext,
            Err(error) => {
                self.rollback(&info, &rollback, &mut group).await;
                return Err(Self::map_crypto_error(error));
            }
        };
        let opened = match x0x::kv::treekem::open_inner_mutation(
            self.stable_group_id.as_bytes(),
            record.epoch,
            store_id,
            &plaintext,
            Self::authorization_binding(&info),
        ) {
            Ok(opened) => opened,
            Err(error) => {
                self.rollback(&info, &rollback, &mut group).await;
                return Err(error);
            }
        };
        if opened.reader_only != record.reader_only
            || opened.reader_only && opened.mutation.kind != x0x::kv::KvMutationKind::Control
            || !Self::permits(&info, &opened.mutation.author_id, !opened.reader_only)
        {
            self.rollback(&info, &rollback, &mut group).await;
            return Err(x0x::kv::KvError::Unauthorized(
                "TreeKEM mutation author is not currently authorized".to_string(),
            ));
        }
        if let Err(error) =
            super::named_groups::persist_treekem_snapshot_bound(&state, &self.group_key, &group)
                .await
        {
            self.rollback(&info, &rollback, &mut group).await;
            return Err(x0x::kv::KvError::Gossip(format!(
                "persist TreeKEM receive ratchet: {error}"
            )));
        }
        Ok(opened)
    }

    async fn is_authorized_reader(&self, agent: &AgentId) -> bool {
        self.current_info()
            .await
            .is_ok_and(|info| Self::permits(&info, agent, false))
    }

    async fn is_authorized_writer(&self, agent: &AgentId) -> bool {
        self.current_info()
            .await
            .is_ok_and(|info| Self::permits(&info, agent, true))
    }

    async fn merge_main_record(
        &self,
        opened: x0x::kv::treekem::OpenedTreeKemKvRecord,
        sender_peer: saorsa_gossip_types::PeerId,
        local_peer: saorsa_gossip_types::PeerId,
        store: &Arc<tokio::sync::RwLock<x0x::kv::KvStore>>,
        retained_image: Option<Vec<u8>>,
    ) -> x0x::kv::Result<()> {
        self.merge_main_record_with_outcome(opened, sender_peer, local_peer, store, retained_image)
            .await
            .map(|_| ())
    }

    async fn merge_main_record_with_outcome(
        &self,
        opened: x0x::kv::treekem::OpenedTreeKemKvRecord,
        sender_peer: saorsa_gossip_types::PeerId,
        local_peer: saorsa_gossip_types::PeerId,
        store: &Arc<tokio::sync::RwLock<x0x::kv::KvStore>>,
        retained_image: Option<Vec<u8>>,
    ) -> x0x::kv::Result<Option<bool>> {
        if opened.reader_only || opened.mutation.kind == x0x::kv::KvMutationKind::Control {
            return Err(x0x::kv::KvError::Unauthorized(
                "read-side TreeKEM record cannot mutate a store".to_string(),
            ));
        }
        let state = self.state()?;
        let membership = super::named_groups::group_membership_lock(&state, &self.group_key).await;
        let _membership_guard = membership.lock().await;
        let info = self.current_info().await?;
        if opened.authorization_binding != Self::authorization_binding(&info)
            || !Self::permits(&info, &opened.mutation.author_id, true)
        {
            return Err(x0x::kv::KvError::Unauthorized(
                "TreeKEM record authority changed before merge".to_string(),
            ));
        }
        let mut target = store.write().await;
        match opened.mutation.kind {
            x0x::kv::KvMutationKind::Delta | x0x::kv::KvMutationKind::FullState => {
                let delta: x0x::kv::KvStoreDelta =
                    bincode::deserialize(&opened.mutation.payload)
                        .map_err(|e| x0x::kv::KvError::Gossip(format!("bad TreeKEM delta: {e}")))?;
                target
                    .merge_delta_with_outcome(&delta, sender_peer, Some(&opened.mutation.author_id))
                    .map(|outcome| Some(matches!(outcome, x0x::kv::store::MergeOutcome::Applied)))
            }
            x0x::kv::KvMutationKind::RetainedState => {
                let image: x0x::kv::KvStore =
                    bincode::deserialize(retained_image.as_deref().ok_or_else(|| {
                        x0x::kv::KvError::Gossip(
                            "complete TreeKEM retained image required".to_string(),
                        )
                    })?)
                    .map_err(|e| x0x::kv::KvError::Gossip(format!("bad retained image: {e}")))?;
                let previous_version = target.current_version();
                target.merge_group_retained_image(&image, opened.mutation.author_id, local_peer)?;
                Ok(Some(target.current_version() != previous_version))
            }
            x0x::kv::KvMutationKind::Control => Err(x0x::kv::KvError::Unauthorized(
                "TreeKEM control record on main topic".to_string(),
            )),
        }
    }

    fn invalidate(&self) {
        self.invalid
            .store(true, std::sync::atomic::Ordering::Release);
        self.authorization.invalidate();
    }
}

fn find_store_group<'a>(
    groups: &'a std::collections::HashMap<String, x0x::groups::GroupInfo>,
    id: &str,
) -> Result<(&'a String, &'a x0x::groups::GroupInfo), GroupStoreResponse> {
    if let Some(pair) = groups.get_key_value(id) {
        return Ok(pair);
    }
    let mut matches = groups
        .iter()
        .filter(|(_, info)| info.stable_group_id() == id);
    let pair = matches.next().ok_or_else(|| not_found("group not found"))?;
    if matches.next().is_some() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "ambiguous local group binding",
        ));
    }
    Ok(pair)
}

fn validate_gss_store_group(
    info: &x0x::groups::GroupInfo,
    caller: &AgentId,
) -> Result<(), GroupStoreResponse> {
    validate_gss_store_membership(info, caller)?;
    if info.shared_secret.is_none() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "local daemon holds no shared secret for this group yet",
        ));
    }
    Ok(())
}

/// Every GSS store eligibility rule except holding the current secret. The
/// secret is a separate, transient condition for a bound handle (#1266).
fn validate_gss_store_membership(
    info: &x0x::groups::GroupInfo,
    caller: &AgentId,
) -> Result<(), GroupStoreResponse> {
    if info.withdrawn {
        return Err(api_error(StatusCode::CONFLICT, "group is withdrawn"));
    }
    // ADR-0066 §4 / ADR-0067: the GSS refresh validator was blind to the
    // marker, so `gss_kv_refresh`'s per-operation refresh could re-arm a
    // cached context for a group that had been quarantined since the bind.
    // The marker is the one condition here that can appear mid-flight (a fork
    // observation lands asynchronously), which is why it is checked on the
    // refresh path and not only at bind time. §5: the refusal says what
    // happened and how to lift it.
    if info.is_fork_quarantined() {
        return Err(api_error_with_reason(
            StatusCode::CONFLICT,
            "group is under ADR-0066 fork quarantine: authenticated fork evidence is \
             outstanding, so encrypted-store access fails closed until an operator clears \
             the marker (POST /groups/:id/quarantine/clear)",
            "fork_quarantined",
        ));
    }
    if !info.has_active_member(&hex::encode(caller.as_bytes())) {
        return Err(forbidden("not a member"));
    }
    if info.policy.confidentiality != x0x::groups::GroupConfidentiality::MlsEncrypted {
        return Err(bad_request(
            "encrypted stores require an MlsEncrypted group",
        ));
    }
    if info.secure_plane != x0x::mls::SecureGroupPlane::Gss {
        return Err(bad_request(
            "encrypted stores v1 are GSS-backed; other planes are not supported yet",
        ));
    }
    Ok(())
}

fn resolve_gss_group_store(
    groups: &std::collections::HashMap<String, x0x::groups::GroupInfo>,
    id: &str,
    name: &str,
    caller: &AgentId,
) -> Result<GssGroupStoreBinding, GroupStoreResponse> {
    let name = name.trim();
    if name.is_empty() {
        return Err(bad_request("store name must not be empty"));
    }
    let (group_key, info) = find_store_group(groups, id)?;
    validate_gss_store_group(info, caller)?;
    let stable_group_id = info.stable_group_id().to_string();
    let (store_id, topic) = x0x::kv::encrypted::group_store_identity(&stable_group_id, name);
    Ok(GssGroupStoreBinding {
        group_key: group_key.clone(),
        stable_group_id,
        creator: info.creator,
        name: name.to_string(),
        store_id,
        topic,
    })
}

fn resolve_treekem_group_store(
    groups: &std::collections::HashMap<String, x0x::groups::GroupInfo>,
    id: &str,
    name: &str,
    caller: &AgentId,
) -> Result<GssGroupStoreBinding, GroupStoreResponse> {
    let name = name.trim();
    if name.is_empty() {
        return Err(bad_request("store name must not be empty"));
    }
    let (group_key, info) = find_store_group(groups, id)?;
    if info.withdrawn || info.is_fork_quarantined() {
        return Err(api_error(StatusCode::CONFLICT, "group is unavailable"));
    }
    if !info.has_active_member(&hex::encode(caller.as_bytes())) {
        return Err(forbidden("not a member"));
    }
    if info.policy.confidentiality != x0x::groups::GroupConfidentiality::MlsEncrypted
        || info.secure_plane != x0x::mls::SecureGroupPlane::TreeKem
    {
        return Err(bad_request("store requires a real-TreeKEM encrypted group"));
    }
    let stable_group_id = info.stable_group_id().to_string();
    let (store_id, topic) = x0x::kv::encrypted::group_store_identity(&stable_group_id, name);
    Ok(GssGroupStoreBinding {
        group_key: group_key.clone(),
        stable_group_id,
        creator: info.creator,
        name: name.to_string(),
        store_id,
        topic,
    })
}

fn resolve_public_group_store(
    groups: &std::collections::HashMap<String, x0x::groups::GroupInfo>,
    id: &str,
    name: &str,
    caller: &AgentId,
) -> Result<GssGroupStoreBinding, GroupStoreResponse> {
    let name = name.trim();
    if name.is_empty() {
        return Err(bad_request("store name must not be empty"));
    }
    let (group_key, info) = find_store_group(groups, id)?;
    if info.withdrawn {
        return Err(api_error(StatusCode::CONFLICT, "group is withdrawn"));
    }
    if info.policy.confidentiality != x0x::groups::GroupConfidentiality::SignedPublic {
        return Err(bad_request("public stores require a SignedPublic group"));
    }
    if info.policy.write_access == x0x::groups::GroupWriteAccess::ModeratedPublic {
        return Err(bad_request(
            "ModeratedPublic group stores are unsupported without a moderation protocol",
        ));
    }
    if info.policy.read_access == x0x::groups::GroupReadAccess::MembersOnly
        && !info.has_active_member(&hex::encode(caller.as_bytes()))
    {
        return Err(forbidden(
            "public group store is restricted to current members",
        ));
    }
    let stable_group_id = info.stable_group_id().to_string();
    let (store_id, topic) = x0x::kv::encrypted::group_store_identity(&stable_group_id, name);
    Ok(GssGroupStoreBinding {
        group_key: group_key.clone(),
        stable_group_id,
        creator: info.creator,
        name: name.to_string(),
        store_id,
        topic,
    })
}

fn refresh_public_store_binding(
    ctx: &x0x::groups::PublicGroupKvContext,
    info: Option<&x0x::groups::GroupInfo>,
    creator: AgentId,
    caller: &AgentId,
) -> bool {
    if let Some(info) = info {
        if info.creator == creator
            && info.stable_group_id().as_bytes() == ctx.group_id()
            && !info.withdrawn
            && info.policy.confidentiality == x0x::groups::GroupConfidentiality::SignedPublic
            && info.policy.write_access != x0x::groups::GroupWriteAccess::ModeratedPublic
            && (info.policy.read_access == x0x::groups::GroupReadAccess::Public
                || info.has_active_member(&hex::encode(caller.as_bytes())))
        {
            ctx.update_from_group(info);
            return true;
        }
    }
    ctx.invalidate();
    false
}

struct SignedPublicCatchupQueueGuard {
    queue: Arc<std::sync::Mutex<Vec<(String, u64, x0x::identity::AgentId)>>>,
    group_key: String,
    signed_revision: u64,
    author: x0x::identity::AgentId,
}

impl Drop for SignedPublicCatchupQueueGuard {
    fn drop(&mut self) {
        let mut pending = self
            .queue
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        super::named_groups::release_signed_public_catchup_queue(
            &mut pending,
            &self.group_key,
            self.signed_revision,
            self.author,
        );
    }
}

fn install_public_kv_revision_catchup(
    state: &Arc<AppState>,
    ctx: &x0x::groups::PublicGroupKvContext,
    group_key: String,
) {
    let state = Arc::downgrade(state);
    let queue = Arc::new(std::sync::Mutex::new(Vec::new()));
    // Do not capture `ctx`. Clones share `skew_hook`, so a hook that owns a
    // clone keeps that context's roster, watch sender, and queue alive after
    // the caller drops it. `note_public_revision_skew` admits a valid context
    // and an active writer, and either exactly one revision of peer lag
    // (#1105 snapshot offer) or two or more revisions of local lag
    // (#2415 commit-log catch-up pull).
    ctx.set_revision_skew_hook(Arc::new(move |skew| {
        let offer_one_rev = skew.signed_revision.saturating_add(1) == skew.local_revision;
        // #2415: when this node lags the verified KV author by more than one
        // revision, pull commit-log catch-up pages from the author (leaving the
        // 1-revision skew path to #1105 single-revision bootstrap push).
        let pull_multi_rev = skew.signed_revision > skew.local_revision.saturating_add(1);
        if !offer_one_rev && !pull_multi_rev {
            return;
        }
        let Some(state) = state.upgrade() else {
            return;
        };
        let group_key = group_key.clone();
        let signed_revision = skew.signed_revision;
        let author = skew.author;
        {
            let mut pending = queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !super::named_groups::reserve_signed_public_catchup_queue(
                &mut pending,
                &group_key,
                signed_revision,
                author,
            ) {
                return;
            }
        }
        let task_state = Arc::clone(&state);
        let task_group = group_key.clone();
        let guard = SignedPublicCatchupQueueGuard {
            queue: Arc::clone(&queue),
            group_key,
            signed_revision,
            author,
        };
        if !state.spawn_detached(async move {
            if offer_one_rev {
                super::named_groups::offer_signed_public_kv_catchup(
                    &task_state,
                    &task_group,
                    signed_revision,
                    author,
                )
                .await;
            } else {
                let _ = super::named_groups::request_signed_public_catchup_if_behind(
                    &task_state,
                    &task_group,
                    author,
                    signed_revision,
                )
                .await;
            }
            drop(guard);
        }) {
            tracing::debug!(
                target: "x0x::kv",
                "shutdown has begun; signed-public revision catch-up was not offered"
            );
        }
    }));
}

fn public_kv_refresh(
    state: &Arc<AppState>,
    ctx: Arc<x0x::groups::PublicGroupKvContext>,
    group_key: String,
    topic: String,
    creator: AgentId,
) -> x0x::kv::sync::SecureRefreshFn {
    // Weak (#1269): the store's sync owns this closure and the daemon state
    // owns the store, so a strong capture would keep the state (and the
    // Agent and its history database) alive after shutdown. Once the state
    // is gone the context is invalidated (fail closed).
    let state = Arc::downgrade(state);
    Arc::new(move || {
        let ctx = Arc::clone(&ctx);
        let state = state.clone();
        let group_key = group_key.clone();
        let topic = topic.clone();
        Box::pin(async move {
            let Some(state) = state.upgrade() else {
                ctx.invalidate();
                return;
            };
            let valid = {
                let groups = state.named_groups.read().await;
                refresh_public_store_binding(
                    &ctx,
                    groups.get(&group_key),
                    creator,
                    &state.agent.agent_id(),
                )
            };
            if !valid {
                tracing::warn!(target: "x0x::kv", "retiring public group store {topic}: group binding is no longer eligible");
                let mut stores = state.kv_stores.write().await;
                if let Some(handle) = stores.get(&topic).cloned() {
                    handle.retire();
                    stores.remove(&topic);
                }
            }
        }) as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
    })
}

/// Result of re-checking a bound GSS store against its live group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GssBindingRefresh {
    /// Eligible and keyed: the context mirrors the live group.
    Current,
    /// Eligible, but this daemon has no secret for the current epoch yet.
    /// A removal-first GSS rotation (ADR 0024 §6) clears the secret before
    /// the survivor's `SecureShareDelivered` lands (#1266). The context
    /// mirrors that keyless state, so seal, open and local writes fail
    /// closed. The handle stays bound, and the first refresh after the share
    /// installs re-arms the same context.
    KeyPending,
    /// The binding is no longer eligible: the context is invalidated and the
    /// handle must be retired.
    Ineligible,
}

/// Used by the real per-record refresh hook; invalidation also fences clones.
fn refresh_gss_store_binding(
    ctx: &x0x::groups::GssKvSecureContext,
    info: Option<&x0x::groups::GroupInfo>,
    creator: AgentId,
    caller: &AgentId,
) -> GssBindingRefresh {
    if let Some(info) = info {
        if info.creator == creator
            && info.stable_group_id().as_bytes() == ctx.group_id()
            && validate_gss_store_membership(info, caller).is_ok()
        {
            ctx.update_from_group(info);
            return if info.shared_secret.is_some() {
                GssBindingRefresh::Current
            } else {
                GssBindingRefresh::KeyPending
            };
        }
    }
    ctx.invalidate();
    GssBindingRefresh::Ineligible
}

/// Deterministic refresh hook for a GSS encrypted-store context: re-reads
/// the authoritative group from the daemon's named-groups map (under the
/// read guard — no `GroupInfo` clone) and refreshes the context snapshot.
/// The sync loops call this before every seal/open, so a rekey or roster
/// change takes effect on the very next record. Only an ineligible binding
/// retires the handle; a pending key for the current epoch does not (#1266).
/// The first refresh that finds the key installed again after a pending
/// one starts one bounded state repair, so records dropped in the gap come
/// back.
///
/// The hook holds the daemon state only weakly: the store's sync owns this
/// closure, and the daemon state owns the store, so a strong capture would
/// keep the state (and the Agent and its history database) alive after
/// shutdown. Once the state is gone the context is invalidated (fail
/// closed).
pub(in crate::server) fn gss_kv_refresh(
    state: &Arc<AppState>,
    ctx: Arc<x0x::groups::GssKvSecureContext>,
    group_key: String,
    topic: String,
    creator: AgentId,
) -> x0x::kv::sync::SecureRefreshFn {
    let state = Arc::downgrade(state);
    // Set by a KeyPending refresh; taken by the next Current one. Both are
    // decided under the named-groups read guard, and a share installs under
    // its write guard, so a stale KeyPending refresh cannot set the latch
    // again after the Current refresh that took it.
    let key_gap = Arc::new(std::sync::atomic::AtomicBool::new(false));
    Arc::new(move || {
        let ctx = Arc::clone(&ctx);
        let state = state.clone();
        let group_key = group_key.clone();
        let topic = topic.clone();
        let key_gap = Arc::clone(&key_gap);
        Box::pin(async move {
            let Some(state) = state.upgrade() else {
                ctx.invalidate();
                return;
            };
            let (outcome, start_repair) = {
                let groups = state.named_groups.read().await;
                let outcome = refresh_gss_store_binding(
                    &ctx,
                    groups.get(&group_key),
                    creator,
                    &state.agent.agent_id(),
                );
                #[cfg(test)]
                key_gap_test_seam::pause_point(&topic, outcome).await;
                let start_repair = match outcome {
                    GssBindingRefresh::Current => {
                        key_gap.swap(false, std::sync::atomic::Ordering::AcqRel)
                    }
                    GssBindingRefresh::KeyPending => {
                        key_gap.store(true, std::sync::atomic::Ordering::Release);
                        false
                    }
                    GssBindingRefresh::Ineligible => false,
                };
                (outcome, start_repair)
            };
            // The group ciphertext boundary (ADR 0110 §4). The GSS seal is
            // synchronous, so this async hook, which the sync loops run
            // before every seal, sets the context's hold. It runs after the
            // named-groups guard above is released.
            if outcome != GssBindingRefresh::Ineligible {
                let withheld =
                    super::named_groups::group_ciphertext_withheld(&state, &group_key, None)
                        .await
                        .map(super::named_groups::GroupCiphertextHold::reason);
                ctx.set_seal_withheld(withheld);
            }
            if start_repair {
                spawn_gss_key_gap_repair(&state, topic);
            } else if outcome == GssBindingRefresh::Ineligible {
                tracing::warn!(target: "x0x::kv", "retiring encrypted store {topic}: group binding is no longer eligible");
                let mut stores = state.kv_stores.write().await;
                if let Some(h) = stores.get(&topic).cloned() {
                    h.retire();
                    stores.remove(&topic);
                }
            }
        }) as std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
    })
}

/// Upper bound for one whole key-gap repair (#1266): the store lookup, the
/// first request, the wait out of the holders' response cooldown and the
/// single retry, including waits for the GSS publication gate.
const GSS_KEY_GAP_REPAIR_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

/// #1266: after a key gap, ask the group for this store's current state.
///
/// The repair runs as a tracked Agent task, because the refresh hook runs
/// inside receive and seal sections: it is refused once shutdown has begun,
/// every wait ends when the Agent's shutdown token is cancelled, and Agent
/// shutdown joins it before the daemon releases its instance locks. It holds
/// the daemon state only weakly and only for the store lookup.
fn spawn_gss_key_gap_repair(state: &Arc<AppState>, topic: String) {
    #[cfg(test)]
    key_gap_test_seam::record_repair(&topic);
    let weak = Arc::downgrade(state);
    let shutdown = state.agent.shutdown_token();
    state.agent.spawn_tracked(async move {
        let outcome = tokio::select! {
            biased;
            () = shutdown.cancelled() => return,
            outcome = tokio::time::timeout(
                GSS_KEY_GAP_REPAIR_DEADLINE,
                run_gss_key_gap_repair(weak, &topic),
            ) => outcome,
        };
        match outcome {
            Ok(Ok(0)) => tracing::debug!(
                target: "x0x::kv",
                "encrypted store {topic}: key-gap state request not sent"
            ),
            Ok(Ok(requests)) => tracing::info!(
                target: "x0x::kv",
                "encrypted store {topic}: group key re-armed after a gap; sent {requests} state request(s)"
            ),
            Ok(Err(error)) => tracing::warn!(
                target: "x0x::kv",
                "encrypted store {topic}: key-gap state request failed: {error}"
            ),
            Err(_) => tracing::warn!(
                target: "x0x::kv",
                "encrypted store {topic}: key-gap state repair timed out"
            ),
        }
    });
}

async fn run_gss_key_gap_repair(
    state: std::sync::Weak<AppState>,
    topic: &str,
) -> x0x::error::Result<u8> {
    let handle = {
        let Some(state) = state.upgrade() else {
            return Ok(0);
        };
        let handle = state.kv_stores.read().await.get(topic).cloned();
        handle
    };
    match handle {
        Some(handle) => handle.request_state_repair().await,
        None => Ok(0),
    }
}

/// #1266 test seam, keyed by store topic so parallel tests in one process
/// cannot interfere: a one-shot pause between a refresh's `KeyPending`
/// observation and its latch decision, and a count of started repairs.
#[cfg(test)]
pub(in crate::server) mod key_gap_test_seam {
    use super::GssBindingRefresh;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Default)]
    pub(in crate::server) struct Pause {
        pub(in crate::server) reached: tokio::sync::Notify,
        pub(in crate::server) release: tokio::sync::Notify,
    }

    fn pauses() -> &'static Mutex<HashMap<String, Arc<Pause>>> {
        static PAUSES: OnceLock<Mutex<HashMap<String, Arc<Pause>>>> = OnceLock::new();
        PAUSES.get_or_init(Default::default)
    }

    fn repairs_started() -> &'static Mutex<HashMap<String, usize>> {
        static REPAIRS: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
        REPAIRS.get_or_init(Default::default)
    }

    /// Pause the next `KeyPending` refresh of `topic` once.
    pub(in crate::server) fn arm(topic: &str) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        pauses()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(topic.to_string(), Arc::clone(&pause));
        pause
    }

    pub(super) async fn pause_point(topic: &str, outcome: GssBindingRefresh) {
        if outcome != GssBindingRefresh::KeyPending {
            return;
        }
        let pause = pauses()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(topic);
        if let Some(pause) = pause {
            pause.reached.notify_one();
            pause.release.notified().await;
        }
    }

    pub(super) fn record_repair(topic: &str) {
        *repairs_started()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(topic.to_string())
            .or_default() += 1;
    }

    pub(in crate::server) fn repairs(topic: &str) -> usize {
        repairs_started()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(topic)
            .copied()
            .unwrap_or_default()
    }
}

/// Retire EVERY encrypted store handle bound to `stable_group_id` (topic
/// prefix `x0x/group/<gid>/kv/`): invalidate its secure context (local
/// authorization fails closed immediately, even for handles cloned
/// elsewhere) and cancel its sync loops.
///
/// Called from the group-lifecycle paths — leave, group deletion, and
/// state withdrawal — so a departed member cannot keep reading, writing,
/// or publishing old-epoch records through a live handle. The per-store
/// refresh hook ([`gss_kv_refresh`]) is the second layer: it invalidates
/// and retires on the next sync activity even if a lifecycle path is
/// missed.
pub(in crate::server) async fn retire_group_kv_stores(state: &AppState, stable_group_id: &str) {
    let prefix = format!("x0x/group/{stable_group_id}/kv/");
    let mut stores = state.kv_stores.write().await;
    let doomed: Vec<String> = stores
        .keys()
        .filter(|topic| topic.starts_with(&prefix))
        .cloned()
        .collect();
    for topic in &doomed {
        if let Some(h) = stores.get(topic).cloned() {
            tracing::info!(
                target: "x0x::kv",
                "retiring encrypted store {topic}: group {stable_group_id} left/removed/withdrawn"
            );
            h.retire();
            stores.remove(topic);
        }
    }
}

/// Retire a cached handle whose binding no longer matches, before it is
/// unregistered (#757). Callers hold the group membership guard and no
/// map/store guard.
///
/// The decision follows the CACHED sync, not the plane being opened: a policy
/// change (e.g. TreeKEM -> SignedPublic) keeps the topic, so any plane's
/// mismatch arm can find any kind of sync. A TreeKEM sync's receive section
/// takes that same membership guard (`TreeKemGroupStoreProtector::open_record`
/// / `merge_main_record`) while holding its lifecycle lock, so draining it
/// here would deadlock, so it gets non-blocking `retire`; its detached drain
/// retains the path fence until the receive section settles. GSS and public
/// sections take only `named_groups` / `kv_stores` (refresh hook), which are
/// not held here, so they are drained inline.
async fn retire_mismatched_cached_store(handle: &x0x::KvStoreHandle) {
    if handle.is_treekem_protected() {
        handle.retire();
    } else {
        handle.retire_and_drain().await;
    }
}

async fn claim_bound_store_open(
    state: &Arc<AppState>,
    expected: &GssGroupStoreBinding,
) -> x0x::KvStoreOpenLease {
    state
        .agent
        .claim_group_kv_store_open(
            &expected.name,
            &expected.stable_group_id,
            &state.kv_store_state_dir,
        )
        .await
}

/// Called only after the snapshot-path lease has been claimed and while the
/// canonical store reservation and group membership guard are held. Re-resolve
/// before touching a cached handle or starting sync.
async fn open_bound_gss_store(
    state: &Arc<AppState>,
    expected: &GssGroupStoreBinding,
    snapshot_lease: x0x::KvStoreOpenLease,
) -> Result<
    (
        x0x::KvStoreHandle,
        Arc<x0x::groups::GssKvSecureContext>,
        bool,
    ),
    GroupStoreResponse,
> {
    let secure = {
        let groups = state.named_groups.read().await;
        let current = resolve_gss_group_store(
            &groups,
            &expected.group_key,
            &expected.name,
            &state.agent.agent_id(),
        )?;
        if &current != expected {
            return Err(api_error(
                StatusCode::CONFLICT,
                "group store binding changed during open",
            ));
        }
        let info = groups
            .get(&current.group_key)
            .ok_or_else(|| not_found("group not found"))?;
        Arc::new(
            x0x::groups::GssKvSecureContext::from_group(info)
                .ok_or_else(|| api_error(StatusCode::CONFLICT, "group secret unavailable"))?,
        )
    };
    let cached = { state.kv_stores.read().await.get(&expected.topic).cloned() };
    if let Some(handle) = cached {
        if handle
            .validate_group_binding(
                &expected.name,
                &expected.stable_group_id,
                expected.creator,
                x0x::GroupStoreProtection::Encrypted,
            )
            .await
            .is_err()
        {
            retire_mismatched_cached_store(&handle).await;
            state.kv_stores.write().await.remove(&expected.topic);
            return Err(api_error(
                StatusCode::CONFLICT,
                "cached group store binding mismatch or retired context",
            ));
        }
        return Ok((handle, secure, false));
    }
    let refresh = gss_kv_refresh(
        state,
        Arc::clone(&secure),
        expected.group_key.clone(),
        expected.topic.clone(),
        expected.creator,
    );
    let handle = state
        .agent
        .open_group_kv_store_persistent(
            &expected.name,
            &expected.stable_group_id,
            expected.creator,
            Arc::clone(&secure) as Arc<dyn KvSecureContext>,
            refresh,
            snapshot_lease,
            Arc::clone(&state.gss_publication_gate),
        )
        .await
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?;
    Ok((handle, secure, true))
}

async fn open_bound_treekem_store(
    state: &Arc<AppState>,
    expected: &GssGroupStoreBinding,
    snapshot_lease: x0x::KvStoreOpenLease,
) -> Result<(x0x::KvStoreHandle, u64, bool), GroupStoreResponse> {
    let authorization = {
        let groups = state.named_groups.read().await;
        let current = resolve_treekem_group_store(
            &groups,
            &expected.group_key,
            &expected.name,
            &state.agent.agent_id(),
        )?;
        if &current != expected {
            return Err(api_error(
                StatusCode::CONFLICT,
                "TreeKEM group store binding changed during open",
            ));
        }
        let info = groups
            .get(&current.group_key)
            .ok_or_else(|| not_found("group not found"))?;
        let authorization = x0x::groups::TreeKemKvAuthorizationContext::from_group(info)
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "TreeKEM group unavailable"))?;
        Arc::new(authorization)
    };
    let live = state
        .treekem_groups
        .read()
        .await
        .get(&expected.group_key)
        .cloned()
        .ok_or_else(|| api_error(StatusCode::CONFLICT, "TreeKEM ratchet unavailable"))?;
    let epoch = live.lock().await.epoch();
    let cached = { state.kv_stores.read().await.get(&expected.topic).cloned() };
    if let Some(handle) = cached {
        if handle
            .validate_group_binding(
                &expected.name,
                &expected.stable_group_id,
                expected.creator,
                x0x::GroupStoreProtection::TreeKemEncrypted,
            )
            .await
            .is_ok()
        {
            return Ok((handle, epoch, false));
        }
        retire_mismatched_cached_store(&handle).await;
        state.kv_stores.write().await.remove(&expected.topic);
        return Err(api_error(
            StatusCode::CONFLICT,
            "cached TreeKEM group store binding mismatch",
        ));
    }
    let protector: x0x::kv::SharedTreeKemKvProtector = Arc::new(TreeKemGroupStoreProtector::new(
        state,
        expected,
        Arc::clone(&authorization),
    ));
    let handle = state
        .agent
        .open_treekem_group_kv_store_persistent(
            &expected.name,
            &expected.stable_group_id,
            expected.creator,
            authorization,
            protector,
            snapshot_lease,
        )
        .await
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?;
    Ok((handle, epoch, true))
}

async fn open_bound_public_store(
    state: &Arc<AppState>,
    expected: &GssGroupStoreBinding,
    snapshot_lease: x0x::KvStoreOpenLease,
) -> Result<
    (
        x0x::KvStoreHandle,
        Arc<x0x::groups::PublicGroupKvContext>,
        bool,
    ),
    GroupStoreResponse,
> {
    let context = {
        let groups = state.named_groups.read().await;
        let current = resolve_public_group_store(
            &groups,
            &expected.group_key,
            &expected.name,
            &state.agent.agent_id(),
        )?;
        if &current != expected {
            return Err(api_error(
                StatusCode::CONFLICT,
                "public group store binding changed during open",
            ));
        }
        let info = groups
            .get(&current.group_key)
            .ok_or_else(|| not_found("group not found"))?;
        Arc::new(
            x0x::groups::PublicGroupKvContext::from_group(info)
                .ok_or_else(|| bad_request("group is not SignedPublic"))?,
        )
    };
    install_public_kv_revision_catchup(state, &context, expected.group_key.clone());
    // Drop the map read guard before any mismatch cleanup takes the write
    // guard. In edition 2021 an `if let` scrutinee temporary otherwise lives
    // through the whole arm and self-deadlocks on `write().await` below.
    let cached = {
        let stores = state.kv_stores.read().await;
        stores.get(&expected.topic).cloned()
    };
    if let Some(handle) = cached {
        if handle
            .validate_group_binding(
                &expected.name,
                &expected.stable_group_id,
                expected.creator,
                x0x::GroupStoreProtection::PublicSigned,
            )
            .await
            .is_ok()
        {
            return Ok((handle, context, false));
        }
        retire_mismatched_cached_store(&handle).await;
        state.kv_stores.write().await.remove(&expected.topic);
        return Err(api_error(
            StatusCode::CONFLICT,
            "cached public group store binding mismatch",
        ));
    }
    let refresh = public_kv_refresh(
        state,
        Arc::clone(&context),
        expected.group_key.clone(),
        expected.topic.clone(),
        expected.creator,
    );
    let handle = state
        .agent
        .open_public_group_kv_store_persistent(
            &expected.name,
            &expected.stable_group_id,
            expected.creator,
            Arc::clone(&context) as Arc<dyn KvSecureContext>,
            refresh,
            snapshot_lease,
        )
        .await
        .map_err(|e| api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?;
    Ok((handle, context, true))
}

/// Shared metadata payload for create / idempotent re-open responses.
async fn group_store_json(
    handle: &x0x::KvStoreHandle,
    topic: &str,
    store_id: &x0x::kv::KvStoreId,
    stable_group_id: &str,
    epoch: u64,
    policy: &str,
) -> serde_json::Value {
    let ownership = handle.ownership_info().await;
    serde_json::json!({
        "ok": true,
        "id": topic,
        "store_id": hex::encode(store_id.as_bytes()),
        "group_id": stable_group_id,
        "topic": topic,
        "policy": policy,
        "epoch": epoch,
        "checkpoint_available": handle.has_checkpoint().await,
        "ownership": ownership,
    })
}

/// `POST /groups/:id/stores` — open (create or re-open) a group-scoped
/// ENCRYPTED KvStore bound to the named group (#341 Phase B, design:
/// `docs/design/encrypted-kvstore.md`).
///
/// Store identity is deterministic from `(stable group id, name)`, so every
/// member computes the same store id and topic with no out-of-band anchor;
/// ownership is anchored on the GROUP CREATOR. Every publication is
/// sign-then-encrypt sealed under the group's current secret epoch and the
/// v1 write rule is active group membership.
///
/// Guards: caller must be an active member, the group must be
/// `MlsEncrypted` on the GSS plane (the v1 backend, ADR-0010), and a rider
/// token must explicitly cover the group (ADR-0039 deny-by-default).
///
/// Idempotent: opening an already-open store returns 200 with its metadata
/// instead of a conflict.
pub(in crate::server) async fn create_group_kv_store(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Json(req): Json<CreateGroupStoreRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    #[derive(Clone, Copy)]
    enum StorePlane {
        Gss,
        TreeKem,
        Public,
    }
    let (binding, plane) = {
        let groups = state.named_groups.read().await;
        let plane = match find_store_group(&groups, &id) {
            Ok((_, info))
                if info.policy.confidentiality
                    == x0x::groups::GroupConfidentiality::SignedPublic =>
            {
                StorePlane::Public
            }
            Ok((_, info)) if info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem => {
                StorePlane::TreeKem
            }
            Ok(_) => StorePlane::Gss,
            Err(response) => return response,
        };
        let resolved = match plane {
            StorePlane::Public => {
                resolve_public_group_store(&groups, &id, &req.name, &state.agent.agent_id())
            }
            StorePlane::TreeKem => {
                resolve_treekem_group_store(&groups, &id, &req.name, &state.agent.agent_id())
            }
            StorePlane::Gss => {
                resolve_gss_group_store(&groups, &id, &req.name, &state.agent.agent_id())
            }
        };
        match resolved {
            Ok(binding) => (binding, plane),
            Err(response) => return response,
        }
    };
    // S4 group-access core: the rider grant on the binding's stable id,
    // at the inline check's exact position (owners pass on class; since
    // #1094 the middleware admits a `scratch:read_write` rider here, so
    // this grant arm is the group-level half of that admission and stays
    // defence in depth for scopeless riders).
    if let Err((code, body)) =
        crate::server::group_access::admit_group_store_route(&actor, &binding.stable_group_id)
    {
        return (code, body);
    }
    // Issue #1094 / ADR 0075 decision 5: a rider may open ONLY the
    // `scratch` store, and only with the `scratch:read_write` scope (the
    // auth middleware admits the route on that scope; this is the
    // name-level half of the check, on the resolved binding). A store grant
    // (#2878) covers keys and never this route.
    if let crate::server::rider_auth::ActorContext::Rider { scopes, .. } = &actor {
        if binding.name != crate::server::rider_auth::SCRATCH_STORE_NAME {
            return forbidden("riders may open only the scratch store");
        }
        if !crate::server::rider_auth::scopes_allow_scratch(scopes, true) {
            return forbidden("rider token is missing scope scratch:read_write");
        }
    }
    // Lock order: store reservation -> snapshot lease -> group membership
    // (matches `rehydrate_one` -> `restore_bound_gss_store`, `import_legacy_page_store`,
    // and `delete_kv_store`).
    let reservation = crdt_subscriptions::handle_reservation(
        &state,
        crdt_subscriptions::KIND_KV_STORE,
        &binding.topic,
    )
    .await;
    let _reservation_guard = reservation.lock().await;
    let snapshot_lease = claim_bound_store_open(&state, &binding).await;
    // Use the same alias-canonicalizing mutex as all group membership writers.
    let membership = super::named_groups::group_membership_lock(&state, &binding.group_key).await;
    let _membership_guard = membership.lock().await;
    let (handle, epoch, created) = match plane {
        StorePlane::Public => match open_bound_public_store(&state, &binding, snapshot_lease).await
        {
            Ok((handle, context, created)) => (handle, context.current_epoch(), created),
            Err(response) => return response,
        },
        StorePlane::TreeKem => {
            match open_bound_treekem_store(&state, &binding, snapshot_lease).await {
                Ok(opened) => opened,
                Err(response) => return response,
            }
        }
        StorePlane::Gss => match open_bound_gss_store(&state, &binding, snapshot_lease).await {
            Ok((handle, context, created)) => (handle, context.current_epoch(), created),
            Err(response) => return response,
        },
    };
    if created {
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle.clone());
        let mut extra = serde_json::Map::new();
        extra.insert(
            "policy".into(),
            serde_json::Value::String(if matches!(plane, StorePlane::Public) {
                "group_signed".into()
            } else {
                "encrypted".into()
            }),
        );
        extra.insert(
            "expected_owner".into(),
            serde_json::Value::String(hex::encode(binding.creator.as_bytes())),
        );
        extra.insert(
            "stable_group_id".into(),
            serde_json::Value::String(binding.stable_group_id.clone()),
        );
        if !matches!(plane, StorePlane::Public) {
            extra.insert(
                "secure_plane".into(),
                serde_json::Value::String(match plane {
                    StorePlane::TreeKem => "treekem".into(),
                    StorePlane::Gss | StorePlane::Public => "gss".into(),
                }),
            );
        }
        if let Err(e) = crdt_subscriptions::record(
            &state,
            crdt_subscriptions::CrdtSubscriptionEntry {
                kind: crdt_subscriptions::KIND_KV_STORE.to_string(),
                id: binding.topic.clone(),
                name: binding.name.clone(),
                topic: binding.topic.clone(),
                role: crdt_subscriptions::ROLE_CREATED.to_string(),
                extra,
            },
        )
        .await
        {
            handle.retire();
            state.kv_stores.write().await.remove(&binding.topic);
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to persist subscription registration: {e}"),
            );
        }
    }
    (
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(
            group_store_json(
                &handle,
                &binding.topic,
                &binding.store_id,
                &binding.stable_group_id,
                epoch,
                if matches!(plane, StorePlane::Public) {
                    "group_signed"
                } else {
                    "encrypted"
                },
            )
            .await,
        ),
    )
}

/// Manifest binding must agree with current group authority, not supply it.
fn validate_gss_store_manifest(
    entry: &crdt_subscriptions::CrdtSubscriptionEntry,
    binding: &GssGroupStoreBinding,
    expected_policy: &str,
    expected_secure_plane: Option<&str>,
) -> Result<(), GroupStoreResponse> {
    let recorded_plane = entry.extra.get("secure_plane").and_then(|v| v.as_str());
    let plane_matches = match expected_secure_plane {
        Some("gss") => recorded_plane.is_none() || recorded_plane == Some("gss"),
        Some(expected) => recorded_plane == Some(expected),
        None => recorded_plane.is_none(),
    };
    if entry.id != binding.topic
        || entry.topic != binding.topic
        || entry.name != binding.name
        || entry.extra.get("stable_group_id").and_then(|v| v.as_str())
            != Some(binding.stable_group_id.as_str())
        || entry
            .extra
            .get("expected_owner")
            .and_then(|v| v.as_str())
            .and_then(|owner| parse_agent_id_hex(owner).ok())
            != Some(binding.creator)
        || entry.extra.get("policy").and_then(|v| v.as_str()) != Some(expected_policy)
        || !plane_matches
    {
        return Err(api_error(
            StatusCode::CONFLICT,
            "encrypted store manifest binding mismatch",
        ));
    }
    Ok(())
}

/// Encrypted restore's final decision. Caller holds the per-entry reservation;
/// canonical ID validation precedes cached lookup and prevents alternate keys
/// from evading that reservation. Membership stays serialized through install.
pub(in crate::server) async fn restore_bound_gss_store(
    state: &Arc<AppState>,
    entry: &crdt_subscriptions::CrdtSubscriptionEntry,
) -> Result<bool, GroupStoreResponse> {
    let stable = entry
        .extra
        .get("stable_group_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| bad_request("encrypted store manifest has no stable group ID"))?;
    let public = entry.extra.get("policy").and_then(|v| v.as_str()) == Some("group_signed");
    let (binding, treekem) = {
        let groups = state.named_groups.read().await;
        if public {
            (
                resolve_public_group_store(&groups, stable, &entry.name, &state.agent.agent_id())?,
                false,
            )
        } else {
            let (_, info) = find_store_group(&groups, stable)?;
            if info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem {
                (
                    resolve_treekem_group_store(
                        &groups,
                        stable,
                        &entry.name,
                        &state.agent.agent_id(),
                    )?,
                    true,
                )
            } else {
                (
                    resolve_gss_group_store(&groups, stable, &entry.name, &state.agent.agent_id())?,
                    false,
                )
            }
        }
    };
    validate_gss_store_manifest(
        entry,
        &binding,
        if public { "group_signed" } else { "encrypted" },
        if public {
            None
        } else if treekem {
            Some("treekem")
        } else {
            Some("gss")
        },
    )?;
    let snapshot_lease = claim_bound_store_open(state, &binding).await;
    let membership = super::named_groups::group_membership_lock(state, &binding.group_key).await;
    let _membership_guard = membership.lock().await;
    let (handle, created) = if public {
        let (handle, _, created) = open_bound_public_store(state, &binding, snapshot_lease).await?;
        (handle, created)
    } else if treekem {
        let (handle, _, created) =
            open_bound_treekem_store(state, &binding, snapshot_lease).await?;
        (handle, created)
    } else {
        let (handle, _, created) = open_bound_gss_store(state, &binding, snapshot_lease).await?;
        (handle, created)
    };
    if created {
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle);
    }
    Ok(created)
}

fn legacy_page_app(app: &str) -> Result<&'static str, GroupStoreResponse> {
    match app.trim().to_ascii_lowercase().as_str() {
        "wiki" => Ok("wiki"),
        "web" => Ok("web"),
        _ => Err(bad_request("legacy import app must be wiki or web")),
    }
}

fn legacy_page_topic(stable_group_id: &str, app: &str) -> Result<String, GroupStoreResponse> {
    let prefix = stable_group_id
        .get(..16)
        .ok_or_else(|| bad_request("stable group id is too short for a legacy alias"))?;
    Ok(format!("x0x-{app}-{prefix}"))
}

async fn load_legacy_page_store(
    state: &AppState,
    stable_group_id: &str,
    app: &str,
    requested_source_id: Option<&str>,
) -> Result<Option<LoadedLegacyStore>, GroupStoreResponse> {
    let topic = legacy_page_topic(stable_group_id, app)?;
    let owner = state.agent.agent_id();
    let owner_hex = hex::encode(owner.as_bytes());
    let store_id = x0x::kv::KvStoreId::for_topic_owner(&topic, &owner);
    let store_id_hex = hex::encode(store_id.as_bytes());
    if requested_source_id.is_some_and(|requested| requested != store_id_hex) {
        return Err(api_error(
            StatusCode::CONFLICT,
            "source id does not match the exact legacy manifest binding",
        ));
    }
    let manifest = crdt_subscriptions::probe_manifest_strict(&state.crdt_subscriptions_path)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::CONFLICT,
                format!("legacy subscription manifest is unreadable: {error}"),
            )
        })?
        .unwrap_or_default();
    let Some(entry) = manifest.entries.iter().find(|entry| {
        entry.kind == crdt_subscriptions::KIND_KV_STORE && entry.id == topic && entry.topic == topic
    }) else {
        return Ok(None);
    };
    if entry.role != crdt_subscriptions::ROLE_CREATED
        || !entry.name.eq_ignore_ascii_case(app)
        || entry.extra.get("policy").and_then(|value| value.as_str()) != Some("signed")
        || entry
            .extra
            .get("expected_owner")
            .and_then(|value| value.as_str())
            != Some(owner_hex.as_str())
    {
        return Err(api_error(
            StatusCode::CONFLICT,
            "legacy source manifest authority binding is invalid",
        ));
    }
    let snapshot_path = state.kv_store_state_dir.join(format!("{store_id_hex}.bin"));
    let metadata = tokio::fs::metadata(&snapshot_path).await.map_err(|error| {
        api_error(
            StatusCode::CONFLICT,
            format!("legacy source snapshot is unavailable: {error}"),
        )
    })?;
    if metadata.len() > LEGACY_PAGE_SNAPSHOT_MAX_BYTES {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "legacy source snapshot exceeds the migration limit",
        ));
    }
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(&snapshot_path)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::CONFLICT,
                format!("legacy source snapshot cannot be read: {error}"),
            )
        })?;
    let mut bytes = Vec::new();
    file.take(LEGACY_PAGE_SNAPSHOT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::CONFLICT,
                format!("legacy source snapshot cannot be read: {error}"),
            )
        })?;
    if bytes.len() as u64 > LEGACY_PAGE_SNAPSHOT_MAX_BYTES {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "legacy source snapshot exceeds the migration limit",
        ));
    }
    let store = x0x::kv::sync::load_snapshot_bytes(&bytes).map_err(|error| {
        api_error(
            StatusCode::CONFLICT,
            format!("legacy source snapshot is invalid: {error}"),
        )
    })?;
    if store.id() != &store_id
        || store.owner() != Some(&owner)
        || store.policy() != &x0x::kv::AccessPolicy::Signed
    {
        return Err(api_error(
            StatusCode::CONFLICT,
            "legacy source snapshot binding is invalid",
        ));
    }
    Ok(Some(LoadedLegacyStore {
        store,
        store_id_hex,
        topic,
        owner,
        digest: hex::encode(blake3::hash(&bytes).as_bytes()),
        bytes,
    }))
}

fn group_writer(info: &x0x::groups::GroupInfo, agent: &AgentId) -> bool {
    TreeKemGroupStoreProtector::permits(info, agent, true)
        && !info.withdrawn
        && !info.is_fork_quarantined()
}

fn migration_authority_binding(info: &x0x::groups::GroupInfo) -> String {
    format!(
        "{}:{}:{}",
        info.state_revision,
        info.state_hash,
        info.security_binding.as_deref().unwrap_or("")
    )
}

async fn preview_legacy_import_conflicts(
    state: &AppState,
    destination_topic: &str,
    destination_store_id: &x0x::kv::KvStoreId,
    source: &x0x::kv::KvStore,
) -> Result<Vec<String>, GroupStoreResponse> {
    if let Some(handle) = state.kv_stores.read().await.get(destination_topic).cloned() {
        return Ok(handle.legacy_import_conflicts(source).await);
    }
    let path = state.kv_store_state_dir.join(format!(
        "{}.bin",
        hex::encode(destination_store_id.as_bytes())
    ));
    let file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(api_error(
                StatusCode::CONFLICT,
                format!("destination snapshot cannot be previewed: {error}"),
            ))
        }
    };
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    file.take(LEGACY_PAGE_SNAPSHOT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|error| {
            api_error(
                StatusCode::CONFLICT,
                format!("destination snapshot cannot be previewed: {error}"),
            )
        })?;
    if bytes.len() as u64 > LEGACY_PAGE_SNAPSHOT_MAX_BYTES {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "destination snapshot exceeds the migration preview limit",
        ));
    }
    let destination = x0x::kv::sync::load_snapshot_bytes(&bytes).map_err(|error| {
        api_error(
            StatusCode::CONFLICT,
            format!("destination snapshot cannot be previewed: {error}"),
        )
    })?;
    Ok(destination.legacy_import_conflicts(source))
}

pub(in crate::server) async fn list_legacy_page_imports(
    State(state): State<Arc<AppState>>,
    Path((id, app)): Path<(String, String)>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
) -> (StatusCode, Json<serde_json::Value>) {
    let app = match legacy_page_app(&app) {
        Ok(app) => app,
        Err(response) => return response,
    };
    let (stable_group_id, ambiguous, binding, can_import) = {
        let groups = state.named_groups.read().await;
        let (_, info) = match find_store_group(&groups, &id) {
            Ok(found) => found,
            Err(response) => return response,
        };
        let stable = info.stable_group_id().to_string();
        if id != stable {
            return bad_request("legacy imports require the full canonical group id");
        }
        // S4 group-access core: the owner-authority gate (durable or
        // session owner; every rider refused — the grant check that
        // followed inline was unreachable for riders and always-true
        // for owners, so the core folds it away).
        if let Err((code, body)) = crate::server::group_access::admit_legacy_import_route(&actor) {
            return (code, body);
        }
        let Some(prefix) = stable.get(..16) else {
            return bad_request("stable group id is too short for a legacy alias");
        };
        let matches = groups
            .values()
            .filter(|candidate| candidate.stable_group_id().starts_with(prefix))
            .count();
        let public = info.policy.confidentiality == x0x::groups::GroupConfidentiality::SignedPublic;
        let treekem = !public && info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem;
        let binding = if public {
            resolve_public_group_store(&groups, &id, app, &state.agent.agent_id())
        } else if treekem {
            resolve_treekem_group_store(&groups, &id, app, &state.agent.agent_id())
        } else {
            resolve_gss_group_store(&groups, &id, app, &state.agent.agent_id())
        };
        let binding = match binding {
            Ok(binding) => binding,
            Err(response) => return response,
        };
        let can_import = group_writer(info, &state.agent.agent_id());
        (stable, matches > 1, binding, can_import)
    };
    let source = match load_legacy_page_store(&state, &stable_group_id, app, None).await {
        Ok(source) => source,
        Err(response) => return response,
    };
    let receipts = match super::super::legacy_store_migration::read_receipts(
        &super::super::legacy_store_migration::journal_path(&state.kv_store_state_dir),
    )
    .await
    {
        Ok(receipts) => receipts,
        Err(error) => {
            return api_error(
                StatusCode::CONFLICT,
                format!("legacy import receipt journal is unreadable: {error}"),
            )
        }
    };
    let intents =
        match super::super::legacy_store_migration::read_intents(&state.kv_store_state_dir).await {
            Ok(intents) => intents,
            Err(error) => {
                return api_error(
                    StatusCode::CONFLICT,
                    format!("legacy import intent journal is unreadable: {error}"),
                )
            }
        };
    let local_endorser = hex::encode(state.agent.agent_id().as_bytes());
    let mut relevant_intents = Vec::new();
    for intent in intents {
        if receipts
            .iter()
            .any(|receipt| receipt.idempotency_key == intent.idempotency_key)
        {
            continue;
        }
        if intent.group_id != stable_group_id || intent.app != app {
            continue;
        }
        if intent.endorser != local_endorser {
            return api_error(
                StatusCode::CONFLICT,
                "legacy import intent owner binding is invalid",
            );
        }
        relevant_intents.push(intent);
    }
    let conflicts = match source.as_ref() {
        Some(source) => match preview_legacy_import_conflicts(
            &state,
            &binding.topic,
            &binding.store_id,
            &source.store,
        )
        .await
        {
            Ok(conflicts) => conflicts,
            Err(response) => return response,
        },
        None => Vec::new(),
    };
    let mut candidates = source
        .into_iter()
        .map(|source| {
            let receipt = receipts.iter().find(|receipt| {
                receipt.group_id == stable_group_id
                    && receipt.app == app
                    && receipt.source_store_id == source.store_id_hex
                    && receipt.source_digest == source.digest
            });
            LegacyStoreCandidate {
                target_group_id: stable_group_id.clone(),
                imported: receipt.is_some(),
                import_pending: false,
                publish_pending: receipt
                    .is_some_and(|receipt| receipt.publish_accepted_at_ms.is_none()),
                publish_accepted: receipt
                    .is_some_and(|receipt| receipt.publish_accepted_at_ms.is_some()),
                import_idempotency_key: receipt.map(|receipt| receipt.idempotency_key.clone()),
                source_store_id: source.store_id_hex,
                topic: source.topic,
                owner: hex::encode(source.owner.as_bytes()),
                source_digest: source.digest,
                active_keys: source.store.active_keys().len(),
                keys: {
                    let mut keys = source
                        .store
                        .active_keys()
                        .into_iter()
                        .cloned()
                        .collect::<Vec<_>>();
                    keys.sort();
                    keys
                },
                ambiguous_group_prefix: ambiguous,
                conflicts: conflicts.clone(),
                can_import,
                import_refusal_reason: (!can_import)
                    .then(|| "your current group role cannot endorse legacy history".to_string()),
            }
        })
        .collect::<Vec<_>>();
    for intent in relevant_intents {
        let recovered =
            match recover_intended_legacy_source(&state, &stable_group_id, app, &intent).await {
                Ok(source) => source,
                Err(response) => return response,
            };
        candidates.retain(|candidate| {
            candidate.source_store_id != intent.source_store_id
                || candidate.source_digest != intent.source_digest
                || candidate.import_pending
        });
        let conflicts = match preview_legacy_import_conflicts(
            &state,
            &binding.topic,
            &binding.store_id,
            &recovered.store,
        )
        .await
        {
            Ok(conflicts) => conflicts,
            Err(response) => return response,
        };
        let mut keys = recovered
            .store
            .active_keys()
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        keys.sort();
        candidates.push(LegacyStoreCandidate {
            target_group_id: stable_group_id.clone(),
            source_store_id: recovered.store_id_hex,
            topic: recovered.topic,
            owner: hex::encode(recovered.owner.as_bytes()),
            source_digest: recovered.digest,
            active_keys: keys.len(),
            keys,
            ambiguous_group_prefix: ambiguous,
            conflicts,
            imported: false,
            import_pending: true,
            publish_pending: false,
            publish_accepted: false,
            import_idempotency_key: Some(intent.idempotency_key),
            can_import,
            import_refusal_reason: (!can_import)
                .then(|| "your current group role cannot endorse legacy history".to_string()),
        });
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({"ok": true, "candidates": candidates})),
    )
}

pub(in crate::server) async fn download_legacy_page_import(
    State(state): State<Arc<AppState>>,
    Path((id, app, source_id)): Path<(String, String, String)>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Query(query): Query<LegacyDownloadQuery>,
) -> (StatusCode, Json<serde_json::Value>) {
    let app = match legacy_page_app(&app) {
        Ok(app) => app,
        Err(response) => return response,
    };
    let stable = {
        let groups = state.named_groups.read().await;
        let (_, info) = match find_store_group(&groups, &id) {
            Ok(found) => found,
            Err(response) => return response,
        };
        let stable = info.stable_group_id().to_string();
        if id != stable {
            return bad_request("legacy imports require the full canonical group id");
        }
        // S4 group-access core: the owner-authority gate, as on the
        // listing route.
        if let Err((code, body)) = crate::server::group_access::admit_legacy_import_route(&actor) {
            return (code, body);
        }
        stable
    };
    if let Some(idempotency_key) = query.idempotency_key.as_deref() {
        let intent = match super::super::legacy_store_migration::read_intent(
            &state.kv_store_state_dir,
            idempotency_key,
        )
        .await
        {
            Ok(Some(intent)) => intent,
            Ok(None) => return not_found("legacy import intent is not registered on this device"),
            Err(error) => {
                return api_error(
                    StatusCode::CONFLICT,
                    format!("legacy import intent is unreadable: {error}"),
                )
            }
        };
        if intent.group_id != stable
            || intent.app != app
            || intent.source_store_id != source_id
            || intent.endorser != hex::encode(state.agent.agent_id().as_bytes())
        {
            return api_error(
                StatusCode::CONFLICT,
                "legacy import intent does not match the requested source",
            );
        }
        let source = match recover_intended_legacy_source(&state, &stable, app, &intent).await {
            Ok(source) => source,
            Err(response) => return response,
        };
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "source_store_id": source.store_id_hex,
                "source_digest": source.digest,
                "snapshot_b64": BASE64.encode(source.bytes),
            })),
        );
    }
    match load_legacy_page_store(&state, &stable, app, Some(&source_id)).await {
        Ok(Some(source)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "source_store_id": source.store_id_hex,
                "source_digest": source.digest,
                "snapshot_b64": BASE64.encode(source.bytes),
            })),
        ),
        Ok(None) => not_found("legacy source is not registered on this device"),
        Err(response) => response,
    }
}

/// Test seam immediately before the destination write lock.
///
/// The import notifies `entered`, then waits on `release`, only for this
/// idempotency key. Other imports do not wait. Growth injected here is
/// visible to the locked retained-image measurement.
#[cfg(test)]
struct LegacyImportGap {
    key: &'static str,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[cfg(test)]
static LEGACY_IMPORT_GAP: std::sync::Mutex<Option<std::sync::Arc<LegacyImportGap>>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
async fn legacy_import_gap_point(idempotency_key: &str) {
    let gap = LEGACY_IMPORT_GAP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let Some(gap) = gap else {
        return;
    };
    if gap.key != idempotency_key {
        return;
    }
    gap.entered.notify_one();
    gap.release.notified().await;
}

/// Post-merge retained-image length for a destination that is not open yet.
///
/// The caller uses this only before open, so a refusal does not create an
/// empty snapshot. An already-open destination is measured later, under the
/// write lock that commits the merge. `None` means the trial merge failed;
/// the locked merge then reports that error.
async fn legacy_import_retained_image_len(
    state: &AppState,
    binding: &GssGroupStoreBinding,
    source: &x0x::kv::KvStore,
    source_owner: AgentId,
    endorser: AgentId,
    public: bool,
    treekem: bool,
) -> Result<Option<usize>, GroupStoreResponse> {
    let (destination, peer) =
        destination_for_legacy_budget(state, binding, public, treekem).await?;
    let mut trial = destination;
    // A live destination's clone shares the sequence allocator. This
    // measurement must not `fetch_max` it when the import is later refused.
    trial.detach_seq_counter();
    match trial.merge_legacy_signed_history(source, source_owner, endorser, peer) {
        Ok(()) => {}
        // #1970: the merge itself refuses an image past the hard limit; that
        // is the measurement, so the route refuses before it opens anything.
        Err(x0x::kv::KvError::StoreFull { image, .. }) => {
            return Ok(Some(usize::try_from(image).unwrap_or(usize::MAX)));
        }
        Err(_) => return Ok(None),
    }
    let image = bincode::serialize(&trial).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("legacy import retained image could not be measured: {error}"),
        )
    })?;
    Ok(Some(image.len()))
}

/// Live destination when it is open. Otherwise the snapshot on disk, or the
/// empty store the opener would create. This reads. It does not open or write.
async fn destination_for_legacy_budget(
    state: &AppState,
    binding: &GssGroupStoreBinding,
    public: bool,
    treekem: bool,
) -> Result<(x0x::kv::KvStore, saorsa_gossip_types::PeerId), GroupStoreResponse> {
    if let Some(handle) = state.kv_stores.read().await.get(&binding.topic).cloned() {
        let peer = handle.peer_id();
        let store = handle.sync.read().await.clone();
        return Ok((store, peer));
    }
    let path = x0x::kv_snapshot_path(&state.kv_store_state_dir, &binding.store_id);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let store = x0x::kv::sync::load_snapshot_bytes(&bytes).map_err(|error| {
                api_error(
                    StatusCode::CONFLICT,
                    format!("destination snapshot cannot be measured: {error}"),
                )
            })?;
            Ok((store, saorsa_gossip_types::PeerId::new([0; 32])))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let store = empty_legacy_import_destination(state, binding, public, treekem).await?;
            Ok((store, saorsa_gossip_types::PeerId::new([0; 32])))
        }
        Err(error) => Err(api_error(
            StatusCode::CONFLICT,
            format!("destination snapshot cannot be measured: {error}"),
        )),
    }
}

async fn empty_legacy_import_destination(
    state: &AppState,
    binding: &GssGroupStoreBinding,
    public: bool,
    treekem: bool,
) -> Result<x0x::kv::KvStore, GroupStoreResponse> {
    let groups = state.named_groups.read().await;
    let info = groups
        .get(&binding.group_key)
        .ok_or_else(|| not_found("group not found"))?;
    let group_id = binding.stable_group_id.as_bytes().to_vec();
    let store = if public {
        let context = std::sync::Arc::new(
            x0x::groups::PublicGroupKvContext::from_group(info)
                .ok_or_else(|| bad_request("group is not SignedPublic"))?,
        );
        x0x::kv::KvStore::new_group_signed(
            binding.store_id,
            binding.name.clone(),
            binding.creator,
            group_id,
            context,
        )
    } else if treekem {
        let authorization = std::sync::Arc::new(
            x0x::groups::TreeKemKvAuthorizationContext::from_group(info)
                .ok_or_else(|| api_error(StatusCode::CONFLICT, "TreeKEM group unavailable"))?,
        );
        let secure: std::sync::Arc<dyn x0x::kv::encrypted::KvSecureContext> = authorization;
        x0x::kv::KvStore::new_treekem_encrypted(
            binding.store_id,
            binding.name.clone(),
            binding.creator,
            group_id,
            secure,
        )
    } else {
        let secure = std::sync::Arc::new(
            x0x::groups::GssKvSecureContext::from_group(info)
                .ok_or_else(|| api_error(StatusCode::CONFLICT, "group secret unavailable"))?,
        );
        x0x::kv::KvStore::new_encrypted(
            binding.store_id,
            binding.name.clone(),
            binding.creator,
            group_id,
            secure,
        )
    };
    store.map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("legacy import destination could not be measured: {error}"),
        )
    })
}

/// Rebuild the reviewed legacy source from a durable pre-merge intent.
///
/// The preserved bytes must still match the intent's recorded digest and the
/// deterministic (topic, owner, policy, store id) binding, so a corrupt or
/// tampered journal cannot inject foreign content into the canonical
/// destination. This NEVER reads the live legacy store — recovery replays
/// exactly what was reviewed.
async fn recover_intended_legacy_source(
    state: &AppState,
    stable_group_id: &str,
    app: &str,
    intent: &super::super::legacy_store_migration::LegacyImportIntent,
) -> Result<LoadedLegacyStore, GroupStoreResponse> {
    let topic = legacy_page_topic(stable_group_id, app)?;
    let owner = state.agent.agent_id();
    let store_id = x0x::kv::KvStoreId::for_topic_owner(&topic, &owner);
    let bytes = intent.source_snapshot().map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("legacy import intent snapshot is unreadable: {error}"),
        )
    })?;
    if bytes.len() as u64 > LEGACY_PAGE_SNAPSHOT_MAX_BYTES {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "legacy import intent snapshot exceeds the migration limit",
        ));
    }
    let digest = hex::encode(blake3::hash(&bytes).as_bytes());
    if digest != intent.source_digest {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "legacy import intent snapshot does not match its recorded digest",
        ));
    }
    let store = x0x::kv::sync::load_snapshot_bytes(&bytes).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("legacy import intent snapshot is invalid: {error}"),
        )
    })?;
    if hex::encode(store_id.as_bytes()) != intent.source_store_id
        || store.id() != &store_id
        || store.owner() != Some(&owner)
        || store.policy() != &x0x::kv::AccessPolicy::Signed
    {
        return Err(api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "legacy import intent source binding is invalid",
        ));
    }
    Ok(LoadedLegacyStore {
        store,
        store_id_hex: intent.source_store_id.clone(),
        topic,
        owner,
        digest,
        bytes,
    })
}

struct LegacyImportApplied {
    conflicts: Vec<String>,
    before: String,
    after: String,
}

struct LegacyImportCommit<'a> {
    idempotency_key: &'a str,
    group_id: &'a str,
    app: &'a str,
    authority_binding: &'a str,
    persist_intent: bool,
}

/// Trial-merge, measure, and commit one legacy import under the destination
/// write lock.
///
/// The retained-image length is the merged store held by that lock. Above
/// the cap, nothing is journalled and the destination is left unchanged.
/// Under the cap, the intent is written before the destination is replaced,
/// still under the same lock. Persistence runs after the lock is dropped:
/// `persist` takes its own store read lock.
async fn commit_legacy_import_under_cap(
    state: &AppState,
    handle: &x0x::KvStoreHandle,
    source: &LoadedLegacyStore,
    commit: LegacyImportCommit<'_>,
) -> Result<LegacyImportApplied, GroupStoreResponse> {
    handle
        .sync
        .authorize_local_write(&handle.agent_id)
        .await
        .map_err(|error| match error {
            x0x::kv::KvError::Unauthorized(message) => forbidden(message),
            other => api_error(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;
    handle.sync.ensure_durable().await.map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("kv store durability degraded before legacy import: {error}"),
        )
    })?;
    // Growth injected here is included in the measurement below. The
    // destination lock is still free, so the injector can write.
    #[cfg(test)]
    legacy_import_gap_point(commit.idempotency_key).await;

    let mut destination = handle.sync.write().await;
    let conflicts = destination.legacy_import_conflicts(&source.store);
    let before = hex::encode(destination.served_digest());
    // Independent allocator: the merge floors the trial's counter only.
    // `*destination = trial` below is what installs that counter, and only
    // after the image fits and the intent is durable.
    let mut trial = destination.clone();
    trial.detach_seq_counter();
    trial
        .merge_legacy_signed_history(
            &source.store,
            source.owner,
            handle.agent_id,
            handle.peer_id(),
        )
        .map_err(|error| match error {
            x0x::kv::KvError::Unauthorized(message) => forbidden(message),
            x0x::kv::KvError::StoreFull { image, max } => api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "legacy import would retain {image} bytes, above the {max} byte group image limit"
                ),
            ),
            other => api_error(StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;
    let image = bincode::serialize(&trial).map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("legacy import retained image could not be measured: {error}"),
        )
    })?;
    let limit = x0x::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES;
    if image.len() > limit {
        return Err(api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "legacy import would retain {} bytes, above the {limit} byte group image limit",
                image.len()
            ),
        ));
    }
    if commit.persist_intent {
        super::super::legacy_store_migration::write_intent(
            &state.kv_store_state_dir,
            super::super::legacy_store_migration::LegacyImportIntentInput {
                idempotency_key: commit.idempotency_key.to_string(),
                group_id: commit.group_id.to_string(),
                app: commit.app.to_string(),
                source_store_id: source.store_id_hex.clone(),
                source_digest: source.digest.clone(),
                endorser: hex::encode(state.agent.agent_id().as_bytes()),
                authority_binding: commit.authority_binding.to_string(),
                source_snapshot: source.bytes.clone(),
            },
        )
        .await
        .map_err(|error| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "legacy import intent did not persist; canonical destination is unmodified: {error}"
                ),
            )
        })?;
    }
    *destination = trial;
    let after = hex::encode(destination.served_digest());
    drop(destination);
    handle.sync.persist().await.map_err(|error| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("legacy import applied in memory but destination persistence failed: {error}"),
        )
    })?;
    Ok(LegacyImportApplied {
        conflicts,
        before,
        after,
    })
}

pub(in crate::server) async fn import_legacy_page_store(
    State(state): State<Arc<AppState>>,
    Path((id, app, source_id)): Path<(String, String, String)>,
    Extension(actor): Extension<crate::server::rider_auth::ActorContext>,
    Json(request): Json<ImportLegacyStoreRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let app = match legacy_page_app(&app) {
        Ok(app) => app,
        Err(response) => return response,
    };
    if request.idempotency_key.trim().is_empty() || request.idempotency_key.len() > 128 {
        return bad_request("idempotency_key must contain 1 to 128 characters");
    }
    let reservation = crdt_subscriptions::handle_reservation(
        &state,
        "legacy_page_import",
        &request.idempotency_key,
    )
    .await;
    let _reservation_guard = reservation.lock().await;
    // Lock order: store reservation -> snapshot lease -> group membership
    // (matches `rehydrate_one` -> `restore_bound_gss_store`, `create_group_kv_store`,
    // and `delete_kv_store`).
    let (_, destination_topic) = x0x::kv::encrypted::group_store_identity(&id, app);
    let store_reservation = crdt_subscriptions::handle_reservation(
        &state,
        crdt_subscriptions::KIND_KV_STORE,
        &destination_topic,
    )
    .await;
    let store_reservation_guard = store_reservation.lock().await;
    let snapshot_lease = state
        .agent
        .claim_group_kv_store_open(app, &id, &state.kv_store_state_dir)
        .await;
    let membership = super::named_groups::group_membership_lock(&state, &id).await;
    let membership_guard = membership.lock().await;
    let (binding, authority_binding, public, treekem) = {
        let groups = state.named_groups.read().await;
        let (_, info) = match find_store_group(&groups, &id) {
            Ok(found) => found,
            Err(response) => return response,
        };
        let stable = info.stable_group_id();
        if id != stable {
            return bad_request("legacy imports require the full canonical group id");
        }
        // S4 group-access core: the owner-authority gate, as on the
        // listing route (the rider-grant check it folded away could
        // never fire — see the core's doc).
        if let Err((code, body)) = crate::server::group_access::admit_legacy_import_route(&actor) {
            return (code, body);
        }
        if !group_writer(info, &state.agent.agent_id()) {
            return forbidden("current group role cannot endorse legacy history");
        }
        let public = info.policy.confidentiality == x0x::groups::GroupConfidentiality::SignedPublic;
        let treekem = !public && info.secure_plane == x0x::mls::SecureGroupPlane::TreeKem;
        let resolved = if public {
            resolve_public_group_store(&groups, &id, app, &state.agent.agent_id())
        } else if treekem {
            resolve_treekem_group_store(&groups, &id, app, &state.agent.agent_id())
        } else {
            resolve_gss_group_store(&groups, &id, app, &state.agent.agent_id())
        };
        let binding = match resolved {
            Ok(binding) => binding,
            Err(response) => return response,
        };
        (binding, migration_authority_binding(info), public, treekem)
    };
    let receipt_path =
        super::super::legacy_store_migration::journal_path(&state.kv_store_state_dir);
    let receipts = match super::super::legacy_store_migration::read_receipts(&receipt_path).await {
        Ok(receipts) => receipts,
        Err(error) => {
            return api_error(
                StatusCode::CONFLICT,
                format!("legacy import receipt journal is unreadable: {error}"),
            )
        }
    };
    let existing_receipt = receipts
        .iter()
        .find(|receipt| receipt.idempotency_key == request.idempotency_key)
        .cloned();
    if let Some(existing) = existing_receipt.as_ref() {
        let same = existing.group_id == binding.stable_group_id
            && existing.app == app
            && existing.source_store_id == source_id
            && existing.source_digest == request.source_digest;
        if !same {
            return api_error(
                StatusCode::CONFLICT,
                "idempotency key already binds different import arguments",
            );
        }
        // The receipt is the durable idempotency binding, so a pre-merge
        // intent snapshot left by a crash between the receipt append and the
        // intent removal is redundant. Best-effort: a failed removal must
        // not fail an otherwise durable import, and the next retry retries.
        let _ = super::super::legacy_store_migration::remove_intent(
            &state.kv_store_state_dir,
            &request.idempotency_key,
        )
        .await;
        if existing.publish_accepted_at_ms.is_some() {
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true, "receipt": existing,
                    "imported_locally": true, "publish_accepted": true
                })),
            );
        }
    }
    let existing_intent = if existing_receipt.is_none() {
        match super::super::legacy_store_migration::read_intent(
            &state.kv_store_state_dir,
            &request.idempotency_key,
        )
        .await
        {
            Ok(intent) => intent,
            Err(error) => {
                return api_error(
                    StatusCode::CONFLICT,
                    format!("legacy import intent journal is unreadable: {error}"),
                )
            }
        }
    } else {
        None
    };
    if let Some(intent) = existing_intent.as_ref() {
        let same = intent.group_id == binding.stable_group_id
            && intent.app == app
            && intent.source_store_id == source_id
            && intent.source_digest == request.source_digest;
        if !same {
            return api_error(
                StatusCode::CONFLICT,
                "idempotency key already binds different import arguments",
            );
        }
        // The intent file survived a prior attempt whose kv_state_dir sync
        // may never have completed: prove the directory entry is durable
        // before this retry is allowed to mutate the canonical destination.
        if let Err(error) = super::super::legacy_store_migration::ensure_intent_durable(
            &state.kv_store_state_dir,
            &request.idempotency_key,
        )
        .await
        {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "legacy import intent durability is unproven; canonical destination is unmodified: {error}"
                ),
            );
        }
    }
    let source = if existing_receipt.is_none() {
        if let Some(intent) = existing_intent.as_ref() {
            // Recover the reviewed source from the durable intent instead
            // of the on-disk legacy store: a retry after a merge-persist or
            // receipt-append failure finishes the ORIGINAL import even when
            // the source was edited after review.
            match recover_intended_legacy_source(&state, &binding.stable_group_id, app, intent)
                .await
            {
                Ok(source) => Some(source),
                Err(response) => return response,
            }
        } else {
            match load_legacy_page_store(&state, &binding.stable_group_id, app, Some(&source_id))
                .await
            {
                Ok(Some(source)) => Some(source),
                Ok(None) => return not_found("legacy source is not registered on this device"),
                Err(response) => return response,
            }
        }
    } else {
        // Pending retries publish the already-persisted canonical image and
        // never remerge or create a duplicate receipt.
        None
    };
    if source
        .as_ref()
        .is_some_and(|source| source.digest != request.source_digest)
    {
        return api_error(
            StatusCode::CONFLICT,
            "legacy source changed after it was reviewed",
        );
    }
    if let Some(source) = source.as_ref() {
        if let Err(error) =
            x0x::kv::KvStore::validate_legacy_signed_source(&source.store, source.owner)
        {
            return api_error(
                StatusCode::CONFLICT,
                format!("legacy source content is invalid: {error}"),
            );
        }
    }
    // #1118: a destination that is not open yet is measured from its
    // snapshot, or from the empty store open would create, before that open
    // creates a file. An already-open destination is measured under the
    // write lock that commits the merge. A snapshot inside the 20 MiB file
    // gate can still exceed the 16 MiB image cap.
    if existing_receipt.is_none() && !state.kv_stores.read().await.contains_key(&binding.topic) {
        if let Some(source) = source.as_ref() {
            match legacy_import_retained_image_len(
                &state,
                &binding,
                &source.store,
                source.owner,
                state.agent.agent_id(),
                public,
                treekem,
            )
            .await
            {
                Err(response) => return response,
                Ok(Some(image_len)) => {
                    let limit = x0x::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES;
                    if image_len > limit {
                        return api_error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            format!(
                                "legacy import would retain {image_len} bytes, above the {limit} byte group image limit"
                            ),
                        );
                    }
                }
                Ok(None) => {}
            }
        }
    }
    let (handle, created) = if public {
        match open_bound_public_store(&state, &binding, snapshot_lease).await {
            Ok((handle, _, created)) => (handle, created),
            Err(response) => return response,
        }
    } else if treekem {
        match open_bound_treekem_store(&state, &binding, snapshot_lease).await {
            Ok((handle, _, created)) => (handle, created),
            Err(response) => return response,
        }
    } else {
        match open_bound_gss_store(&state, &binding, snapshot_lease).await {
            Ok((handle, _, created)) => (handle, created),
            Err(response) => return response,
        }
    };
    if created {
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle.clone());
    }
    let (receipt, conflicts) = if let Some(existing) = existing_receipt {
        (existing, Vec::new())
    } else {
        let Some(source) = source else {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "legacy source unavailable",
            );
        };
        let applied = match commit_legacy_import_under_cap(
            &state,
            &handle,
            &source,
            LegacyImportCommit {
                idempotency_key: &request.idempotency_key,
                group_id: &binding.stable_group_id,
                app,
                authority_binding: &authority_binding,
                persist_intent: existing_intent.is_none(),
            },
        )
        .await
        {
            Ok(applied) => applied,
            Err(response) => return response,
        };
        let receipt = super::super::legacy_store_migration::new_receipt(
            super::super::legacy_store_migration::LegacyImportReceiptInput {
                idempotency_key: request.idempotency_key.clone(),
                group_id: binding.stable_group_id,
                app: app.to_string(),
                source_store_id: source.store_id_hex,
                source_digest: source.digest,
                endorser: hex::encode(state.agent.agent_id().as_bytes()),
                authority_binding,
                destination_digest_before: applied.before,
                destination_digest_after: applied.after,
            },
        );
        if let Err(error) =
            super::super::legacy_store_migration::append_receipt(&receipt_path, receipt.clone())
                .await
        {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("destination persisted but import receipt did not: {error}"),
            );
        }
        // The receipt is now the durable binding; the preserved intent
        // snapshot is redundant. Best-effort — the next retry retries it.
        let _ = super::super::legacy_store_migration::remove_intent(
            &state.kv_store_state_dir,
            &request.idempotency_key,
        )
        .await;
        (receipt, applied.conflicts)
    };
    drop(membership_guard);
    drop(store_reservation_guard);
    if let Err(error) = handle.publish_retained_group_history().await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "error": format!("import persisted locally but sync publication is pending: {error}"),
                "receipt": receipt,
                "idempotency_key": receipt.idempotency_key,
                "imported_locally": true,
                "publish_accepted": false,
            })),
        );
    }
    let accepted = match super::super::legacy_store_migration::mark_publish_accepted(
        &receipt_path,
        &receipt.idempotency_key,
    )
    .await
    {
        Ok(receipt) => receipt,
        Err(error) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({
                    "ok": false,
                    "error": format!("import persisted and publication was accepted, but receipt status remains pending: {error}"),
                    "receipt": receipt,
                    "idempotency_key": receipt.idempotency_key,
                    "imported_locally": true,
                    "publish_accepted": false,
                })),
            )
        }
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true, "receipt": accepted, "conflicts": conflicts,
            "imported_locally": true, "publish_accepted": true
        })),
    )
}

// ---------------------------------------------------------------------------
// Direct messaging handlers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// #976 / #1964 (PR #2103 B1): the side channel keeps the ACK, so the
    /// DM layer's ACK wait, retries and bus fallback still run.
    #[test]
    fn kv_store_delta_direct_delivery_config_keeps_the_ack_1964() {
        let cfg = kv_store_delta_direct_delivery_config();
        assert!(cfg.require_gossip);
        assert!(cfg.require_gossip_ack);
    }

    /// #1964 (PR #2103 B1): an acknowledged first send is the only send.
    #[tokio::test(start_paused = true)]
    async fn kv_delta_acked_first_send_is_not_repeated_1964() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let sends = send_kv_store_delta_with_retry_on_failure(
            || {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Ok::<(), String>(()) }
            },
            Duration::from_secs(8),
            "store",
            "aa",
        )
        .await;
        assert_eq!(sends, 1);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// #1964 (PR #2103 B1): a failed (unacknowledged) first send gets one
    /// resend, after the delay, and no more.
    #[tokio::test(start_paused = true)]
    async fn kv_delta_failed_first_send_is_resent_once_after_delay_1964() {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let started = tokio::time::Instant::now();
        let second_at = std::sync::Mutex::new(None);
        let sends = send_kv_store_delta_with_retry_on_failure(
            || {
                let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if n == 1 {
                    *second_at.lock().unwrap() = Some(started.elapsed());
                }
                async { Err::<(), String>("no ack".to_string()) }
            },
            Duration::from_secs(8),
            "store",
            "aa",
        )
        .await;
        assert_eq!(sends, 2);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(*second_at.lock().unwrap(), Some(Duration::from_secs(8)));
    }

    #[test]
    fn kv_store_delta_direct_payload_is_prefixed_json() {
        let peer_id = saorsa_gossip_types::PeerId::new([9; 32]);
        let delta = x0x::kv::KvStoreDelta::new(42);

        let payload = encode_kv_store_delta_direct_payload("store-1", peer_id, &delta)
            .expect("payload should encode");
        assert!(payload.starts_with(KV_STORE_DELTA_DM_PREFIX));
        assert!(crate::server::valid_kv_store_delta_typed_dm(&payload));
        assert_eq!(
            x0x::history::classify::classify_dm_payload(&payload),
            x0x::history::classify::DmPayloadClass::Ephemeral
        );

        // An ORDINARY delta (a bare version) encodes as JSON: 0.45
        // peers read the fallback during a mixed rollout (#1041 r2).
        let body = &payload[KV_STORE_DELTA_DM_PREFIX.len()..];
        let first = body.first().copied();
        assert_eq!(first, Some(b'{'), "ordinary deltas are JSON first");
        let decoded: KvStoreDirectDelta = serde_json::from_slice(body).expect("0.45-readable JSON");
        assert_eq!(decoded.store_id, "store-1");
        assert_eq!(decoded.peer_id, peer_id);
        assert_eq!(decoded.delta.version, delta.version);
    }

    /// #1041: the rename clock (`HashMap<PeerId, u64>` inside the name
    /// LWW register's vector clock) is the one shape JSON cannot carry —
    /// serde_json fails with "key must be a string" (the r1 bug: the
    /// encode failed and the fallback never delivered). The payload must
    /// fall back to bincode, and the receiver/validator/classifier must
    /// all accept it.
    #[test]
    fn kv_delta_rename_clock_falls_back_to_bincode() {
        let peer = saorsa_gossip_types::PeerId::new([7u8; 32]);
        let mut name = saorsa_gossip_crdt_sync::LwwRegister::new("legacy".to_string());
        name.set("renamed".to_string(), peer);
        let mut delta = x0x::kv::KvStoreDelta::new(1);
        delta.name_update = Some(name);
        // A seed put and a DELETE tombstone: the rest of the
        // legacy-SOURCE shape (both encode fine as JSON on their own).
        let entry = x0x::kv::KvEntry::new(
            format!("{}/seed", "ab".repeat(16)),
            b"payload".to_vec(),
            "application/octet-stream".to_string(),
        );
        delta
            .added
            .insert(format!("{}/seed", "ab".repeat(16)), (entry, (peer, 1u64)));
        delta.removed.insert(
            format!("{}/dead", "ab".repeat(16)),
            std::collections::HashSet::from([(peer, 1u64)]),
        );

        let payload = encode_kv_store_delta_direct_payload("x0x-app-store", peer, &delta)
            .expect("the bincode fallback encodes the rename clock (#1041)");
        assert!(payload.starts_with(KV_STORE_DELTA_DM_PREFIX));
        let body = &payload[KV_STORE_DELTA_DM_PREFIX.len()..];
        assert_ne!(
            body.first().copied(),
            Some(b'{'),
            "the rename-clock delta is NOT JSON (serde_json cannot carry it)"
        );
        // Through the validator and the classifier, and back.
        assert!(crate::server::valid_kv_store_delta_typed_dm(&payload));
        assert_eq!(
            x0x::history::classify::classify_dm_payload(&payload),
            x0x::history::classify::DmPayloadClass::Ephemeral
        );
        let decoded: KvStoreDirectDelta = bincode::deserialize(body).expect("bincode round-trip");
        assert_eq!(decoded.delta.version, delta.version);
        assert!(decoded.delta.name_update.is_some());
    }

    // -- #341 Phase B: POST /groups/:id/stores ---------------------------------

    use crate::groups::{GroupConfidentiality, GroupInfo, GroupPolicy, GssKvSecureContext};
    use crate::mls::SecureGroupPlane;

    fn binding_fixture(id: &str) -> GroupInfo {
        let mut info = GroupInfo::with_policy(
            "group".into(),
            String::new(),
            AgentId([1; 32]),
            id.into(),
            GroupPolicy::default(),
        );
        info.policy.confidentiality = GroupConfidentiality::MlsEncrypted;
        info.secure_plane = SecureGroupPlane::Gss;
        info.add_member(
            hex::encode(AgentId([2; 32]).as_bytes()),
            x0x::groups::GroupRole::Member,
            None,
            None,
        );
        info.shared_secret = Some(vec![7; 32]);
        info
    }

    #[test]
    fn issue565_full_group_and_trim_only_application_identity() {
        let first = "abcdef0123456789aaaaaaaaaaaaaaaa";
        let second = "abcdef0123456789bbbbbbbbbbbbbbbb";
        let groups = std::collections::HashMap::from([
            ("alias".into(), binding_fixture(first)),
            (second.into(), binding_fixture(second)),
        ]);
        let owner =
            resolve_gss_group_store(&groups, "alias", "  Wiki  ", &AgentId([1; 32])).unwrap();
        let member = resolve_gss_group_store(&groups, first, "Wiki", &AgentId([2; 32])).unwrap();
        assert_eq!(
            owner, member,
            "creator and member resolve the same full identity through alias/stable ID"
        );
        assert_ne!(
            owner.store_id,
            resolve_gss_group_store(&groups, second, "Wiki", &AgentId([2; 32]))
                .unwrap()
                .store_id
        );
        assert_ne!(
            owner.store_id,
            resolve_gss_group_store(&groups, first, "wiki", &AgentId([2; 32]))
                .unwrap()
                .store_id
        );
        assert!(resolve_gss_group_store(&groups, first, "  ", &AgentId([2; 32])).is_err());
    }

    #[test]
    fn signed_public_store_resolver_enforces_current_read_axis() {
        let group_id = "13".repeat(16);
        let creator = AgentId([1; 32]);
        let outsider = AgentId([2; 32]);
        let mut info = GroupInfo::new(
            "public".to_string(),
            String::new(),
            creator,
            group_id.clone(),
        );
        info.migrate_from_v1();
        info.policy.confidentiality = GroupConfidentiality::SignedPublic;
        info.policy.read_access = crate::groups::GroupReadAccess::Public;
        let mut groups = std::collections::HashMap::from([(group_id.clone(), info)]);
        assert!(resolve_public_group_store(&groups, &group_id, "Wiki", &outsider).is_ok());

        let info = groups.get_mut(&group_id).expect("group");
        info.policy.read_access = crate::groups::GroupReadAccess::MembersOnly;
        assert!(resolve_public_group_store(&groups, &group_id, "Wiki", &outsider).is_err());
        groups.get_mut(&group_id).expect("group").add_member(
            hex::encode(outsider.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(creator.as_bytes())),
            None,
        );
        assert!(resolve_public_group_store(&groups, &group_id, "Wiki", &outsider).is_ok());
    }

    #[test]
    fn issue565_resolver_and_refresh_reject_ineligible_binding_and_fence_clones() {
        let gid = "ab".repeat(16);
        let base = binding_fixture(&gid);
        for case in 0..10 {
            let mut info = base.clone();
            match case {
                0 => info.withdrawn = true,
                1 => {
                    info.remove_member(&hex::encode(AgentId([2; 32]).as_bytes()), None);
                }
                2 => info.policy.confidentiality = GroupConfidentiality::SignedPublic,
                3 => info.secure_plane = SecureGroupPlane::TreeKem,
                4 => info.shared_secret = None,
                5 => info.creator = AgentId([9; 32]),
                6 => info = binding_fixture(&"cd".repeat(16)),
                8 | 9 => {
                    info.members_v2
                        .get_mut(&hex::encode(AgentId([2; 32]).as_bytes()))
                        .unwrap()
                        .state = if case == 8 {
                        x0x::groups::GroupMemberState::Pending
                    } else {
                        x0x::groups::GroupMemberState::Banned
                    };
                }
                _ => {}
            }
            let ctx = GssKvSecureContext::from_group(&base).unwrap();
            let cloned = ctx.clone();
            let current = (case != 7).then_some(&info);
            let outcome = refresh_gss_store_binding(&ctx, current, base.creator, &AgentId([2; 32]));
            if case == 4 {
                // #1266: a missing secret alone is a pending key, not
                // ineligibility. The member keeps its binding, but the
                // keyless context cannot seal or authorize a writer.
                assert_eq!(outcome, GssBindingRefresh::KeyPending);
                assert!(cloned.is_active_member(&AgentId([2; 32])));
                assert!(!cloned.is_authorized_writer(&AgentId([2; 32])));
            } else {
                assert_eq!(outcome, GssBindingRefresh::Ineligible, "case {case}");
                assert!(
                    !cloned.is_active_member(&AgentId([2; 32])),
                    "clone fenced case {case}"
                );
            }
            let id = x0x::kv::encrypted::group_store_identity(&gid, "Wiki").0;
            assert!(cloned.seal(&id, b"private").is_err());
            if !(5..8).contains(&case) {
                let groups = std::collections::HashMap::from([(gid.clone(), info)]);
                assert!(resolve_gss_group_store(&groups, &gid, "Wiki", &AgentId([2; 32])).is_err());
            }
        }
        let ctx = GssKvSecureContext::from_group(&base).unwrap();
        let mut advanced = base.clone();
        advanced.secret_epoch += 1;
        assert_eq!(
            refresh_gss_store_binding(&ctx, Some(&advanced), base.creator, &AgentId([2; 32])),
            GssBindingRefresh::Current
        );
        assert_eq!(ctx.current_epoch(), advanced.secret_epoch);

        // #1266: a removal-first rotation leaves the survivor keyless at the
        // new epoch. The same context fails closed, then re-arms when the
        // share installs the new secret.
        let id = x0x::kv::encrypted::group_store_identity(&gid, "Wiki").0;
        let mut pending = advanced.clone();
        pending.secret_epoch += 1;
        pending.shared_secret = None;
        assert_eq!(
            refresh_gss_store_binding(&ctx, Some(&pending), base.creator, &AgentId([2; 32])),
            GssBindingRefresh::KeyPending
        );
        assert_eq!(ctx.current_epoch(), pending.secret_epoch);
        assert!(ctx.seal(&id, b"private").is_err(), "no seal while pending");
        let mut installed = pending.clone();
        installed.shared_secret = Some(vec![8; 32]);
        assert_eq!(
            refresh_gss_store_binding(&ctx, Some(&installed), base.creator, &AgentId([2; 32])),
            GssBindingRefresh::Current
        );
        let (epoch, _, _) = ctx.seal(&id, b"private").expect("re-armed seal");
        assert_eq!(epoch, installed.secret_epoch);
        let groups = std::collections::HashMap::from([(gid.clone(), base)]);
        assert!(resolve_gss_group_store(&groups, &gid, "Wiki", &AgentId([3; 32])).is_err());
        assert!(resolve_gss_group_store(&groups, "missing", "Wiki", &AgentId([2; 32])).is_err());
    }

    /// #794: an invite-joined GSS member's stub starts KEYLESS — the real
    /// secret arrives via `SecureShareDelivered` after committed admission.
    /// Until then, opening/creating the group store must fail closed with
    /// the explicit 409, never silently open with a wrong local secret.
    #[test]
    fn gss794_keyless_stub_store_open_fails_closed() {
        let gid = "79".repeat(16);
        let mut info = binding_fixture(&gid);
        info.shared_secret = None;
        let groups = std::collections::HashMap::from([(gid.clone(), info)]);
        let err = resolve_gss_group_store(&groups, &gid, "Wiki", &AgentId([2; 32]))
            .expect_err("keyless stub must refuse store resolution");
        assert_eq!(
            err.0,
            axum::http::StatusCode::CONFLICT,
            "keyless stub is a 409, not a silent wrong-secret open"
        );
    }

    #[test]
    fn issue565_restore_manifest_cannot_supply_identity_or_authority() {
        let gid = "ab".repeat(16);
        let groups = std::collections::HashMap::from([(gid.clone(), binding_fixture(&gid))]);
        let binding = resolve_gss_group_store(&groups, &gid, "Wiki", &AgentId([2; 32])).unwrap();
        let good = crdt_subscriptions::CrdtSubscriptionEntry {
            kind: crdt_subscriptions::KIND_KV_STORE.into(),
            id: binding.topic.clone(),
            topic: binding.topic.clone(),
            name: binding.name.clone(),
            role: crdt_subscriptions::ROLE_CREATED.into(),
            extra: serde_json::Map::from_iter([
                ("stable_group_id".into(), serde_json::Value::String(gid)),
                (
                    "expected_owner".into(),
                    serde_json::Value::String(hex::encode(binding.creator.as_bytes())),
                ),
                (
                    "policy".into(),
                    serde_json::Value::String("encrypted".into()),
                ),
            ]),
        };
        assert!(validate_gss_store_manifest(&good, &binding, "encrypted", Some("gss")).is_ok());
        let mut hex_binding = binding.clone();
        hex_binding.creator = AgentId([0xab; 32]);
        let mut upper_owner = good.clone();
        upper_owner.extra.insert(
            "expected_owner".into(),
            serde_json::Value::String("AB".repeat(32)),
        );
        assert!(
            validate_gss_store_manifest(&upper_owner, &hex_binding, "encrypted", Some("gss"))
                .is_ok(),
            "preserve parsed owner-ID spelling compatibility"
        );
        for case in 0..6 {
            let mut entry = good.clone();
            match case {
                0 => entry.id = "different-registry-key".into(),
                1 => entry.topic = "different-topic".into(),
                2 => {
                    entry.extra.insert(
                        "expected_owner".into(),
                        serde_json::Value::String(hex::encode(AgentId([9; 32]).as_bytes())),
                    );
                }
                3 => {
                    entry.extra.insert(
                        "stable_group_id".into(),
                        serde_json::Value::String("foreign".into()),
                    );
                }
                4 => {
                    entry
                        .extra
                        .insert("policy".into(), serde_json::Value::String("signed".into()));
                }
                _ => entry.name = " Wiki ".into(),
            }
            assert!(
                validate_gss_store_manifest(&entry, &binding, "encrypted", Some("gss")).is_err(),
                "case {case}"
            );
        }
    }

    /// Explicit test-only network config (#417/#337): loopback bind, no
    /// seeds, discovery/port-mapping off. Still a real socket constructor.
    fn test_network_config() -> x0x::network::NetworkConfig {
        x0x::network::NetworkConfig {
            bind_addr: Some("127.0.0.1:0".parse().expect("loopback addr literal")),
            bootstrap_nodes: Vec::new(),
            mdns_enabled: false,
            port_mapping_enabled: false,
            ..x0x::network::NetworkConfig::default()
        }
    }

    /// Agent + AppState over a temp dir, WITH an in-process gossip runtime
    /// (the encrypted-store happy path spawns real sync loops).
    async fn encrypted_store_test_state() -> (Arc<AppState>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_path_buf();
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(&data_dir)
                .with_machine_key(data_dir.join("machine.key"))
                .with_agent_key(x0x::identity::AgentKeypair::generate().unwrap())
                .with_agent_cert_path(data_dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(data_dir.join("contacts.json"))
                .with_network_config(test_network_config())
                .build()
                .await
                .unwrap(),
        );
        let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
            &data_dir, agent,
        )
        .await
        .unwrap();
        (state, dir)
    }

    fn owner_actor() -> crate::server::rider_auth::ActorContext {
        crate::server::rider_auth::ActorContext::Owner { durable: false }
    }

    async fn seed_legacy_page_source(
        state: &AppState,
        group_id: &str,
        app: &str,
    ) -> (String, x0x::KvStoreHandle) {
        let topic = legacy_page_topic(group_id, app).expect("legacy topic");
        let handle = state
            .agent
            .create_kv_store_persistent(
                app,
                &topic,
                x0x::kv::AccessPolicy::Signed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("legacy store");
        handle
            .put(
                "shared".to_string(),
                b"legacy".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("legacy value");
        handle
            .put(
                "legacy-only".to_string(),
                b"history".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("legacy-only value");
        let source_id = hex::encode(
            x0x::kv::KvStoreId::for_topic_owner(&topic, &state.agent.agent_id()).as_bytes(),
        );
        crdt_subscriptions::record(
            state,
            crdt_subscriptions::CrdtSubscriptionEntry {
                kind: crdt_subscriptions::KIND_KV_STORE.to_string(),
                id: topic.clone(),
                name: app.to_string(),
                topic,
                role: crdt_subscriptions::ROLE_CREATED.to_string(),
                extra: serde_json::Map::from_iter([
                    ("policy".to_string(), serde_json::json!("signed")),
                    (
                        "expected_owner".to_string(),
                        serde_json::json!(hex::encode(state.agent.agent_id().as_bytes())),
                    ),
                ]),
            },
        )
        .await
        .expect("legacy manifest");
        (source_id, handle)
    }

    async fn seed_public_migration_group(state: &AppState, group_id: &str) {
        let mut info = GroupInfo::new(
            "migration".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_id.to_string(),
        );
        info.migrate_from_v1();
        info.policy.confidentiality = GroupConfidentiality::SignedPublic;
        state
            .named_groups
            .write()
            .await
            .insert(group_id.to_string(), info);
    }

    #[tokio::test]
    async fn legacy_import_endpoint_discovery_authority_digest_and_stale_writer() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "91".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, _source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;

        let (code, body) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{body:?}");
        let candidate = &body.0["candidates"][0];
        assert_eq!(candidate["source_store_id"], source_id);
        assert_eq!(
            candidate["keys"],
            serde_json::json!(["legacy-only", "shared"])
        );
        let digest = candidate["source_digest"]
            .as_str()
            .expect("digest")
            .to_string();

        let (code, download) = download_legacy_page_import(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Query(LegacyDownloadQuery::default()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{download:?}");
        assert_eq!(download.0["source_store_id"], source_id);
        assert_eq!(download.0["source_digest"], digest);
        assert!(
            download.0["snapshot_b64"]
                .as_str()
                .is_some_and(|snapshot| !snapshot.is_empty()),
            "download returns the reviewed immutable source snapshot: {download:?}"
        );

        let rider = crate::server::rider_auth::ActorContext::Rider {
            sub_agent_id: "rider".to_string(),
            token_id: 1,
            token_hash: "hash".to_string(),
            groups: vec![group_id.clone()],
            scopes: Vec::new(),
            stores: Vec::new(),
        };
        let (code, _) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(rider),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);

        let manifest_before = tokio::fs::read(&state.crdt_subscriptions_path)
            .await
            .expect("manifest bytes");
        let mut forged_manifest: serde_json::Value =
            serde_json::from_slice(&manifest_before).expect("manifest json");
        let legacy_entry = forged_manifest["entries"]
            .as_array_mut()
            .expect("manifest entries")
            .iter_mut()
            .find(|entry| entry["id"] == legacy_page_topic(&group_id, "wiki").expect("topic"))
            .expect("legacy entry");
        // `CrdtSubscriptionEntry::extra` is flattened into the entry object.
        legacy_entry["expected_owner"] = serde_json::json!("00".repeat(32));
        // Hold the production manifest-writer lock while installing the
        // deliberately forged durable image. A concurrent registration must
        // not repair the fixture before the strict disk probe observes it.
        let manifest_guard = state.crdt_subscriptions_persistence_lock.lock().await;
        let forged_bytes = serde_json::to_vec(&forged_manifest).expect("forged manifest bytes");
        tokio::fs::write(&state.crdt_subscriptions_path, &forged_bytes)
            .await
            .expect("write forged manifest");
        assert_eq!(
            tokio::fs::read(&state.crdt_subscriptions_path)
                .await
                .expect("read forged manifest"),
            forged_bytes,
            "strict probe fixture is the durable manifest actually read"
        );
        let probed = crdt_subscriptions::probe_manifest_strict(&state.crdt_subscriptions_path)
            .await
            .expect("typed forged manifest probe")
            .expect("forged manifest exists");
        let probed_legacy = probed
            .entries
            .iter()
            .find(|entry| entry.id == legacy_page_topic(&group_id, "wiki").expect("topic"))
            .expect("typed legacy entry");
        assert_eq!(
            probed_legacy.extra.get("expected_owner"),
            Some(&serde_json::json!("00".repeat(32))),
            "typed production probe observes the forged authority binding"
        );
        let (code, _) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT);
        tokio::fs::write(&state.crdt_subscriptions_path, manifest_before)
            .await
            .expect("restore manifest");
        drop(manifest_guard);

        let (code, _) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: "forged".to_string(),
                idempotency_key: "forged-digest".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT);

        {
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_id).expect("group");
            info.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
            info.members_v2
                .get_mut(&hex::encode(state.agent.agent_id().as_bytes()))
                .expect("local member")
                .role = crate::groups::GroupRole::Member;
        }
        let (code, _) = import_legacy_page_store(
            State(state),
            Path((group_id, "wiki".to_string(), source_id)),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest,
                idempotency_key: "stale-writer".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
    }

    /// #1118: a legacy snapshot between the 16 MiB retained-image cap and the
    /// 20 MiB file gate must be refused before merge. The fixture stays inside
    /// the file gate, so the old check cannot be what refuses it.
    #[tokio::test]
    async fn issue1118_oversize_legacy_import_is_refused_before_merge() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "18".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        {
            let mut store = source_handle.sync.write().await;
            for index in 0..256 {
                store
                    .put(
                        format!("page-{index:03}"),
                        vec![index as u8; x0x::kv::entry::MAX_INLINE_SIZE],
                        "application/octet-stream".to_string(),
                        source_handle.peer_id(),
                    )
                    .expect("large legacy page");
            }
        }
        source_handle
            .sync
            .persist()
            .await
            .expect("persist oversize legacy source");
        let source_path = state.kv_store_state_dir.join(format!("{source_id}.bin"));
        let source_len = tokio::fs::metadata(&source_path)
            .await
            .expect("source snapshot")
            .len();
        assert!(
            source_len <= LEGACY_PAGE_SNAPSHOT_MAX_BYTES,
            "fixture must pass the 20 MiB file gate, got {source_len}"
        );
        assert!(
            source_len > x0x::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES as u64,
            "fixture snapshot must sit above the retained-image cap, got {source_len}"
        );

        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let dest_id = opened.0["store_id"].as_str().expect("store id").to_string();
        let dest_path = state.kv_store_state_dir.join(format!("{dest_id}.bin"));
        let dest_before = tokio::fs::read(&dest_path)
            .await
            .expect("destination snapshot");
        let dest_handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        let projected = {
            let source_store = source_handle.sync.read().await.clone();
            let mut trial = dest_handle.sync.read().await.clone();
            // A shared clone would floor the live allocator before the route.
            trial.detach_seq_counter();
            trial
                .merge_legacy_signed_history(
                    &source_store,
                    state.agent.agent_id(),
                    state.agent.agent_id(),
                    dest_handle.peer_id(),
                )
                .map(|()| {
                    bincode::serialize(&trial)
                        .expect("projected retained image")
                        .len()
                })
                // #1970: the merge refuses past the hard limit and reports
                // the image it would have retained.
                .or_else(|error| match error {
                    x0x::kv::KvError::StoreFull { image, .. } => {
                        Ok::<usize, x0x::kv::KvError>(image as usize)
                    }
                    other => Err(other),
                })
                .expect("trial merge of the fixture")
        };
        assert!(
            projected > x0x::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES,
            "post-merge image {projected} must exceed the retained-image cap"
        );

        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();
        let (code, body) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id)),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest,
                idempotency_key: "oversize-image".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE, "{body:?}");
        assert!(
            body.0["error"]
                .as_str()
                .is_some_and(|error| error.contains("group image limit")),
            "{body:?}"
        );
        assert_ne!(body.0["imported_locally"], true, "{body:?}");
        assert_eq!(
            tokio::fs::read(&dest_path)
                .await
                .expect("destination after"),
            dest_before,
            "refusal must not rewrite the destination snapshot"
        );
        assert!(
            dest_handle
                .get("page-000")
                .await
                .expect("destination read")
                .is_none(),
            "refusal must not merge the legacy pages"
        );
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts")
                .is_empty(),
            "refusal must not leave a pending publication receipt"
        );
        assert!(
            crate::server::legacy_store_migration::read_intent(
                &state.kv_store_state_dir,
                "oversize-image",
            )
            .await
            .expect("intent")
            .is_none(),
            "refusal must not persist an import intent"
        );
    }

    /// #1118: a refused over-cap import must not advance the live sequence
    /// allocator. The source carries a same-peer tag at `u64::MAX - 2`, which
    /// the merge would otherwise `fetch_max` through the shared counter.
    #[tokio::test]
    async fn issue1118_refused_import_leaves_sequence_allocator_unchanged() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "1d".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let dest_id = opened.0["store_id"].as_str().expect("store id").to_string();
        let dest_path = state.kv_store_state_dir.join(format!("{dest_id}.bin"));
        let dest_before = tokio::fs::read(&dest_path)
            .await
            .expect("destination snapshot");
        let dest_handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        let counter_before_fixture = dest_handle.sync.read().await.seq_counter_value();
        {
            let mut store = source_handle.sync.write().await;
            for index in 0..256 {
                store
                    .put(
                        format!("page-{index:03}"),
                        vec![index as u8; x0x::kv::entry::MAX_INLINE_SIZE],
                        "application/octet-stream".to_string(),
                        source_handle.peer_id(),
                    )
                    .expect("large legacy page");
            }
            // One reserved sequence lands the retained tag at `u64::MAX - 2`,
            // the highest floor the merge still accepts.
            store.restore_seq_counter(u64::MAX - 3);
            store
                .put(
                    "allocator-floor".to_string(),
                    b"floor".to_vec(),
                    "text/plain".to_string(),
                    dest_handle.peer_id(),
                )
                .expect("near-exhaustion retained tag");
            assert_eq!(store.seq_counter_value(), u64::MAX - 2);
        }
        source_handle
            .sync
            .persist()
            .await
            .expect("persist oversize legacy source");
        // The projection must not share the destination allocator. A plain
        // clone would `fetch_max` the live counter before the route runs.
        let projected = {
            let source_store = source_handle.sync.read().await.clone();
            let mut trial = dest_handle.sync.read().await.clone();
            trial.detach_seq_counter();
            trial
                .merge_legacy_signed_history(
                    &source_store,
                    state.agent.agent_id(),
                    state.agent.agent_id(),
                    dest_handle.peer_id(),
                )
                .map(|()| {
                    bincode::serialize(&trial)
                        .expect("projected retained image")
                        .len()
                })
                // #1970: the merge refuses past the hard limit and reports
                // the image it would have retained.
                .or_else(|error| match error {
                    x0x::kv::KvError::StoreFull { image, .. } => {
                        Ok::<usize, x0x::kv::KvError>(image as usize)
                    }
                    other => Err(other),
                })
                .expect("trial merge of the fixture")
        };
        assert!(
            projected > x0x::kv::retained_paging::MAX_RETAINED_IMAGE_BYTES,
            "post-merge image {projected} must exceed the retained-image cap"
        );
        let counter_before = dest_handle.sync.read().await.seq_counter_value();
        assert_eq!(
            counter_before, counter_before_fixture,
            "the fixture projection must not advance the live allocator"
        );

        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();
        let (code, body) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id)),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest,
                idempotency_key: "allocator-floor".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE, "{body:?}");
        assert_eq!(
            dest_handle.sync.read().await.seq_counter_value(),
            counter_before,
            "a 413 refusal must not fetch_max the live sequence allocator"
        );
        assert_eq!(
            tokio::fs::read(&dest_path)
                .await
                .expect("destination after"),
            dest_before,
            "refusal must not rewrite the destination snapshot"
        );
        dest_handle
            .put(
                "after-refusal".to_string(),
                b"one".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("first write after a refused near-exhaustion floor");
        dest_handle
            .put(
                "after-refusal-2".to_string(),
                b"two".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("second write must still reserve sequences; a floor of u64::MAX - 2 leaves room for only one put");
        assert!(
            dest_handle.sync.read().await.seq_counter_value() < u64::MAX - 2,
            "subsequent writes must not be spending a refused near-exhaustion floor"
        );
    }

    /// #1118: growth that lands before the destination write lock must be
    /// included in the retained-image measurement. The seam pauses
    /// immediately before that lock, so the live store can cross the cap
    /// before the merge is committed.
    #[tokio::test]
    async fn issue1118_growth_during_import_gap_is_refused_before_merge() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "1c".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, _source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let dest_id = opened.0["store_id"].as_str().expect("store id").to_string();
        let dest_path = state.kv_store_state_dir.join(format!("{dest_id}.bin"));
        let dest_before = tokio::fs::read(&dest_path)
            .await
            .expect("destination snapshot");
        let dest_handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();
        let gap = std::sync::Arc::new(LegacyImportGap {
            key: "gap-growth",
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        *LEGACY_IMPORT_GAP
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::clone(&gap));
        struct ReleaseGap(std::sync::Arc<LegacyImportGap>);
        impl Drop for ReleaseGap {
            fn drop(&mut self) {
                self.0.release.notify_one();
                *LEGACY_IMPORT_GAP
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            }
        }
        let _release_gap = ReleaseGap(std::sync::Arc::clone(&gap));
        let state_for_import = Arc::clone(&state);
        let group_for_import = group_id.clone();
        let source_for_import = source_id.clone();
        let digest_for_import = digest.clone();
        let import = tokio::spawn(async move {
            import_legacy_page_store(
                State(state_for_import),
                Path((group_for_import, "wiki".to_string(), source_for_import)),
                Extension(owner_actor()),
                Json(ImportLegacyStoreRequest {
                    source_digest: digest_for_import,
                    idempotency_key: "gap-growth".to_string(),
                }),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(30), gap.entered.notified())
            .await
            .expect("import reaches the post-check gap");
        {
            let mut store = dest_handle.sync.write().await;
            for index in 0..256 {
                store
                    .put(
                        format!("grown-{index:03}"),
                        vec![index as u8; x0x::kv::entry::MAX_INLINE_SIZE],
                        "application/octet-stream".to_string(),
                        dest_handle.peer_id(),
                    )
                    .expect("grow the live destination during the gap");
            }
        }
        gap.release.notify_one();
        let (code, body) = import.await.expect("import task");
        assert_eq!(code, StatusCode::PAYLOAD_TOO_LARGE, "{body:?}");
        assert!(
            body.0["error"]
                .as_str()
                .is_some_and(|error| error.contains("group image limit")),
            "{body:?}"
        );
        assert_ne!(body.0["imported_locally"], true, "{body:?}");
        assert!(
            dest_handle
                .get("legacy-only")
                .await
                .expect("destination read")
                .is_none(),
            "the gap growth must be included in the cap check, so the source is not merged"
        );
        assert_eq!(
            tokio::fs::read(&dest_path)
                .await
                .expect("destination after"),
            dest_before,
            "refusal must not rewrite the destination snapshot"
        );
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts")
                .is_empty()
        );
        assert!(crate::server::legacy_store_migration::read_intent(
            &state.kv_store_state_dir,
            "gap-growth"
        )
        .await
        .expect("intent")
        .is_none());
    }

    #[tokio::test]
    async fn legacy_import_partial_publication_is_pending_and_exact_retry_marks_accepted() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "92".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        state
            .named_groups
            .write()
            .await
            .get_mut(&group_id)
            .expect("group")
            .policy
            .write_access = crate::groups::GroupWriteAccess::AdminOnly;
        let (source_id, source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        for index in 0..17 {
            source_handle
                .put(
                    format!("large-{index}"),
                    vec![index as u8; x0x::kv::entry::MAX_INLINE_SIZE],
                    "application/octet-stream".to_string(),
                )
                .await
                .expect("large retained source entry");
        }
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic");
        let handle = state
            .kv_stores
            .read()
            .await
            .get(topic)
            .cloned()
            .expect("destination handle");
        handle.fail_retained_publish_after_for_test(1);
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();
        let request = || ImportLegacyStoreRequest {
            source_digest: digest.clone(),
            idempotency_key: "partial-publish".to_string(),
        };
        let (code, failed) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{failed:?}");
        assert_eq!(failed.0["imported_locally"], true);
        assert_eq!(failed.0["publish_accepted"], false);
        assert_eq!(handle.retained_publish_accepted_for_test(), 1);
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("imported read")
                .is_some(),
            "partial publication never rolls back the persisted import"
        );
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        let pending = crate::server::legacy_store_migration::read_receipts(&receipt_path)
            .await
            .expect("pending receipt");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].publish_accepted_at_ms, None);
        let (_, pending_listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let pending_candidate = &pending_listing.0["candidates"][0];
        assert_eq!(pending_candidate["imported"], true);
        assert_eq!(pending_candidate["publish_pending"], true);
        assert_eq!(pending_candidate["publish_accepted"], false);
        assert_eq!(
            pending_candidate["import_idempotency_key"],
            "partial-publish"
        );
        source_handle
            .put(
                "after-reviewed-snapshot".to_string(),
                b"must not merge on retry".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("mutate source after reviewed import");

        {
            let mut groups = state.named_groups.write().await;
            groups
                .get_mut(&group_id)
                .expect("group")
                .members_v2
                .get_mut(&hex::encode(state.agent.agent_id().as_bytes()))
                .expect("local member")
                .role = crate::groups::GroupRole::Member;
        }
        let (code, _) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(
            code,
            StatusCode::FORBIDDEN,
            "pending retry must reauthorize"
        );
        assert_eq!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("still pending")[0]
                .publish_accepted_at_ms,
            None
        );
        {
            let mut groups = state.named_groups.write().await;
            groups
                .get_mut(&group_id)
                .expect("group")
                .members_v2
                .get_mut(&hex::encode(state.agent.agent_id().as_bytes()))
                .expect("local member")
                .role = crate::groups::GroupRole::Admin;
        }
        handle.clear_retained_publish_failure_for_test();
        let (code, retried) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{retried:?}");
        assert_eq!(retried.0["publish_accepted"], true);
        let accepted = crate::server::legacy_store_migration::read_receipts(&receipt_path)
            .await
            .expect("accepted receipt");
        assert_eq!(accepted.len(), 1, "retry must not duplicate receipt");
        assert!(accepted[0].publish_accepted_at_ms.is_some());
        assert!(
            handle
                .get("after-reviewed-snapshot")
                .await
                .expect("read canonical after retry")
                .is_none(),
            "pending retry republishes the persisted canonical image without remerging source"
        );
        let accepted_frames = handle.retained_publish_accepted_for_test();
        let (code, accepted_repeat) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{accepted_repeat:?}");
        assert_eq!(accepted_repeat.0["publish_accepted"], true);
        assert_eq!(
            handle.retained_publish_accepted_for_test(),
            accepted_frames,
            "accepted retry does not publish again"
        );

        let (code, _) = import_legacy_page_store(
            State(state),
            Path((group_id, "wiki".to_string(), source_id)),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: "changed".to_string(),
                idempotency_key: "partial-publish".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn legacy_import_intent_persist_failure_leaves_destination_unmodified() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "93".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, _source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();

        crate::server::legacy_store_migration::fail_next_intent_for_test("intent-fault");
        let (code, failed) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest.clone(),
                idempotency_key: "intent-fault".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR, "{failed:?}");
        assert!(
            failed.0["error"]
                .as_str()
                .is_some_and(|error| error.contains("intent did not persist")),
            "must fail at the pre-mutation intent boundary: {failed:?}"
        );
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("read destination")
                .is_none(),
            "failed intent write must not merge any source content"
        );
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after intent fault")
                .is_empty()
        );
        assert!(
            crate::server::legacy_store_migration::read_intent(
                &state.kv_store_state_dir,
                "intent-fault"
            )
            .await
            .expect("intent after fault")
            .is_none(),
            "failed intent write leaves no durable binding"
        );

        let (code, retried) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest,
                idempotency_key: "intent-fault".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{retried:?}");
        assert_eq!(retried.0["publish_accepted"], true);
        assert!(handle
            .get("legacy-only")
            .await
            .expect("read after retry")
            .is_some());
        assert_eq!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after retry")
                .len(),
            1
        );
        assert!(
            crate::server::legacy_store_migration::read_intent(
                &state.kv_store_state_dir,
                "intent-fault"
            )
            .await
            .expect("intent after retry")
            .is_none(),
            "settled intent snapshot is removed once the receipt exists"
        );
    }

    #[tokio::test]
    async fn legacy_import_intent_directory_sync_failure_blocks_canonical_mutation() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "97".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, _source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        let request = || ImportLegacyStoreRequest {
            source_digest: digest.clone(),
            idempotency_key: "dir-sync-fault".to_string(),
        };

        // The atomic intent write succeeds but the kv_state_dir entry sync
        // fails: the intent file exists yet the route must refuse to mutate
        // the canonical destination on an unproven intent.
        crate::server::legacy_store_migration::fail_next_intent_dir_sync_for_test("dir-sync-fault");
        let (code, failed) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR, "{failed:?}");
        assert!(
            failed.0["error"]
                .as_str()
                .is_some_and(|error| error.contains("intent did not persist")),
            "fresh import stops at the intent durability boundary: {failed:?}"
        );
        assert!(
            crate::server::legacy_store_migration::read_intent(
                &state.kv_store_state_dir,
                "dir-sync-fault"
            )
            .await
            .expect("intent readable")
            .is_some(),
            "the intent file itself was written; only its durability is unproven"
        );
        // Path-target control: the durability sync must have fsynced
        // kv_state_dir ITSELF, never its parent — the exact regression
        // sync_parent_directory(kv_state_dir) would reintroduce.
        let target = crate::server::legacy_store_migration::intent_dir_sync_target_for_test(
            "dir-sync-fault",
        )
        .expect("sync target recorded");
        assert_eq!(
            target, state.kv_store_state_dir,
            "intent durability must fsync kv_state_dir itself"
        );
        assert_ne!(
            target,
            state.kv_store_state_dir.parent().expect("state dir parent"),
            "syncing kv_state_dir's PARENT leaves the intents directory entry unlinked"
        );
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("read destination")
                .is_none(),
            "unproven intent durability must block the canonical merge"
        );
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after dir-sync fault")
                .is_empty()
        );

        // Identical-intent retry with the sync still failing: the recovery
        // path must re-prove durability instead of merging on file presence.
        crate::server::legacy_store_migration::fail_next_intent_dir_sync_for_test("dir-sync-fault");
        let (code, retry_failed) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR, "{retry_failed:?}");
        assert!(
            retry_failed.0["error"]
                .as_str()
                .is_some_and(|error| error.contains("intent durability is unproven")),
            "recovery retry stops at the durability proof: {retry_failed:?}"
        );
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("read destination again")
                .is_none(),
            "canonical destination is still untouched"
        );
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after failed retry")
                .is_empty()
        );

        // With durability provable, the SAME key finishes the original
        // import exactly once.
        let (code, done) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id, "wiki".to_string(), source_id)),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{done:?}");
        assert_eq!(done.0["imported_locally"], true);
        assert_eq!(done.0["publish_accepted"], true);
        assert!(handle
            .get("legacy-only")
            .await
            .expect("read after completion")
            .is_some());
        assert_eq!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after completion")
                .len(),
            1
        );
        assert!(crate::server::legacy_store_migration::read_intent(
            &state.kv_store_state_dir,
            "dir-sync-fault"
        )
        .await
        .expect("intent after completion")
        .is_none());
    }

    #[tokio::test]
    async fn legacy_import_receipt_fault_intent_recovers_after_source_edit_and_reopen() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "94".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let source_path = state.kv_store_state_dir.join(format!("{source_id}.bin"));
        let source_before_edit = tokio::fs::read(&source_path)
            .await
            .expect("reviewed source bytes");
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();

        // Destination persists, receipt append fails: the exact PR727 window.
        crate::server::legacy_store_migration::fail_next_append_for_test("intent-recovery");
        let request = || ImportLegacyStoreRequest {
            source_digest: digest.clone(),
            idempotency_key: "intent-recovery".to_string(),
        };
        let (code, failed) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR, "{failed:?}");
        assert!(
            failed.0["error"].as_str().is_some_and(
                |error| error.contains("destination persisted but import receipt did not")
            ),
            "must reach the post-persist receipt append boundary: {failed:?}"
        );
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("read applied content")
                .is_some(),
            "merge applied before the receipt fault"
        );
        let intent = crate::server::legacy_store_migration::read_intent(
            &state.kv_store_state_dir,
            "intent-recovery",
        )
        .await
        .expect("intent journal readable")
        .expect("durable intent survived the receipt fault");
        assert_eq!(intent.source_digest, digest);
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after fault")
                .is_empty()
        );

        // The reviewed source changes AFTER the failed import attempt.
        source_handle
            .put(
                "post-review-edit".to_string(),
                b"edited after review".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("edit legacy source after failed import");
        let source_after_edit = tokio::fs::read(&source_path)
            .await
            .expect("source bytes after edit");
        let (endorser, authority_binding) = {
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_id).expect("group");
            let values = (
                hex::encode(state.agent.agent_id().as_bytes()),
                migration_authority_binding(info),
            );
            info.state_revision = info.state_revision.saturating_add(1);
            values
        };
        crate::server::legacy_store_migration::write_intent(
            &state.kv_store_state_dir,
            crate::server::legacy_store_migration::LegacyImportIntentInput {
                idempotency_key: "intent-recovery-second".to_string(),
                group_id: group_id.clone(),
                app: "wiki".to_string(),
                source_store_id: source_id.clone(),
                source_digest: digest.clone(),
                endorser,
                authority_binding,
                source_snapshot: source_before_edit.clone(),
            },
        )
        .await
        .expect("second pending key for the same reviewed source");

        // Daemon-restart seam: drop the live handle so the retry reopens the
        // destination from its persisted snapshot and the intent from disk.
        handle.retire();
        state.kv_stores.write().await.remove(&topic);
        let (_, pending_listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let candidates = pending_listing.0["candidates"]
            .as_array()
            .expect("candidate array");
        assert_eq!(
            candidates.len(),
            3,
            "changed source and both pending keys stay distinct"
        );
        assert_eq!(
            candidates
                .iter()
                .filter(|candidate| candidate["import_pending"] == true)
                .count(),
            2,
            "each unsettled idempotency key retains a recovery card"
        );
        let pending_candidate = candidates
            .iter()
            .find(|candidate| candidate["import_idempotency_key"] == "intent-recovery")
            .expect("original pending reviewed intent candidate");
        assert_eq!(
            pending_candidate["imported"], false,
            "an intent is not a completed local import"
        );
        assert_eq!(pending_candidate["source_digest"], digest);
        assert_eq!(
            pending_candidate["import_idempotency_key"],
            "intent-recovery"
        );
        let current_candidate = candidates
            .iter()
            .find(|candidate| candidate["import_pending"] == false)
            .expect("changed current-source candidate");
        assert_ne!(current_candidate["source_digest"], digest);

        let (code, preserved_download) = download_legacy_page_import(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Query(LegacyDownloadQuery {
                idempotency_key: Some("intent-recovery".to_string()),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{preserved_download:?}");
        let preserved_bytes = BASE64
            .decode(
                preserved_download.0["snapshot_b64"]
                    .as_str()
                    .expect("preserved snapshot"),
            )
            .expect("decode preserved snapshot");
        assert_eq!(preserved_bytes, source_before_edit);
        assert_eq!(preserved_download.0["source_digest"], digest);

        // Same ORIGINAL key and digest resumes the original import.
        let (code, retried) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{retried:?}");
        assert_eq!(retried.0["imported_locally"], true);
        assert_eq!(retried.0["publish_accepted"], true);
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("reopened destination handle");
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("read recovered content")
                .is_some(),
            "no imported data was lost across the fault and reopen"
        );
        assert!(handle.get("shared").await.expect("read shared").is_some(),);
        assert!(
            handle
                .get("post-review-edit")
                .await
                .expect("read post-review key")
                .is_none(),
            "recovery merges the preserved reviewed snapshot, never the edited source"
        );
        assert_eq!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after recovery")
                .len(),
            1,
            "recovery publishes exactly one receipt for the original key"
        );
        assert!(
            crate::server::legacy_store_migration::read_intent(
                &state.kv_store_state_dir,
                "intent-recovery"
            )
            .await
            .expect("intent after recovery")
            .is_none(),
            "settled intent snapshot is removed"
        );
        assert_eq!(
            tokio::fs::read(&source_path).await.expect("source after"),
            source_after_edit,
            "recovery never mutates the legacy source"
        );
    }

    #[tokio::test]
    async fn legacy_import_listing_fails_closed_on_corrupt_or_excess_intents() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "9a".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        seed_legacy_page_source(&state, &group_id, "wiki").await;
        let corrupt_path = crate::server::legacy_store_migration::intent_path(
            &state.kv_store_state_dir,
            "corrupt-listing",
        );
        tokio::fs::create_dir_all(corrupt_path.parent().expect("intent directory"))
            .await
            .expect("create intent directory");
        tokio::fs::write(&corrupt_path, b"{}")
            .await
            .expect("write corrupt intent");
        let (code, body) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT, "{body:?}");
        assert!(body.0["error"]
            .as_str()
            .is_some_and(|error| error.contains("intent journal is unreadable")));

        let intent_directory = corrupt_path.parent().expect("intent directory");
        tokio::fs::remove_dir_all(intent_directory)
            .await
            .expect("remove corrupt fixture");
        tokio::fs::create_dir_all(intent_directory)
            .await
            .expect("recreate intent directory");
        for index in 0..=128 {
            tokio::fs::write(intent_directory.join(format!("{index:064x}.json")), b"{}")
                .await
                .expect("write count-bound fixture");
        }
        let (code, body) = list_legacy_page_imports(
            State(state),
            Path((group_id, "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT, "{body:?}");
        assert!(body.0["error"]
            .as_str()
            .is_some_and(|error| error.contains("intent journal is unreadable")));
    }

    #[tokio::test]
    async fn legacy_import_pending_intent_conflicts_on_args_and_reauthorizes_writer() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "95".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, _source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();

        crate::server::legacy_store_migration::fail_next_append_for_test("intent-gate");
        let request = || ImportLegacyStoreRequest {
            source_digest: digest.clone(),
            idempotency_key: "intent-gate".to_string(),
        };
        let (code, _) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(crate::server::legacy_store_migration::read_intent(
            &state.kv_store_state_dir,
            "intent-gate"
        )
        .await
        .expect("pending intent")
        .is_some());

        // Same key, different arguments: conflict, nothing recovered.
        let (code, _) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: "different".to_string(),
                idempotency_key: "intent-gate".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CONFLICT);

        // Current writer revoked mid-flight: the retry reauthorizes and
        // refuses without consuming the durable intent.
        {
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_id).expect("group");
            info.policy.write_access = crate::groups::GroupWriteAccess::AdminOnly;
            info.members_v2
                .get_mut(&hex::encode(state.agent.agent_id().as_bytes()))
                .expect("local member")
                .role = crate::groups::GroupRole::Member;
        }
        let (_, revoked_listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let pending = revoked_listing.0["candidates"]
            .as_array()
            .expect("revoked candidate array")
            .iter()
            .find(|candidate| candidate["import_pending"] == true)
            .expect("pending candidate remains discoverable");
        assert_eq!(pending["can_import"], false);
        assert!(pending["import_refusal_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("cannot endorse")));
        let (code, _) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(
            code,
            StatusCode::FORBIDDEN,
            "pending-intent retry must reauthorize the current writer"
        );
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after refusal")
                .is_empty()
        );
        assert!(
            crate::server::legacy_store_migration::read_intent(
                &state.kv_store_state_dir,
                "intent-gate"
            )
            .await
            .expect("intent after refusal")
            .is_some(),
            "refused retry leaves the durable intent intact"
        );

        // Writer restored: the same original key still finishes.
        {
            let mut groups = state.named_groups.write().await;
            groups
                .get_mut(&group_id)
                .expect("group")
                .members_v2
                .get_mut(&hex::encode(state.agent.agent_id().as_bytes()))
                .expect("local member")
                .role = crate::groups::GroupRole::Admin;
        }
        let (code, done) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id, "wiki".to_string(), source_id)),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{done:?}");
        assert_eq!(done.0["publish_accepted"], true);
        assert_eq!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after completion")
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn legacy_import_intent_without_merge_is_not_imported_and_finishes_on_retry() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "96".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, _source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let source_path = state.kv_store_state_dir.join(format!("{source_id}.bin"));
        let source_bytes = tokio::fs::read(&source_path).await.expect("source bytes");
        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert!(
            matches!(code, StatusCode::OK | StatusCode::CREATED),
            "{opened:?}"
        );
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();

        // Emulate a crash after the durable intent write but before the
        // merge: the durable state is exactly an intent file and nothing
        // else. Write it through the production journal API.
        let authority_binding = {
            let groups = state.named_groups.read().await;
            migration_authority_binding(groups.get(&group_id).expect("group"))
        };
        crate::server::legacy_store_migration::write_intent(
            &state.kv_store_state_dir,
            crate::server::legacy_store_migration::LegacyImportIntentInput {
                idempotency_key: "crash-before-merge".to_string(),
                group_id: group_id.clone(),
                app: "wiki".to_string(),
                source_store_id: source_id.clone(),
                source_digest: digest.clone(),
                endorser: hex::encode(state.agent.agent_id().as_bytes()),
                authority_binding,
                source_snapshot: source_bytes,
            },
        )
        .await
        .expect("durable pre-merge intent");

        let (_, crashed_listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        assert_eq!(
            crashed_listing.0["candidates"][0]["imported"], false,
            "an intent without a merge is not falsely imported"
        );
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("read destination")
                .is_none(),
            "crash-before-merge never touched the canonical destination"
        );
        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        assert!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after crash")
                .is_empty()
        );

        let (code, done) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest,
                idempotency_key: "crash-before-merge".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{done:?}");
        assert_eq!(done.0["imported_locally"], true);
        assert_eq!(done.0["publish_accepted"], true);
        assert!(handle
            .get("legacy-only")
            .await
            .expect("read after recovery")
            .is_some());
        assert_eq!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipts after recovery")
                .len(),
            1
        );
        assert!(crate::server::legacy_store_migration::read_intent(
            &state.kv_store_state_dir,
            "crash-before-merge"
        )
        .await
        .expect("intent after recovery")
        .is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn legacy_import_unloaded_preview_ambiguity_and_receipt_retry_preserve_state() {
        let (state, _dir) = encrypted_store_test_state().await;
        let prefix = "ab".repeat(8);
        let group_id = format!("{prefix}{}", "11".repeat(8));
        let colliding_id = format!("{prefix}{}", "22".repeat(8));
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;
        let source_path = state.kv_store_state_dir.join(format!("{source_id}.bin"));
        let source_before = tokio::fs::read(&source_path).await.expect("source bytes");

        let (code, opened) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_id.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{opened:?}");
        let topic = opened.0["topic"].as_str().expect("topic").to_string();
        let destination_snapshot_path = state.kv_store_state_dir.join(format!(
            "{}.bin",
            opened.0["store_id"].as_str().expect("destination store id")
        ));
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("destination handle");
        handle
            .put(
                "shared".to_string(),
                b"current".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("destination conflict");
        // Drained, not just cancelled (#757): this test replaces the
        // snapshot path with a directory below, so no listener section —
        // e.g. the self-echo of the put above — may still be writing it.
        handle.retire_and_drain().await;
        state.kv_stores.write().await.remove(&topic);

        seed_public_migration_group(&state, &colliding_id).await;
        let (code, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{listing:?}");
        let candidate = &listing.0["candidates"][0];
        assert_eq!(candidate["ambiguous_group_prefix"], true);
        assert_eq!(candidate["conflicts"], serde_json::json!(["shared"]));
        let digest = candidate["source_digest"]
            .as_str()
            .expect("digest")
            .to_string();

        // Restore the already-open handle after exercising the unloaded GET
        // preview, then make only its final snapshot rename fail. The handle
        // remains readable and writable through the merge, so this reaches
        // the post-mutation persist boundary rather than failing during open.
        state
            .kv_stores
            .write()
            .await
            .insert(topic.clone(), handle.clone());
        tokio::fs::remove_file(&destination_snapshot_path)
            .await
            .expect("remove prior destination snapshot");
        tokio::fs::create_dir(&destination_snapshot_path)
            .await
            .expect("block destination snapshot rename");
        let (code, failed) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest.clone(),
                idempotency_key: "persist-fault".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR, "{failed:?}");
        assert!(
            failed.0["error"].as_str().is_some_and(
                |error| error.contains("applied in memory but destination persistence failed")
            ),
            "must reach the post-mutation destination persist boundary: {failed:?}"
        );
        tokio::fs::remove_dir(&destination_snapshot_path)
            .await
            .expect("heal destination persistence");
        let (code, persisted_retry) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(ImportLegacyStoreRequest {
                source_digest: digest.clone(),
                idempotency_key: "persist-fault".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{persisted_retry:?}");
        assert_eq!(
            tokio::fs::read(&source_path)
                .await
                .expect("source after persist retry"),
            source_before,
            "persistence failure and retry never mutate the source"
        );

        source_handle
            .put(
                "receipt-wave".to_string(),
                b"new history".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("new legacy source wave");
        let source_before_receipt = tokio::fs::read(&source_path)
            .await
            .expect("source bytes before receipt-fault import");
        let (_, refreshed) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let receipt_digest = refreshed.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("refreshed digest")
            .to_string();

        let receipt_path =
            crate::server::legacy_store_migration::journal_path(&state.kv_store_state_dir);
        crate::server::legacy_store_migration::fail_next_append_for_test(
            "retry-after-receipt-fault",
        );
        let request = || ImportLegacyStoreRequest {
            source_digest: receipt_digest.clone(),
            idempotency_key: "retry-after-receipt-fault".to_string(),
        };
        let (code, failed) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string(), source_id.clone())),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::INTERNAL_SERVER_ERROR, "{failed:?}");
        assert!(
            failed.0["error"].as_str().is_some_and(
                |error| error.contains("destination persisted but import receipt did not")
            ),
            "must reach the post-persist receipt append boundary: {failed:?}"
        );

        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("restored destination");
        assert!(
            handle
                .get("legacy-only")
                .await
                .expect("read applied content")
                .is_some(),
            "receipt failure occurs after the import was applied"
        );
        assert!(
            handle
                .get("receipt-wave")
                .await
                .expect("read newly applied content")
                .is_some(),
            "new source bytes were applied before receipt append failed"
        );
        let destination_id = x0x::kv::encrypted::group_store_identity(&group_id, "wiki").0;
        let persisted = x0x::kv::sync::load_snapshot(
            &state
                .kv_store_state_dir
                .join(format!("{}.bin", hex::encode(destination_id.as_bytes()))),
        )
        .expect("load persisted destination")
        .expect("persisted destination exists");
        assert!(persisted.get("legacy-only").is_some());
        assert!(persisted.get("receipt-wave").is_some());
        handle
            .put(
                "concurrent".to_string(),
                b"keep".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("concurrent destination write");
        let (code, retried) = import_legacy_page_store(
            State(Arc::clone(&state)),
            Path((group_id, "wiki".to_string(), source_id)),
            Extension(owner_actor()),
            Json(request()),
        )
        .await;
        assert_eq!(code, StatusCode::OK, "{retried:?}");
        assert_eq!(
            handle
                .get("concurrent")
                .await
                .expect("read concurrent")
                .expect("concurrent preserved")
                .value,
            b"keep"
        );
        assert_eq!(
            tokio::fs::read(source_path).await.expect("source after"),
            source_before_receipt,
            "legacy source snapshot is never mutated"
        );
        assert_eq!(
            crate::server::legacy_store_migration::read_receipts(&receipt_path)
                .await
                .expect("receipt journal")
                .len(),
            2
        );
    }

    /// Seed an MlsEncrypted/GSS group owned by the DAEMON AGENT (the caller),
    /// unless a foreign creator is requested.
    async fn seed_group(state: &AppState, group_key: &str, creator: x0x::identity::AgentId) {
        let mut info = GroupInfo::new(
            "kv-group".to_string(),
            String::new(),
            creator,
            group_key.to_string(),
        );
        info.migrate_from_v1();
        let _ = info.rotate_shared_secret();
        state
            .named_groups
            .write()
            .await
            .insert(group_key.to_string(), info);
    }

    #[tokio::test]
    async fn durable_gss_rekey_waits_for_inflight_publication() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "96".repeat(16);
        let owner = state.agent.agent_id();
        let removed = AgentId([7; 32]);
        seed_group(&state, &group_key, owner).await;
        let previous = {
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_key).expect("group");
            info.add_member(
                hex::encode(removed.as_bytes()),
                crate::groups::GroupRole::Member,
                Some(hex::encode(owner.as_bytes())),
                None,
            );
            info.clone()
        };
        let old_epoch = previous.secret_epoch;
        let mut next = previous;
        next.roster_revision += 1;
        next.remove_member(
            &hex::encode(removed.as_bytes()),
            Some(hex::encode(owner.as_bytes())),
        );
        let _ = next.rotate_shared_secret();
        assert_eq!(next.secret_epoch, old_epoch + 1);

        // An encrypted publisher holds this read permit from refresh through
        // enqueue. The production persistence transaction must wait before
        // installing its new roster and retain its writer permit through save.
        let publication = state.gss_publication_gate.read().await;
        let committing = Arc::clone(&state);
        let commit_key = group_key.clone();
        let commit = tokio::spawn(async move {
            crate::server::routes::named_groups::persist_named_group_info(
                &committing,
                &commit_key,
                next,
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if state.gss_publication_gate.try_read().is_err() {
                    break;
                }
                assert!(
                    !commit.is_finished(),
                    "roster committed without waiting for G"
                );
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("roster writer did not queue behind publication");
        assert_eq!(
            state.named_groups.read().await[&group_key].secret_epoch,
            old_epoch,
            "candidate became visible before the publication permit released"
        );
        drop(publication);
        assert!(matches!(
            commit.await.expect("commit task").expect("persist rekey"),
            crate::server::routes::named_groups::AtomicWriteOutcome::Durable
        ));
        assert_eq!(
            state.named_groups.read().await[&group_key].secret_epoch,
            old_epoch + 1
        );
    }

    async fn seed_treekem_group(state: &AppState, group_key: &str) {
        let group_id = hex::decode(group_key).expect("hex group id");
        let creator = state.agent.agent_id();
        let seed = crate::server::routes::named_groups::agent_treekem_seed(
            state.agent.as_ref(),
            &group_id,
        );
        let live =
            x0x::mls::TreeKemMlsGroup::create(group_id, creator, &seed).expect("TreeKEM group");
        let mut info = GroupInfo::new(
            "treekem".to_string(),
            String::new(),
            creator,
            group_key.to_string(),
        );
        info.migrate_from_v1();
        info.secure_plane = SecureGroupPlane::TreeKem;
        info.shared_secret = None;
        info.secret_epoch = live.epoch();
        info.security_binding = Some(format!("treekem:epoch={}", live.epoch()));
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_key.to_string(), info);
        state.treekem_groups.write().await.insert(
            group_key.to_string(),
            Arc::new(tokio::sync::Mutex::new(live)),
        );
    }

    fn treekem_store_protector(
        state: &Arc<AppState>,
        group_key: &str,
        info: &x0x::groups::GroupInfo,
    ) -> TreeKemGroupStoreProtector {
        let authorization = Arc::new(
            x0x::groups::TreeKemKvAuthorizationContext::from_group(info).expect("treekem auth"),
        );
        TreeKemGroupStoreProtector::new(
            state,
            &GssGroupStoreBinding {
                group_key: group_key.to_string(),
                stable_group_id: info.stable_group_id().to_string(),
                creator: info.creator,
                name: "sealed".to_string(),
                store_id: x0x::kv::KvStoreId::new([7; 32]),
                topic: format!("group/{group_key}/sealed"),
            },
            authorization,
        )
    }

    /// #1533 review (Codex P1, staged re-seat containment): while a re-seat
    /// journal is open, the staged record in the live map (written here by
    /// an ordinary roster write, as the staged join writes its record) must
    /// hold the original's marker. Then the background gates refuse as for
    /// the original: the KV seal (`current_info`), task ingestion and the
    /// delegation gate. Before the fix the staged record had no marker, and
    /// only the REST refusals read the journal. Inert: an offline agent.
    #[tokio::test]
    async fn a_staged_reseat_keeps_kv_task_and_delegation_containment() -> anyhow::Result<()> {
        use crate::server::routes::named_groups as ng;
        let (state, _dir) = ng::tests::secure_endpoint_test_state().await?;
        let group_key = "e7".repeat(16);
        seed_treekem_group(&state, &group_key).await;
        let staged = state
            .named_groups
            .read()
            .await
            .get(&group_key)
            .cloned()
            .expect("seeded group");
        let stable = staged.stable_group_id().to_string();
        let mut original = staged.clone();
        original.fork_quarantine = Some(x0x::groups::ForkQuarantine {
            revision: original.state_revision,
            state_hash: "sibling".to_string(),
            committed_by: hex::encode(state.agent.agent_id().as_bytes()),
            observed_at_ms: 1,
            snapshot: x0x::groups::ForkSnapshot {
                terminal_commit: original.terminal_commit_header(),
                conflicting_commit: original.terminal_commit_header(),
                classification: None,
            },
            no_anchor: true,
        });
        assert!(ng::open_staging_journal_for_test(&state, &group_key, &original).await?);
        // The staged join's roster write of its own record (no marker).
        let (key, record) = (group_key.clone(), staged.clone());
        let outcome = ng::persist_named_groups_mutation(&state, move |groups| {
            groups.insert(key, record);
            true
        })
        .await?;
        assert_eq!(outcome, ng::AtomicWriteOutcome::Durable);

        let protector = treekem_store_protector(&state, &group_key, &staged);
        assert!(
            protector.current_info().await.is_err(),
            "the KV seal gate refuses the staged record"
        );
        for id in [group_key.as_str(), stable.as_str()] {
            assert_eq!(
                crate::server::delegations::fork_quarantine_marker(&state, id).await,
                original.fork_quarantine,
                "delegation gate, {id}"
            );
        }
        let list = format!("x0x.group.{group_key}.symphony.inbox");
        assert_eq!(
            crate::server::routes::tasks::task_list_fork_quarantine(&state, &list)
                .await
                .map(|(_, marker)| marker),
            original.fork_quarantine,
            "task ingestion gate"
        );
        Ok(())
    }

    /// Cancel while the seal is still waiting for the group lock. The
    /// ratchet must not move.
    #[tokio::test]
    async fn cancelled_treekem_seal_does_not_advance_while_waiting_for_the_group_lock() {
        use x0x::kv::TreeKemKvProtector;

        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "e1".repeat(16);
        seed_treekem_group(&state, &group_key).await;
        let info = state
            .named_groups
            .read()
            .await
            .get(&group_key)
            .expect("seeded group")
            .clone();
        let protector = treekem_store_protector(&state, &group_key, &info);
        let signing = x0x::kv::AuthorSigning::from_keypair(state.agent.identity().agent_keypair())
            .expect("signing");
        let live = state
            .treekem_groups
            .read()
            .await
            .get(&group_key)
            .cloned()
            .expect("live ratchet");
        let guard = live.lock().await;
        let before = guard.to_snapshot_bytes().expect("snapshot before cancel");
        let seal = tokio::spawn(async move {
            protector
                .seal_record(
                    &signing,
                    x0x::kv::KvMutationKind::Control,
                    &x0x::kv::KvStoreId::new([7; 32]),
                    b"state-request",
                    true,
                )
                .await
        });
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        assert!(!seal.is_finished(), "seal acquired the lock the test holds");
        seal.abort();
        for _ in 0..32 {
            tokio::task::yield_now().await;
        }
        drop(guard);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let after = live
            .lock()
            .await
            .to_snapshot_bytes()
            .expect("snapshot after cancel");
        assert_eq!(
            before, after,
            "a seal cancelled during lock acquisition must not advance the ratchet"
        );
    }

    /// Drop the caller while the snapshot write is in progress. The group
    /// locks stay held until that write finishes, so a later seal cannot
    /// persist a newer generation underneath it.
    #[tokio::test]
    async fn cancelled_treekem_seal_holds_the_group_lock_through_snapshot_persist() {
        use x0x::kv::TreeKemKvProtector;

        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "e2".repeat(16);
        seed_treekem_group(&state, &group_key).await;
        let info = state
            .named_groups
            .read()
            .await
            .get(&group_key)
            .expect("seeded group")
            .clone();
        let signing = x0x::kv::AuthorSigning::from_keypair(state.agent.identity().agent_keypair())
            .expect("signing");
        let live = state
            .treekem_groups
            .read()
            .await
            .get(&group_key)
            .cloned()
            .expect("live ratchet");
        let pause = arm_treekem_seal_persist_pause(&group_key);
        let first = {
            let protector = treekem_store_protector(&state, &group_key, &info);
            let signing = signing.clone();
            tokio::spawn(async move {
                protector
                    .seal_record(
                        &signing,
                        x0x::kv::KvMutationKind::Delta,
                        &x0x::kv::KvStoreId::new([7; 32]),
                        b"first-generation",
                        false,
                    )
                    .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), pause.entered.notified())
            .await
            .expect("first seal did not reach the snapshot write");
        first.abort();
        tokio::task::yield_now().await;
        assert!(
            live.try_lock().is_err(),
            "dropping the caller released the group lock during the snapshot write"
        );
        let second = {
            let protector = treekem_store_protector(&state, &group_key, &info);
            let signing = signing.clone();
            tokio::spawn(async move {
                protector
                    .seal_record(
                        &signing,
                        x0x::kv::KvMutationKind::Delta,
                        &x0x::kv::KvStoreId::new([7; 32]),
                        b"second-generation",
                        false,
                    )
                    .await
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !second.is_finished(),
            "a later seal persisted while the cancelled seal still owned the ratchet"
        );
        pause.release.notify_one();
        let record = tokio::time::timeout(std::time::Duration::from_secs(5), second)
            .await
            .expect("later seal did not finish after the snapshot write")
            .expect("later seal task")
            .expect("later seal");
        let live_bytes = live
            .lock()
            .await
            .to_snapshot_bytes()
            .expect("live snapshot");
        let path = state.treekem_dir.join(format!("{group_key}.snap"));
        let durable = tokio::fs::read(&path).await.expect("durable snapshot");
        assert!(
            durable
                .windows(live_bytes.len())
                .any(|window| window == live_bytes.as_slice()),
            "durable snapshot is not the live ratchet after the later seal"
        );
        assert!(record.ciphertext.len() > 16);
    }

    #[tokio::test]
    async fn treekem_non_owner_endorses_retained_history_and_revocation_fences_merge() {
        use x0x::kv::TreeKemKvProtector;

        let (writer_state, _writer_dir) = encrypted_store_test_state().await;
        let (reader_state, _reader_dir) = encrypted_store_test_state().await;
        let owner = AgentId([77; 32]);
        let writer = writer_state.agent.agent_id();
        let reader = reader_state.agent.agent_id();
        let group_key = "45".repeat(16);
        let group_id = hex::decode(&group_key).expect("group id");
        let writer_seed = crate::server::routes::named_groups::agent_treekem_seed(
            writer_state.agent.as_ref(),
            &group_id,
        );
        let reader_seed = crate::server::routes::named_groups::agent_treekem_seed(
            reader_state.agent.as_ref(),
            &group_id,
        );
        let mut owner_group =
            x0x::mls::TreeKemMlsGroup::create(group_id, owner, &[77; 32]).expect("owner group");
        let writer_prepared =
            x0x::mls::TreeKemMlsGroup::prepare_member(writer, &writer_seed).expect("writer kp");
        let writer_add = owner_group
            .add_member(writer, writer_prepared.key_package_bytes())
            .expect("add writer");
        let mut writer_group =
            x0x::mls::TreeKemMlsGroup::join_from_welcome(writer_prepared, &writer_add.welcome)
                .expect("writer join");
        let reader_prepared =
            x0x::mls::TreeKemMlsGroup::prepare_member(reader, &reader_seed).expect("reader kp");
        let reader_add = owner_group
            .add_member(reader, reader_prepared.key_package_bytes())
            .expect("add reader");
        writer_group
            .process_commit(&reader_add.commit)
            .expect("writer advances for reader");
        let reader_group =
            x0x::mls::TreeKemMlsGroup::join_from_welcome(reader_prepared, &reader_add.welcome)
                .expect("reader join");

        let mut info = GroupInfo::new(
            "private".to_string(),
            String::new(),
            owner,
            group_key.clone(),
        );
        info.migrate_from_v1();
        info.secure_plane = SecureGroupPlane::TreeKem;
        info.shared_secret = None;
        info.policy.write_access = x0x::groups::GroupWriteAccess::AdminOnly;
        info.add_member(
            hex::encode(writer.as_bytes()),
            x0x::groups::GroupRole::Admin,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        info.add_member(
            hex::encode(reader.as_bytes()),
            x0x::groups::GroupRole::Member,
            Some(hex::encode(owner.as_bytes())),
            None,
        );
        info.secret_epoch = writer_group.epoch();
        info.security_binding = Some(format!("treekem:epoch={}", writer_group.epoch()));
        info.recompute_state_hash();
        writer_state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info.clone());
        reader_state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info.clone());
        writer_state.treekem_groups.write().await.insert(
            group_key.clone(),
            Arc::new(tokio::sync::Mutex::new(writer_group)),
        );
        reader_state.treekem_groups.write().await.insert(
            group_key.clone(),
            Arc::new(tokio::sync::Mutex::new(reader_group)),
        );
        let writer_binding = {
            let groups = writer_state.named_groups.read().await;
            resolve_treekem_group_store(&groups, &group_key, "Home", &writer)
                .expect("writer binding")
        };
        let reader_binding = {
            let groups = reader_state.named_groups.read().await;
            resolve_treekem_group_store(&groups, &group_key, "Home", &reader)
                .expect("reader binding")
        };
        assert_eq!(writer_binding.store_id, reader_binding.store_id);
        let writer_auth = Arc::new(
            x0x::groups::TreeKemKvAuthorizationContext::from_group(&info).expect("writer auth"),
        );
        let reader_auth = Arc::new(
            x0x::groups::TreeKemKvAuthorizationContext::from_group(&info).expect("reader auth"),
        );
        let writer_protector = TreeKemGroupStoreProtector::new(
            &writer_state,
            &writer_binding,
            Arc::clone(&writer_auth),
        );
        let reader_protector = TreeKemGroupStoreProtector::new(
            &reader_state,
            &reader_binding,
            Arc::clone(&reader_auth),
        );
        assert!(reader_protector.is_authorized_reader(&reader).await);
        assert!(!reader_protector.is_authorized_writer(&reader).await);

        let group_id = group_key.as_bytes().to_vec();
        let mut source = x0x::kv::KvStore::new_treekem_encrypted(
            writer_binding.store_id,
            "Home".to_string(),
            owner,
            group_id.clone(),
            writer_auth,
        )
        .expect("source store");
        source
            .put(
                "removed".to_string(),
                b"old".to_vec(),
                "text/plain".to_string(),
                saorsa_gossip_types::PeerId::new([1; 32]),
            )
            .expect("seed removed key");
        for index in 0..17 {
            source
                .put(
                    format!("large-{index}"),
                    vec![index as u8; x0x::kv::entry::MAX_INLINE_SIZE],
                    "application/octet-stream".to_string(),
                    saorsa_gossip_types::PeerId::new([1; 32]),
                )
                .expect("large retained value");
        }
        let mut target = source.clone();
        target
            .set_secure_context(reader_auth)
            .expect("reader context");
        source.remove("removed").expect("retained tombstone");
        target
            .put(
                "concurrent".to_string(),
                b"local".to_vec(),
                "text/plain".to_string(),
                saorsa_gossip_types::PeerId::new([2; 32]),
            )
            .expect("concurrent reader state");
        let retained = bincode::serialize(&source).expect("retained image");
        assert!(retained.len() > 1024 * 1024, "history requires paging");
        let signing =
            x0x::kv::AuthorSigning::from_keypair(writer_state.agent.identity().agent_keypair())
                .expect("writer signing");
        let record = writer_protector
            .seal_record(
                &signing,
                x0x::kv::KvMutationKind::RetainedState,
                &writer_binding.store_id,
                b"paged-image-complete",
                false,
            )
            .await
            .expect("non-owner writer endorsement");
        let opened = reader_protector
            .open_record(&reader_binding.store_id, &record)
            .await
            .expect("reader opens endorsed history");
        let target = Arc::new(tokio::sync::RwLock::new(target));
        reader_protector
            .merge_main_record(
                opened,
                saorsa_gossip_types::PeerId::new([1; 32]),
                saorsa_gossip_types::PeerId::new([2; 32]),
                &target,
                Some(retained),
            )
            .await
            .expect("current writer retained merge");
        let merged = target.read().await;
        assert!(merged.get("removed").is_none());
        assert_eq!(
            merged.get("concurrent").expect("concurrent").value,
            b"local"
        );
        assert_eq!(merged.last_history_endorser(), Some(&writer));
        drop(merged);

        let stale_record = writer_protector
            .seal_record(
                &signing,
                x0x::kv::KvMutationKind::RetainedState,
                &writer_binding.store_id,
                b"paged-image-complete",
                false,
            )
            .await
            .expect("record before removal");
        let stale_opened = reader_protector
            .open_record(&reader_binding.store_id, &stale_record)
            .await
            .expect("opened before removal");
        {
            let mut groups = reader_state.named_groups.write().await;
            groups
                .get_mut(&group_key)
                .expect("reader group")
                .remove_member(&hex::encode(writer.as_bytes()), None);
        }
        assert!(reader_protector
            .merge_main_record(
                stale_opened,
                saorsa_gossip_types::PeerId::new([1; 32]),
                saorsa_gossip_types::PeerId::new([2; 32]),
                &target,
                Some(bincode::serialize(&source).expect("stale image")),
            )
            .await
            .is_err());
    }

    /// #895 (TreeKEM mirror of the GSS tests in `crdt/sealed.rs`): a
    /// group-scoped task list on a TreeKEM group, through the PRODUCTION
    /// binding (`group_task_list_binding`), seals with the live ratchet so the
    /// wire bytes carry no task text, a current member opens it, and a member
    /// whose ratchet is at a different epoch cannot.
    #[tokio::test]
    async fn treekem_group_task_list_seals_opens_and_rejects_wrong_epoch() {
        const TITLE: &str = "TREEKEM-TASK-TITLE-895";
        let (writer_state, _writer_dir) = encrypted_store_test_state().await;
        let (reader_state, _reader_dir) = encrypted_store_test_state().await;
        let owner = AgentId([78; 32]);
        let writer = writer_state.agent.agent_id();
        let reader = reader_state.agent.agent_id();
        let group_key = "46".repeat(16);
        let group_id = hex::decode(&group_key).expect("group id");
        let writer_seed = crate::server::routes::named_groups::agent_treekem_seed(
            writer_state.agent.as_ref(),
            &group_id,
        );
        let reader_seed = crate::server::routes::named_groups::agent_treekem_seed(
            reader_state.agent.as_ref(),
            &group_id,
        );
        let mut owner_group = x0x::mls::TreeKemMlsGroup::create(group_id.clone(), owner, &[78; 32])
            .expect("owner group");
        let writer_prepared =
            x0x::mls::TreeKemMlsGroup::prepare_member(writer, &writer_seed).expect("writer kp");
        let writer_add = owner_group
            .add_member(writer, writer_prepared.key_package_bytes())
            .expect("add writer");
        let mut writer_group =
            x0x::mls::TreeKemMlsGroup::join_from_welcome(writer_prepared, &writer_add.welcome)
                .expect("writer join");
        let reader_prepared =
            x0x::mls::TreeKemMlsGroup::prepare_member(reader, &reader_seed).expect("reader kp");
        let reader_add = owner_group
            .add_member(reader, reader_prepared.key_package_bytes())
            .expect("add reader");
        writer_group
            .process_commit(&reader_add.commit)
            .expect("writer advances for reader");
        let reader_group =
            x0x::mls::TreeKemMlsGroup::join_from_welcome(reader_prepared, &reader_add.welcome)
                .expect("reader join");
        assert_eq!(writer_group.epoch(), reader_group.epoch());

        let mut info = GroupInfo::new("tasks".to_string(), String::new(), owner, group_key.clone());
        info.migrate_from_v1();
        info.secure_plane = SecureGroupPlane::TreeKem;
        info.shared_secret = None;
        for member in [writer, reader] {
            info.add_member(
                hex::encode(member.as_bytes()),
                x0x::groups::GroupRole::Member,
                Some(hex::encode(owner.as_bytes())),
                None,
            );
        }
        info.secret_epoch = writer_group.epoch();
        info.security_binding = Some(format!("treekem:epoch={}", writer_group.epoch()));
        info.recompute_state_hash();
        for (state, live) in [(&writer_state, writer_group), (&reader_state, reader_group)] {
            state
                .named_groups
                .write()
                .await
                .insert(group_key.clone(), info.clone());
            state
                .treekem_groups
                .write()
                .await
                .insert(group_key.clone(), Arc::new(tokio::sync::Mutex::new(live)));
        }

        let topic = format!("x0x.group.{group_key}.symphony.board");
        let sealer = crate::server::routes::group_task_list_binding(&writer_state, &topic)
            .await
            .delta_protector
            .expect("group list gets a protector");
        let opener = crate::server::routes::group_task_list_binding(&reader_state, &topic)
            .await
            .delta_protector
            .expect("group list gets a protector");
        let payload = format!("plaintext-delta:{TITLE}").into_bytes();

        let body = sealer
            .seal(x0x::kv::KvMutationKind::Delta, &payload)
            .await
            .expect("seal")
            .expect("an MlsEncrypted group is sealed, never plaintext");
        assert!(matches!(
            body,
            x0x::crdt::sealed::SealedTaskRecordBody::TreeKem(_)
        ));
        let wire = x0x::crdt::sealed::encode_sealed_task_record(
            saorsa_gossip_types::PeerId::new([1; 32]),
            body.clone(),
        )
        .expect("wire");
        assert!(!wire.windows(TITLE.len()).any(|w| w == TITLE.as_bytes()));
        assert!(!opener.admits_plaintext().await);
        let opened = opener.open(&body).await.expect("member opens");
        assert_eq!(opened.payload, payload);
        assert_eq!(opened.author, writer);

        // Wrong epoch: the writer's ratchet advances (a third member is
        // added and only the writer processes the commit), the reader's does
        // not — a record sealed at the new epoch must not open at the old one.
        let third = AgentId([79; 32]);
        let third_prepared =
            x0x::mls::TreeKemMlsGroup::prepare_member(third, &[79; 32]).expect("third kp");
        let third_add = owner_group
            .add_member(third, third_prepared.key_package_bytes())
            .expect("add third");
        writer_state
            .treekem_groups
            .read()
            .await
            .get(&group_key)
            .expect("writer ratchet")
            .lock()
            .await
            .process_commit(&third_add.commit)
            .expect("writer advances");
        let next_epoch = sealer
            .seal(x0x::kv::KvMutationKind::Delta, &payload)
            .await
            .expect("seal at the new epoch")
            .expect("sealed");
        assert!(
            opener.open(&next_epoch).await.is_err(),
            "a record from another epoch must fail closed"
        );
    }

    /// omp review finding 1 (#895) WHY: the legacy plaintext space board must
    /// not keep serving its content. Before migration it answers state
    /// requests only from members of its group; after migration this node has
    /// retired it — its sync is gone and even a member's request is refused —
    /// while the copied tasks live on in the sealed board.
    #[tokio::test]
    async fn legacy_space_board_is_member_gated_then_retired_by_migration() {
        let (state, _dir) = encrypted_store_test_state().await;
        let member = state.agent.agent_id();
        let outsider = AgentId([5; 32]);
        let group_key = "47".repeat(16);
        seed_group(&state, &group_key, member).await;
        let legacy = format!("x0x-board-{}", &group_key[..16]);
        let board = format!("x0x.group.{group_key}.symphony.board");

        let gate = crate::server::routes::group_task_list_binding(&state, &legacy)
            .await
            .state_serve_gate
            .expect("a legacy board gets a serve gate");
        assert!(
            !gate(Some(outsider)).await,
            "non-member served before migration"
        );
        assert!(!gate(None).await, "unsigned request served");
        assert!(gate(Some(member)).await, "control: a member is served");

        let legacy_binding = crate::server::routes::group_task_list_binding(&state, &legacy).await;
        let legacy_handle = state
            .agent
            .create_task_list_persistent_bound(
                "Board",
                &legacy,
                &state.task_list_state_dir,
                legacy_binding,
            )
            .await
            .expect("legacy board");
        legacy_handle
            .add_task("legacy task".to_string(), "d".to_string())
            .await
            .expect("legacy task");
        state
            .task_lists
            .write()
            .await
            .insert(legacy.clone(), legacy_handle);
        let board_binding = crate::server::routes::group_task_list_binding(&state, &board).await;
        let board_handle = state
            .agent
            .create_task_list_persistent_bound(
                "Board",
                &board,
                &state.task_list_state_dir,
                board_binding,
            )
            .await
            .expect("sealed board");
        state
            .task_lists
            .write()
            .await
            .insert(board.clone(), board_handle.clone());

        assert!(crate::server::routes::tasks::migrate_space_board_once(&state, &board).await);
        assert_eq!(board_handle.list_tasks().await.expect("tasks").len(), 1);
        assert!(
            !state.task_lists.read().await.contains_key(&legacy),
            "the legacy sync must be retired on this node"
        );
        assert!(crate::server::routes::legacy_space_board_retired(&state, &legacy).await);
        assert!(
            !gate(Some(outsider)).await,
            "non-member served after migration"
        );
        assert!(!gate(Some(member)).await, "a retired board serves nobody");
        assert!(
            crate::server::routes::tasks::migrate_space_board_once(&state, &board).await,
            "re-run is a no-op"
        );
        assert_eq!(board_handle.list_tasks().await.expect("tasks").len(), 1);
    }

    #[tokio::test]
    async fn create_group_kv_store_route_creates_encrypted_store() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "ab".repeat(16);
        seed_group(&state, &group_key, state.agent.agent_id()).await;

        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_key.clone()),
            Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
            Json(CreateGroupStoreRequest {
                name: "workspace".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{resp:?}");
        assert_eq!(resp.0["policy"], "encrypted");
        assert_eq!(resp.0["group_id"], group_key);
        assert!(resp.0["store_id"].as_str().is_some());
        let topic = resp.0["topic"].as_str().expect("topic").to_string();

        // The deterministic identity is what got registered.
        let (store_id, derived_topic) =
            x0x::kv::encrypted::group_store_identity(&group_key, "workspace");
        assert_eq!(topic, derived_topic);
        assert!(state.kv_stores.read().await.contains_key(&topic));
        let handle = state.kv_stores.read().await.get(&topic).cloned().unwrap();
        assert!(
            handle.is_encrypted().await,
            "registered handle is encrypted"
        );

        // A member write goes through the sealed publish path and reads back.
        handle
            .put_with_delta(
                "royalty-split".to_string(),
                b"hush".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("member put on encrypted store");
        let entry = handle
            .get("royalty-split")
            .await
            .expect("get")
            .expect("present");
        assert_eq!(entry.value, b"hush".to_vec());

        // Idempotent re-open returns 200 with the same store id.
        let (code2, resp2) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_key),
            Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
            Json(CreateGroupStoreRequest {
                name: "workspace".to_string(),
            }),
        )
        .await;
        assert_eq!(code2, StatusCode::OK, "{resp2:?}");
        assert_eq!(resp2.0["store_id"], resp.0["store_id"]);
        let _ = store_id;
    }

    /// WHY (PR #508 review P1): the leave/removal path deletes the group
    /// from `named_groups`. The refresh hook must treat a MISSING group as
    /// lifecycle: invalidate the context AND retire the live handle, so the
    /// departed member cannot keep reading, writing, or publishing
    /// old-epoch records on a stale secret/roster snapshot.
    #[tokio::test]
    async fn leave_invalidates_and_retires_group_encrypted_store() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "ab".repeat(16);
        seed_group(&state, &group_key, state.agent.agent_id()).await;
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_key.clone()),
            Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
            Json(CreateGroupStoreRequest {
                name: "ws".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{resp:?}");
        let topic = resp.0["topic"].as_str().expect("topic").to_string();
        let handle = state.kv_stores.read().await.get(&topic).cloned().unwrap();

        // The member LEAVES: the group entry disappears from the map.
        state.named_groups.write().await.remove(&group_key);

        // Next sync activity runs the refresh hook -> lifecycle branch. The
        // hook is rebuilt exactly as create wired it, bound to the context
        // snapshot the live sync captured BEFORE the leave.
        let pre_leave_info = crate::groups::GroupInfo::new(
            group_key.clone(),
            String::new(),
            state.agent.agent_id(),
            group_key.clone(),
        );
        let ctx =
            Arc::new(x0x::groups::GssKvSecureContext::from_group(&pre_leave_info).expect("ctx"));
        assert!(ctx.is_active_member(&state.agent.agent_id()));
        let hook = gss_kv_refresh(
            &state,
            ctx,
            group_key.clone(),
            topic.clone(),
            state.agent.agent_id(),
        );
        hook().await;

        // The handle is retired out of the registry...
        assert!(
            !state.kv_stores.read().await.contains_key(&topic),
            "retired handle must leave the registry"
        );
        // ...and a STALE clone (held elsewhere) fails closed on writes.
        let err = handle
            .put_with_delta("k".to_string(), b"v".to_vec(), "text/plain".to_string())
            .await
            .expect_err("post-leave write must be refused");
        assert!(
            matches!(err, x0x::error::IdentityError::Unauthorized(_)),
            "got {err:?}"
        );
    }

    /// WHY (PR #508 review P1): a WITHDRAWN group is equally terminal — the
    /// tombstone keeps the roster entry but the store must not operate.
    #[tokio::test]
    async fn withdrawn_group_invalidates_encrypted_store() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "cd".repeat(16);
        seed_group(&state, &group_key, state.agent.agent_id()).await;
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_key.clone()),
            Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
            Json(CreateGroupStoreRequest {
                name: "ws".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{resp:?}");
        let topic = resp.0["topic"].as_str().expect("topic").to_string();
        let handle = state.kv_stores.read().await.get(&topic).cloned().unwrap();

        // The group is WITHDRAWN (tombstone retained, roster intact).
        state
            .named_groups
            .write()
            .await
            .get_mut(&group_key)
            .expect("group")
            .withdrawn = true;

        // Directly retire the way the withdraw lifecycle path does.
        retire_group_kv_stores(&state, &group_key).await;
        assert!(
            !state.kv_stores.read().await.contains_key(&topic),
            "withdrawal must retire the handle"
        );
        // A stale clone fails closed on writes even though the roster entry
        // would still say "active member".
        let err = handle
            .put_with_delta("k".to_string(), b"v".to_vec(), "text/plain".to_string())
            .await
            .expect_err("post-withdrawal write must be refused");
        assert!(matches!(err, x0x::error::IdentityError::Unauthorized(_)));

        // And the refresh hook independently invalidates on withdrawn state
        // (second layer, for handles the lifecycle paths miss).
        let ctx = Arc::new(
            x0x::groups::GssKvSecureContext::from_group(
                state
                    .named_groups
                    .read()
                    .await
                    .get(&group_key)
                    .expect("group"),
            )
            .expect("ctx"),
        );
        assert!(ctx.is_active_member(&state.agent.agent_id()));
        let hook = gss_kv_refresh(
            &state,
            Arc::clone(&ctx),
            group_key.clone(),
            topic,
            state.agent.agent_id(),
        );
        hook().await;
        assert!(
            !ctx.is_active_member(&state.agent.agent_id()),
            "withdrawn group must invalidate the context"
        );
    }

    #[tokio::test]
    async fn create_group_kv_store_route_guards() {
        let (state, _dir) = encrypted_store_test_state().await;
        let owner_actor = crate::server::rider_auth::ActorContext::Owner { durable: true };

        // Unknown group -> 404.
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path("missing".to_string()),
            Extension(owner_actor.clone()),
            Json(CreateGroupStoreRequest {
                name: "n".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::NOT_FOUND, "{resp:?}");

        // Non-member: the group exists but the daemon agent is not in it.
        let outsider = x0x::identity::AgentId([9; 32]);
        seed_group(&state, &"cd".repeat(16), outsider).await;
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path("cd".repeat(16)),
            Extension(owner_actor.clone()),
            Json(CreateGroupStoreRequest {
                name: "n".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{resp:?}");

        // SignedPublic group -> creator-anchored group-signed store.
        let signed_key = "ef".repeat(16);
        {
            let mut info = GroupInfo::new(
                "public".to_string(),
                String::new(),
                state.agent.agent_id(),
                signed_key.clone(),
            );
            info.migrate_from_v1();
            info.policy.confidentiality = GroupConfidentiality::SignedPublic;
            state
                .named_groups
                .write()
                .await
                .insert(signed_key.clone(), info);
        }
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(signed_key),
            Extension(owner_actor.clone()),
            Json(CreateGroupStoreRequest {
                name: "n".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{resp:?}");
        assert_eq!(resp.0["policy"], "group_signed");

        // TreeKEM-plane group uses the distinct mutable-ratchet backend.
        let treekem_key = "12".repeat(16);
        seed_treekem_group(&state, &treekem_key).await;
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(treekem_key.clone()),
            Extension(owner_actor.clone()),
            Json(CreateGroupStoreRequest {
                name: "n".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{resp:?}");
        assert_eq!(resp.0["policy"], "encrypted");
        let topic = resp.0["topic"].as_str().expect("topic").to_string();
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("TreeKEM handle");
        handle
            .validate_group_binding(
                "n",
                &treekem_key,
                state.agent.agent_id(),
                x0x::GroupStoreProtection::TreeKemEncrypted,
            )
            .await
            .expect("distinct TreeKEM binding");
        handle
            .put_with_delta("k".into(), b"v".to_vec(), "text/plain".into())
            .await
            .expect("TreeKEM store write");
        assert_eq!(
            handle.get("k").await.expect("read").expect("stored").value,
            b"v"
        );
        handle.retire();
        state.kv_stores.write().await.remove(&topic);
        let binding = {
            let groups = state.named_groups.read().await;
            resolve_treekem_group_store(&groups, &treekem_key, "n", &state.agent.agent_id())
                .expect("restart binding")
        };
        let snapshot_lease = claim_bound_store_open(&state, &binding).await;
        let (restored, _, _) = open_bound_treekem_store(&state, &binding, snapshot_lease)
            .await
            .expect("restore TreeKEM store snapshot");
        assert_eq!(
            restored
                .get("k")
                .await
                .expect("restored read")
                .expect("restored value")
                .value,
            b"v",
            "restart must retain the durable store image"
        );
        let _ = GssKvSecureContext::from_group; // keep backend import referenced
        let _ = GroupPolicy::default();
    }

    /// Issue #1094 / ADR 0075 decision 5: through `POST /groups/:id/stores`
    /// a rider can open ONLY the `scratch` store, only with the
    /// `scratch:read_write` scope, and only on a granted group — each
    /// failing arm is a 403 before any store state changes.
    #[tokio::test]
    async fn create_group_kv_store_rider_opens_only_scratch() {
        let (state, _dir) = encrypted_store_test_state().await;
        let treekem_key = "34".repeat(16);
        seed_treekem_group(&state, &treekem_key).await;

        // Resolve the STABLE group id the rider grant must name.
        let stable = {
            let groups = state.named_groups.read().await;
            resolve_treekem_group_store(&groups, &treekem_key, "scratch", &state.agent.agent_id())
                .expect("binding")
                .stable_group_id
        };
        let rider = |groups: Vec<String>, scopes: Vec<String>| {
            crate::server::rider_auth::ActorContext::Rider {
                sub_agent_id: "aa".repeat(32),
                token_id: 1,
                token_hash: "hash".to_string(),
                groups,
                scopes,
                stores: Vec::new(),
            }
        };
        let rw = vec!["scratch:read_write".to_string()];

        // Ungranted group -> the S4 grant 403.
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(treekem_key.clone()),
            Extension(rider(vec![], rw.clone())),
            Json(CreateGroupStoreRequest {
                name: "scratch".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{resp:?}");

        // Granted group, non-scratch name -> 403.
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(treekem_key.clone()),
            Extension(rider(vec![stable.clone()], rw.clone())),
            Json(CreateGroupStoreRequest {
                name: "notes".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{resp:?}");

        // Granted group, scratch name, read-only scope -> 403.
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(treekem_key.clone()),
            Extension(rider(
                vec![stable.clone()],
                vec!["scratch:read".to_string()],
            )),
            Json(CreateGroupStoreRequest {
                name: "scratch".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{resp:?}");

        // Granted group + scratch + read_write -> the store opens sealed.
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(treekem_key.clone()),
            Extension(rider(vec![stable.clone()], rw)),
            Json(CreateGroupStoreRequest {
                name: "scratch".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{resp:?}");
        assert_eq!(resp.0["policy"], "encrypted");
        let (_, expected_topic) = crate::kv::encrypted::group_store_identity(
            &stable,
            crate::server::rider_auth::SCRATCH_STORE_NAME,
        );
        assert_eq!(
            resp.0["topic"].as_str(),
            Some(expected_topic.as_str()),
            "the scratch topic is deterministic from the stable id"
        );
    }

    /// Issue #2878: a write grant on `canvas` reads and writes its keys and
    /// nothing else. It does not open or create a store, does not reach a
    /// sibling store, and ends when this daemon loses the group.
    #[tokio::test]
    async fn rider_store_grant_reaches_keys_of_one_live_group_store() {
        use crate::server::rider_auth::ActorContext;
        use x0x_api::harness::{DataAccess, RiderStoreGrant};

        let (state, _dir) = encrypted_store_test_state().await;
        let gid = "9a".repeat(16);
        seed_group(&state, &gid, state.agent.agent_id()).await;
        let mut topics = Vec::new();
        for name in ["canvas", "notes"] {
            let (code, resp) = create_group_kv_store(
                State(Arc::clone(&state)),
                Path(gid.clone()),
                Extension(ActorContext::Owner { durable: true }),
                Json(CreateGroupStoreRequest {
                    name: name.to_string(),
                }),
            )
            .await;
            assert_eq!(code, StatusCode::CREATED, "{resp:?}");
            topics.push(resp.0["topic"].as_str().expect("topic").to_string());
        }
        let (canvas, notes) = (topics[0].clone(), topics[1].clone());
        let rider = |access: Option<DataAccess>| ActorContext::Rider {
            sub_agent_id: "aa".repeat(32),
            token_id: 1,
            token_hash: "hash".to_string(),
            groups: vec![gid.clone()],
            scopes: vec!["scratch:read_write".to_string()],
            stores: access
                .map(|access| RiderStoreGrant {
                    group: gid.clone(),
                    store: "canvas".to_string(),
                    access,
                })
                .into_iter()
                .collect(),
        };
        let put = |actor: ActorContext, topic: String| {
            put_kv_value(
                Some(Extension(actor)),
                State(Arc::clone(&state)),
                Path((topic, "k".to_string())),
                Json(PutValueRequest {
                    value: BASE64.encode(b"v"),
                    content_type: None,
                }),
            )
        };
        let get = |actor: ActorContext, topic: String| {
            get_kv_value(
                Some(Extension(actor)),
                State(Arc::clone(&state)),
                Path((topic, "k".to_string())),
            )
        };
        let list = |actor: ActorContext, topic: String| {
            list_kv_keys(
                Some(Extension(actor)),
                State(Arc::clone(&state)),
                Path(topic),
            )
        };
        let remove = |actor: ActorContext, topic: String| {
            delete_kv_value(
                Some(Extension(actor)),
                State(Arc::clone(&state)),
                Path((topic, "k".to_string())),
                Query(DeleteValueQuery::default()),
            )
        };
        let (rw, ro) = (Some(DataAccess::Rw), Some(DataAccess::Ro));

        assert_eq!(
            put(rider(None), canvas.clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get(rider(None), canvas.clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            put(rider(ro), canvas.clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert!(put(rider(rw), canvas.clone()).await.0.is_success());
        assert_eq!(get(rider(ro), canvas.clone()).await.0, StatusCode::OK);
        assert_eq!(list(rider(ro), canvas.clone()).await.0, StatusCode::OK);
        assert_eq!(
            remove(rider(ro), canvas.clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert!(remove(rider(rw), canvas.clone()).await.0.is_success());

        for refused in [
            put(rider(rw), notes.clone()).await.0,
            get(rider(rw), notes.clone()).await.0,
            list(rider(rw), notes.clone()).await.0,
            remove(rider(rw), notes.clone()).await.0,
        ] {
            assert_eq!(refused, StatusCode::FORBIDDEN, "sibling store");
        }
        for name in ["canvas", "brand-new"] {
            let (code, _) = create_group_kv_store(
                State(Arc::clone(&state)),
                Path(gid.clone()),
                Extension(rider(rw)),
                Json(CreateGroupStoreRequest {
                    name: name.to_string(),
                }),
            )
            .await;
            assert_eq!(code, StatusCode::FORBIDDEN, "a grant does not open {name}");
        }

        state.named_groups.write().await.remove(&gid);
        assert_eq!(
            get(rider(rw), canvas.clone()).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(put(rider(rw), canvas).await.0, StatusCode::FORBIDDEN);
    }

    /// WHY (#1094 acceptance, "only ciphertext on the wire for a
    /// private-group scratch store"): the scratch store is an ordinary
    /// group store, so it must take the sealed publish path of its group.
    /// A raw subscription on its topic, with no group context, is what any
    /// peer on the mesh sees. For a private (TreeKEM) group and for a GSS
    /// group, a scratch write puts on that topic a sealed record that
    /// carries neither the key nor the value in clear, and that is not a
    /// plaintext delta.
    #[tokio::test]
    async fn issue1094_scratch_store_puts_only_ciphertext_on_the_wire() {
        let (state, _dir) = encrypted_store_test_state().await;
        let treekem_key = "56".repeat(16);
        seed_treekem_group(&state, &treekem_key).await;
        let gss_key = "78".repeat(16);
        seed_group(&state, &gss_key, state.agent.agent_id()).await;

        for (group_key, plane) in [(treekem_key, "treekem"), (gss_key, "gss")] {
            let (code, resp) = create_group_kv_store(
                State(Arc::clone(&state)),
                Path(group_key.clone()),
                Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
                Json(CreateGroupStoreRequest {
                    name: crate::server::rider_auth::SCRATCH_STORE_NAME.to_string(),
                }),
            )
            .await;
            assert_eq!(code, StatusCode::CREATED, "{plane}: {resp:?}");
            assert_eq!(resp.0["policy"], "encrypted", "{plane}");
            let topic = resp.0["topic"].as_str().expect("topic").to_string();
            let handle = state
                .kv_stores
                .read()
                .await
                .get(&topic)
                .cloned()
                .expect("scratch handle registered");
            let mut raw = state
                .agent
                .subscribe(&topic)
                .await
                .expect("raw subscription");

            let key = format!("issue1094-scratch-key-{plane}");
            let value = format!("issue1094-scratch-value-{plane}-hush");
            handle
                .put_with_delta(key.clone(), value.clone().into_bytes(), "text/plain".into())
                .await
                .expect("owner write on the scratch store");

            let msg = tokio::time::timeout(Duration::from_secs(5), raw.recv())
                .await
                .expect("the scratch write reaches the topic")
                .expect("subscription open");
            let wire = &msg.payload[..];
            for (what, needle) in [("key", key.as_bytes()), ("value", value.as_bytes())] {
                assert!(
                    !wire.windows(needle.len()).any(|w| w == needle),
                    "{plane}: the scratch {what} must not appear in clear on the wire"
                );
            }
            let sealed = match plane {
                "treekem" => {
                    crate::gossip::wire::decode_delta::<x0x::kv::TreeKemKvStoreRecordV1>(wire)
                        .is_ok()
                }
                _ => crate::gossip::wire::decode_delta::<x0x::kv::EncryptedKvStoreRecordV1>(wire)
                    .is_ok(),
            };
            assert!(sealed, "{plane}: the payload is the group's sealed record");
            assert!(
                crate::gossip::wire::decode_delta::<x0x::kv::KvStoreDelta>(wire).map_or(
                    true,
                    |(_, delta)| !delta.added.contains_key(&key)
                        && !delta.updated.contains_key(&key)
                ),
                "{plane}: the payload is not a plaintext delta"
            );
        }
    }

    /// Codex P2 (#1508 r6), same class as the task-list write: ADR 0110
    /// §4b(3) refuses every member operation while verified revocations
    /// cover every admin seat. A put or delete on a `SignedPublic` group's
    /// store is a member send, so the route refuses it with the typed
    /// state and the store does not change. Before the fix the public
    /// store took the write and published it.
    #[tokio::test]
    async fn public_group_store_write_is_refused_while_every_admin_seat_is_revoked() {
        let (state, _dir) = encrypted_store_test_state().await;
        let admin = crate::identity::AgentKeypair::generate().expect("admin key");
        let group_key = "4b".repeat(16);
        let mut info = GroupInfo::new(
            "public".to_string(),
            String::new(),
            admin.agent_id(),
            group_key.clone(),
        );
        info.migrate_from_v1();
        info.add_member(
            hex::encode(state.agent.agent_id().as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(admin.agent_id().as_bytes())),
            None,
        );
        info.policy.confidentiality = GroupConfidentiality::SignedPublic;
        info.policy.read_access = crate::groups::GroupReadAccess::Public;
        info.recompute_state_hash();
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info);
        let binding = {
            let groups = state.named_groups.read().await;
            resolve_public_group_store(&groups, &group_key, "Wiki", &state.agent.agent_id())
                .expect("binding")
        };
        let snapshot_lease = claim_bound_store_open(&state, &binding).await;
        let (handle, _context, _) = open_bound_public_store(&state, &binding, snapshot_lease)
            .await
            .expect("public store open");
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle.clone());
        let put = |key: &str| {
            let state = Arc::clone(&state);
            let topic = binding.topic.clone();
            let key = key.to_string();
            async move {
                let response = put_kv_value(
                    None,
                    State(state),
                    Path((topic, key)),
                    Json(PutValueRequest {
                        value: BASE64.encode(b"v"),
                        content_type: None,
                    }),
                )
                .await
                .into_response();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .expect("body");
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&bytes).expect("json"),
                )
            }
        };
        let (status, body) = put("before").await;
        assert!(status.is_success(), "no false refusal: {status} {body}");

        let record = crate::revocation::RevocationRecord::sign(
            crate::revocation::RevokedSubject::Agent(admin.agent_id()),
            admin.public_key(),
            admin.secret_key(),
            1,
            None,
        )
        .expect("sign revocation");
        assert!(state
            .agent
            .revocation_set()
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("self-revocation verifies"));
        let (status, body) = put("after").await;
        assert!(
            status == StatusCode::GONE || status == StatusCode::CONFLICT,
            "typed refusal, got {status} {body}"
        );
        assert!(
            body["error"] == "group_admin_revoked"
                || body["error"] == "waiting_for_eligible_admin_revocation",
            "{body}"
        );
        let response = delete_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((binding.topic.clone(), "before".to_string())),
            Query(DeleteValueQuery::default()),
        )
        .await
        .into_response();
        let status = response.status();
        assert!(
            status == StatusCode::GONE || status == StatusCode::CONFLICT,
            "a delete is refused too, got {status}"
        );
        assert!(
            handle.get("after").await.ok().flatten().is_none(),
            "no write"
        );
        assert!(
            handle.get("before").await.ok().flatten().is_some(),
            "no delete"
        );
        state.kv_stores.write().await.remove(&binding.topic);
        handle.retire_and_drain().await;
    }

    #[tokio::test]
    async fn public_store_open_drops_its_authorization_context() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "47".repeat(16);
        let mut info = GroupInfo::new(
            "public".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_key.clone(),
        );
        info.migrate_from_v1();
        info.policy.confidentiality = GroupConfidentiality::SignedPublic;
        info.policy.read_access = crate::groups::GroupReadAccess::Public;
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info);
        let binding = {
            let groups = state.named_groups.read().await;
            resolve_public_group_store(&groups, &group_key, "Wiki", &state.agent.agent_id())
                .expect("binding")
        };

        let snapshot_lease = claim_bound_store_open(&state, &binding).await;
        let (handle, context, created) = open_bound_public_store(&state, &binding, snapshot_lease)
            .await
            .expect("new public store open");
        assert!(created, "the first open creates the store");
        let opened = context.authorization_weak();
        assert_eq!(
            opened.strong_count(),
            1,
            "the skew hook must not keep a second copy of a new open's authorization context"
        );
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle.clone());

        let snapshot_lease = claim_bound_store_open(&state, &binding).await;
        let (cached_handle, cached_context, created) =
            open_bound_public_store(&state, &binding, snapshot_lease)
                .await
                .expect("cached public store open");
        assert!(!created, "the second open reuses the cached store");
        let cached = cached_context.authorization_weak();
        assert_eq!(
            cached.strong_count(),
            1,
            "the skew hook must not keep a second copy of a cached open's authorization context"
        );
        drop(cached_context);
        drop(cached_handle);
        assert!(
            !cached.alive(),
            "a cached public-store open must drop the context it built"
        );

        state.kv_stores.write().await.remove(&binding.topic);
        handle.retire_and_drain().await;
        drop(context);
        drop(handle);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while opened.alive() && tokio::time::Instant::now() < deadline {
            tokio::task::yield_now().await;
        }
        assert!(
            !opened.alive(),
            "a new public-store open must drop its authorization context"
        );
    }

    #[tokio::test]
    async fn public_store_cached_binding_mismatch_returns_without_deadlock() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "34".repeat(16);
        let mut info = GroupInfo::new(
            "public".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_key.clone(),
        );
        info.migrate_from_v1();
        info.policy.confidentiality = GroupConfidentiality::SignedPublic;
        info.policy.read_access = crate::groups::GroupReadAccess::Public;
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info);
        let binding = {
            let groups = state.named_groups.read().await;
            resolve_public_group_store(&groups, &group_key, "Wiki", &state.agent.agent_id())
                .expect("binding")
        };
        let wrong = state
            .agent
            .create_kv_store("wrong", "wrong/topic")
            .await
            .expect("wrong cached handle");
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), wrong);

        let snapshot_lease = claim_bound_store_open(&state, &binding).await;
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            open_bound_public_store(&state, &binding, snapshot_lease),
        )
        .await
        .expect("mismatch cleanup must not deadlock");
        assert!(result.is_err(), "mismatched cached handle must fail closed");
        assert!(!state.kv_stores.read().await.contains_key(&binding.topic));
    }

    #[tokio::test]
    async fn cached_binding_mismatch_drains_in_flight_persist_before_unregistering() {
        // WHY (#757): the mismatch path unregisters the cached handle, after
        // which a later open may start a NEW sync over the same snapshot
        // path. A receive section the old sync already admitted still owes
        // its snapshot write, so the handle must not be unregistered — and
        // this call must not return — until that write has landed.
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "35".repeat(16);
        let mut info = GroupInfo::new(
            "public".to_string(),
            String::new(),
            state.agent.agent_id(),
            group_key.clone(),
        );
        info.migrate_from_v1();
        info.policy.confidentiality = GroupConfidentiality::SignedPublic;
        info.policy.read_access = crate::groups::GroupReadAccess::Public;
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info);
        let binding = {
            let groups = state.named_groups.read().await;
            resolve_public_group_store(&groups, &group_key, "Wiki", &state.agent.agent_id())
                .expect("binding")
        };
        let snapshots = tempfile::tempdir().expect("snapshot dir");
        let wrong = state
            .agent
            .create_kv_store_persistent(
                "wrong",
                "wrong/topic-757",
                x0x::kv::AccessPolicy::Signed,
                snapshots.path(),
            )
            .await
            .expect("wrong cached handle");
        let snapshot_bytes = || {
            std::fs::read_dir(snapshots.path())
                .expect("snapshot dir")
                .filter_map(Result::ok)
                .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "bin"))
                .map(|entry| std::fs::read(entry.path()).expect("snapshot bytes"))
                .collect::<Vec<_>>()
        };
        let before = snapshot_bytes();
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), wrong.clone());

        let bound = std::time::Duration::from_secs(10);
        let mut delta = x0x::kv::KvStoreDelta::new(1);
        let entry = x0x::kv::KvEntry::new(
            "late-key".to_string(),
            b"late".to_vec(),
            "text/plain".to_string(),
        );
        delta.added.insert(
            "late-key".to_string(),
            (entry, (saorsa_gossip_types::PeerId::new([7; 32]), 1)),
        );
        let snapshot_lease = claim_bound_store_open(&state, &binding).await;
        let (open,) = wrong
            .with_persist_gate_held_for_test(async {
                wrong.publish_delta_for_test(delta).await;
                // Barrier: merged in memory, so its snapshot write is now
                // parked on the gate — a receive section in flight.
                tokio::time::timeout(bound, async {
                    while !matches!(wrong.get("late-key").await, Ok(Some(_))) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("listener must merge the delta");
                let mut open = Box::pin(open_bound_public_store(&state, &binding, snapshot_lease));
                for _ in 0..64 {
                    assert!(
                        futures::poll!(open.as_mut()).is_pending(),
                        "mismatch cleanup returned with a snapshot write still in flight"
                    );
                    assert!(
                        state.kv_stores.read().await.contains_key(&binding.topic),
                        "handle unregistered before its in-flight write drained"
                    );
                    tokio::task::yield_now().await;
                }
                assert_eq!(snapshot_bytes(), before);
                // Tuple: hand the still-pending future back un-awaited.
                (open,)
            })
            .await;
        let result = tokio::time::timeout(bound, open)
            .await
            .expect("mismatch cleanup must finish once the write lands");
        assert!(result.is_err(), "mismatched cached handle must fail closed");
        assert_ne!(
            snapshot_bytes(),
            before,
            "cleanup returned before the admitted snapshot write landed"
        );
        assert!(!state.kv_stores.read().await.contains_key(&binding.topic));
    }

    #[tokio::test]
    async fn public_mismatch_cleanup_never_drains_a_cached_treekem_sync() {
        // WHY (#757 r3, Codex P1): `update_group_policy` lets a group go
        // TreeKEM -> SignedPublic without retiring cached stores, and the
        // topic does not change, so the PUBLIC mismatch arm can find a
        // TreeKEM sync. Its receive section waits on the group membership
        // guard (protector `open_record`) while holding the lifecycle lock —
        // and every caller of `open_bound_public_store` holds that guard.
        // Draining there deadlocks the request forever; the cleanup must
        // pick plain `retire` from the cached sync, not the requested plane.
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "13".repeat(16);
        seed_treekem_group(&state, &group_key).await;
        let (code, resp) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(group_key.clone()),
            Extension(crate::server::rider_auth::ActorContext::Owner { durable: true }),
            Json(CreateGroupStoreRequest {
                name: "n".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{resp:?}");
        let topic = resp.0["topic"].as_str().expect("topic").to_string();
        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("TreeKEM handle");
        assert!(handle.is_treekem_protected());

        // #760: claim before taking the membership guard that the parked
        // TreeKEM receive section also needs.
        let snapshot_lease = state
            .agent
            .claim_group_kv_store_open("n", &group_key, &state.kv_store_state_dir)
            .await;

        // Park the TreeKEM listener inside a receive section: each write's
        // self-echo makes it take the lifecycle lock and then wait on the
        // membership guard we grab right after the write returns. Retry
        // until that ordering is observed (an echo handled before we hold
        // the guard parks nothing).
        let membership =
            crate::server::routes::named_groups::group_membership_lock(&state, &group_key).await;
        let mut held = None;
        for round in 0..64 {
            handle
                .put_with_delta(format!("k{round}"), b"v".to_vec(), "text/plain".into())
                .await
                .expect("TreeKEM store write");
            let guard = Arc::clone(&membership).lock_owned().await;
            for _ in 0..64 {
                if handle.receive_section_active_for_test() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            if handle.receive_section_active_for_test() {
                held = Some(guard);
                break;
            }
        }
        let _membership_guard =
            held.expect("TreeKEM listener must park on the membership guard in a section");

        // The policy transition: same group, same topic, now SignedPublic.
        let binding = {
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_key).expect("group");
            info.policy.confidentiality = GroupConfidentiality::SignedPublic;
            info.policy.read_access = crate::groups::GroupReadAccess::Public;
            resolve_public_group_store(&groups, &group_key, "n", &state.agent.agent_id())
                .expect("public binding after the policy change")
        };
        assert_eq!(binding.topic, topic, "policy change must keep the topic");

        // Safety net, not an oracle: it only turns the deadlock into a FAIL.
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            open_bound_public_store(&state, &binding, snapshot_lease),
        )
        .await
        .expect("mismatch cleanup deadlocked against the parked TreeKEM section");
        assert!(result.is_err(), "mismatched cached handle must fail closed");
        assert!(!state.kv_stores.read().await.contains_key(&topic));
    }

    #[tokio::test]
    async fn cached_public_store_read_refresh_rejects_removed_member() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "56".repeat(16);
        let local = state.agent.agent_id();
        let creator = AgentId([8; 32]);
        let mut info = GroupInfo::new(
            "public".to_string(),
            String::new(),
            creator,
            group_key.clone(),
        );
        info.migrate_from_v1();
        info.policy.confidentiality = GroupConfidentiality::SignedPublic;
        info.policy.read_access = crate::groups::GroupReadAccess::MembersOnly;
        info.add_member(
            hex::encode(local.as_bytes()),
            crate::groups::GroupRole::Member,
            Some(hex::encode(creator.as_bytes())),
            None,
        );
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info);
        let binding = {
            let groups = state.named_groups.read().await;
            resolve_public_group_store(&groups, &group_key, "Wiki", &local).expect("binding")
        };
        let snapshot_lease = claim_bound_store_open(&state, &binding).await;
        let (handle, _, _) = open_bound_public_store(&state, &binding, snapshot_lease)
            .await
            .expect("open member store");
        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle.clone());
        handle
            .put(
                "visible".to_string(),
                b"value".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("member write");
        assert!(handle.get("visible").await.expect("member read").is_some());
        let version_before = handle.ownership_info().await.version;

        state
            .named_groups
            .write()
            .await
            .get_mut(&group_key)
            .expect("group")
            .remove_member(&hex::encode(local.as_bytes()), None);
        assert!(handle
            .put(
                "late".to_string(),
                b"denied".to_vec(),
                "text/plain".to_string()
            )
            .await
            .is_err());
        assert_eq!(handle.ownership_info().await.version, version_before);
        let mut direct = x0x::kv::KvStoreDelta::new(version_before + 1);
        direct.added.insert(
            "direct".to_string(),
            (
                x0x::kv::KvEntry::new(
                    "direct".to_string(),
                    b"denied".to_vec(),
                    "text/plain".to_string(),
                ),
                (saorsa_gossip_types::PeerId::new([9; 32]), 1),
            ),
        );
        assert!(handle
            .apply_remote_delta(
                saorsa_gossip_types::PeerId::new([9; 32]),
                &direct,
                Some(local)
            )
            .await
            .is_err());
        assert_eq!(handle.ownership_info().await.version, version_before);

        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle.clone());
        let get_response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            get_kv_value(
                None,
                State(Arc::clone(&state)),
                Path((binding.topic.clone(), "visible".to_string())),
            ),
        )
        .await
        .expect("GET must not deadlock")
        .into_response();
        assert_eq!(get_response.status(), StatusCode::FORBIDDEN);

        state
            .kv_stores
            .write()
            .await
            .insert(binding.topic.clone(), handle);
        let keys_response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            list_kv_keys(None, State(Arc::clone(&state)), Path(binding.topic.clone())),
        )
        .await
        .expect("keys listing must not deadlock")
        .into_response();
        assert_eq!(keys_response.status(), StatusCode::FORBIDDEN);
        assert!(!state.kv_stores.read().await.contains_key(&binding.topic));
    }

    /// WHY (#849): REST clients learn about a SelfKeyed quota eviction
    /// only through the PUT response and the `/events` stream. ADR-0047
    /// admission is unchanged: the 65th lex-low key evicts the writer's
    /// lex-highest key, and a new lex-highest key is refused.
    #[tokio::test]
    async fn put_kv_value_reports_self_keyed_evictions() {
        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "issue-849-directory".to_string();
        let handle = state
            .agent
            .create_kv_store_persistent(
                "directory",
                &topic,
                x0x::kv::AccessPolicy::SelfKeyed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("create self_keyed store");
        state
            .kv_stores
            .write()
            .await
            .insert(topic.clone(), handle.clone());
        let me = hex::encode(state.agent.agent_id().as_bytes());
        let mut events = state.broadcast_tx.subscribe();

        let put = |suffix: String| {
            let state = Arc::clone(&state);
            let topic = topic.clone();
            let key = format!("{me}/{suffix}");
            async move {
                let response = put_kv_value(
                    None,
                    State(state),
                    Path((topic, key)),
                    Json(PutValueRequest {
                        value: BASE64.encode(b"v"),
                        content_type: None,
                    }),
                )
                .await
                .into_response();
                let status = response.status();
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .expect("body");
                let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
                (status, body)
            }
        };

        // Under quota: the field is present and empty.
        for i in 1..=64 {
            let (status, body) = put(format!("{i:03}")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["evicted_keys"], serde_json::json!([]), "{body}");
        }

        // The 65th, lex-lowest key evicts exactly the writer's lex-highest key.
        let (status, body) = put("000".to_string()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let evicted = format!("{me}/064");
        assert_eq!(body["evicted_keys"], serde_json::json!([evicted]), "{body}");
        let mut evictions = Vec::new();
        while let Ok(event) = events.try_recv() {
            if event.event_type == "kv:evicted" {
                evictions.push(event);
            }
        }
        assert_eq!(evictions.len(), 1, "exactly one eviction event");
        let event = &evictions[0];
        assert_eq!(event.data["store_id"], topic);
        assert_eq!(event.data["evicted_keys"], serde_json::json!([evicted]));
        assert_eq!(handle.keys().await.expect("keys").len(), 64);

        // A new lex-highest key is refused as not admitted and evicts nothing.
        let (status, body) = put("999".to_string()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert!(
            body["error"]
                .as_str()
                .is_some_and(|e| e.contains("NOT admitted")),
            "{body}"
        );
        while let Ok(event) = events.try_recv() {
            assert_ne!(
                event.event_type, "kv:evicted",
                "a refused put emits no eviction"
            );
        }
        assert_eq!(handle.keys().await.expect("keys").len(), 64);
    }

    /// #976 r4 (T1a): a PUT whose publish fails is 202 with
    /// published:false and the cause — never 503 — and the value is
    /// readable locally afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn put_kv_value_reports_202_with_published_false_on_publish_failure() {
        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "issue-976-put-202".to_string();
        let handle = state
            .agent
            .create_kv_store_persistent(
                "put202",
                &topic,
                x0x::kv::AccessPolicy::Signed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("create store");
        state
            .kv_stores
            .write()
            .await
            .insert(topic.clone(), handle.clone());
        let me = hex::encode(state.agent.agent_id().as_bytes());
        let key = format!("{me}/k");
        // Warm-up put publishes normally (200).
        let warm = put_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic.clone(), key.clone())),
            Json(PutValueRequest {
                value: BASE64.encode(b"warm"),
                content_type: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(warm.status(), StatusCode::OK);
        // Force the NEXT publish to fail; the put still succeeds locally.
        handle.sync_fail_next_publish_for_test().await;
        let key = format!("{me}/k2");
        let response = put_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic, key.clone())),
            Json(PutValueRequest {
                value: BASE64.encode(b"v"),
                content_type: None,
            }),
        )
        .await
        .into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["ok"], serde_json::json!(true), "{body}");
        assert_eq!(body["published"], serde_json::json!(false), "{body}");
        assert!(
            body["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "the cause is carried: {body}"
        );
        let kept = handle.get(&key).await.expect("read").expect("kept");
        assert_eq!(kept.value, b"v");
    }

    /// #976 r4 (T1b) + #2436: on the unpublished path the REST handler
    /// ATTEMPTS the DM side-channel fallback — direct_attempted counts the
    /// gossip-inbox-capable peers that have JOINED this store (not unrelated
    /// contacts). Encrypted stores never ship the plaintext delta over it, so
    /// an ENCRYPTED store reports direct_attempted == 0; a PLAINTEXT store
    /// with one joined, capable peer reports 1 (while an unrelated capable
    /// contact is excluded).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn put_kv_value_attempts_direct_fallback_on_publish_failure() {
        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "issue-976-direct".to_string();
        let handle = state
            .agent
            .create_kv_store_persistent(
                "direct",
                &topic,
                x0x::kv::AccessPolicy::Signed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("create store");
        state
            .kv_stores
            .write()
            .await
            .insert(topic.clone(), handle.clone());
        let me = state.agent.agent_id();
        let key = format!("{}/k", hex::encode(me.as_bytes()));
        // Seed one gossip-inbox-capable contact that joined this store, and one
        // unrelated contact that never joined.
        let joined = x0x::identity::AgentKeypair::generate().expect("kp");
        let unrelated = x0x::identity::AgentKeypair::generate().expect("kp2");
        {
            let mut contacts = state.contacts.write().await;
            for peer in [&joined, &unrelated] {
                contacts.add(x0x::contacts::Contact {
                    agent_id: peer.agent_id(),
                    trust_level: x0x::contacts::TrustLevel::Trusted,
                    label: None,
                    added_at: 0,
                    last_seen: None,
                    identity_type: x0x::contacts::IdentityType::Known,
                    machines: Vec::new(),
                    dm_capabilities: Some(crate::dm::DmCapabilities::v1_gossip_ready(vec![
                        0xAAu8;
                        32
                    ])),
                });
            }
        }
        handle.note_joined_peer_for_test(joined.agent_id());
        handle.sync_fail_next_publish_for_test().await;
        let response = put_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic.clone(), key)),
            Json(PutValueRequest {
                value: BASE64.encode(b"v"),
                content_type: None,
            }),
        )
        .await
        .into_response();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        // Only the joined peer is targeted; the unrelated contact is excluded.
        assert_eq!(body["direct_attempted"], serde_json::json!(1), "{body}");
        assert_eq!(body["published"], serde_json::json!(false), "{body}");
        assert_eq!(
            kv_store_delta_direct_recipients(&state, &handle).await,
            vec![hex::encode(joined.agent_id().as_bytes())]
        );
    }

    /// #2436: plain store direct delta DMs must NOT be sent to unrelated
    /// contacts that have not joined the store, even when those contacts are
    /// non-blocked and advertise gossip_inbox + kem_public_key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn plain_store_direct_delta_skips_unjoined_contacts_2436() {
        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "issue-2436-unjoined-contact".to_string();
        let handle = state
            .agent
            .create_kv_store_persistent(
                "plain",
                &topic,
                x0x::kv::AccessPolicy::Signed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("create store");
        state
            .kv_stores
            .write()
            .await
            .insert(topic.clone(), handle.clone());
        let me = state.agent.agent_id();
        let key = format!("{}/k", hex::encode(me.as_bytes()));

        // Seed an unrelated contact (non-blocked, gossip_inbox + KEM key)
        // that never joined this store.
        let unrelated = x0x::identity::AgentKeypair::generate().expect("kp");
        state.contacts.write().await.add(x0x::contacts::Contact {
            agent_id: unrelated.agent_id(),
            trust_level: x0x::contacts::TrustLevel::Trusted,
            label: None,
            added_at: 0,
            last_seen: None,
            identity_type: x0x::contacts::IdentityType::Known,
            machines: Vec::new(),
            dm_capabilities: Some(crate::dm::DmCapabilities::v1_gossip_ready(vec![0xAAu8; 32])),
        });

        handle.sync_fail_next_publish_for_test().await;
        let put_response = put_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic.clone(), key.clone())),
            Json(PutValueRequest {
                value: BASE64.encode(b"v"),
                content_type: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(put_response.status(), StatusCode::ACCEPTED);
        let put_bytes = axum::body::to_bytes(put_response.into_body(), usize::MAX)
            .await
            .expect("body");
        let put_body: serde_json::Value = serde_json::from_slice(&put_bytes).expect("json");
        assert_eq!(
            put_body["direct_attempted"],
            serde_json::json!(0),
            "unjoined contact must not receive plain store put direct delta: {put_body}"
        );

        handle.sync_fail_next_publish_for_test().await;
        let (del_status, Json(del_body)) = delete_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic, key)),
            Query(DeleteValueQuery { absent: None }),
        )
        .await;
        assert_eq!(del_status, StatusCode::ACCEPTED);
        assert_eq!(
            del_body["direct_attempted"],
            serde_json::json!(0),
            "unjoined contact must not receive plain store delete direct delta: {del_body}"
        );
    }

    /// #2436: blocked contacts, local: stores, and unrelated contacts must
    /// never receive plain-store direct delta DMs, even if a peer joined before
    /// being blocked or a joined peer exists on another store.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn plain_store_direct_delta_respects_block_local_and_store_isolation_2436() {
        let (state, _dir) = encrypted_store_test_state().await;
        let store_a = state
            .agent
            .create_kv_store_persistent(
                "store-a",
                "issue-2436-store-a",
                x0x::kv::AccessPolicy::Signed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("create store a");
        let store_b = state
            .agent
            .create_kv_store_persistent(
                "store-b",
                "issue-2436-store-b",
                x0x::kv::AccessPolicy::Signed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("create store b");
        let local_store = state
            .agent
            .create_kv_store_persistent(
                "local-only",
                "local:issue-2436-local",
                x0x::kv::AccessPolicy::Signed,
                &state.kv_store_state_dir,
            )
            .await
            .expect("create local store");
        {
            let mut stores = state.kv_stores.write().await;
            stores.insert("issue-2436-store-a".to_string(), store_a.clone());
            stores.insert("issue-2436-store-b".to_string(), store_b.clone());
            stores.insert("local:issue-2436-local".to_string(), local_store.clone());
        }

        let peer_a = x0x::identity::AgentKeypair::generate().expect("kp a");
        let peer_b = x0x::identity::AgentKeypair::generate().expect("kp b");
        let blocked = x0x::identity::AgentKeypair::generate().expect("kp blocked");
        {
            let mut contacts = state.contacts.write().await;
            for (kp, trust) in [
                (&peer_a, x0x::contacts::TrustLevel::Trusted),
                (&peer_b, x0x::contacts::TrustLevel::Trusted),
                (&blocked, x0x::contacts::TrustLevel::Blocked),
            ] {
                contacts.add(x0x::contacts::Contact {
                    agent_id: kp.agent_id(),
                    trust_level: trust,
                    label: None,
                    added_at: 0,
                    last_seen: None,
                    identity_type: x0x::contacts::IdentityType::Known,
                    machines: Vec::new(),
                    dm_capabilities: Some(crate::dm::DmCapabilities::v1_gossip_ready(vec![
                        0xBBu8;
                        32
                    ])),
                });
            }
        }

        store_a.note_joined_peer_for_test(peer_a.agent_id());
        store_a.note_joined_peer_for_test(blocked.agent_id());
        store_b.note_joined_peer_for_test(peer_b.agent_id());
        local_store.note_joined_peer_for_test(peer_a.agent_id());

        assert_eq!(
            kv_store_delta_direct_recipients(&state, &store_a).await,
            vec![hex::encode(peer_a.agent_id().as_bytes())],
            "only unblocked peers that joined store_a may be targeted"
        );
        assert_eq!(
            kv_store_delta_direct_recipients(&state, &store_b).await,
            vec![hex::encode(peer_b.agent_id().as_bytes())],
            "store_b must not inherit peers from store_a"
        );

        let me = hex::encode(state.agent.agent_id().as_bytes());
        local_store.sync_fail_next_publish_for_test().await;
        let local_resp = put_kv_value(
            None,
            State(Arc::clone(&state)),
            Path(("local:issue-2436-local".to_string(), format!("{me}/k"))),
            Json(PutValueRequest {
                value: BASE64.encode(b"v"),
                content_type: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(local_resp.status(), StatusCode::ACCEPTED);
        let local_bytes = axum::body::to_bytes(local_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let local_body: serde_json::Value = serde_json::from_slice(&local_bytes).expect("json");
        assert_eq!(
            local_body["direct_attempted"],
            serde_json::json!(0),
            "local: stores must never attempt direct delivery: {local_body}"
        );
    }

    // ─── #1508 Codex P1 #1: ADR 0110 §4 at the KV seal boundary ────────

    /// Seed a TreeKEM group with this node as an ordinary Member and a
    /// foreign Admin seat, and return the Admin's key. The Admin seat is
    /// roster-only: the §4 cover reads the roster, not the tree.
    async fn seed_treekem_group_with_foreign_admin(
        state: &AppState,
        group_key: &str,
    ) -> x0x::identity::AgentKeypair {
        seed_treekem_group(state, group_key).await;
        let admin = x0x::identity::AgentKeypair::generate().expect("admin key");
        let local_hex = hex::encode(state.agent.agent_id().as_bytes());
        let mut groups = state.named_groups.write().await;
        let info = groups.get_mut(group_key).expect("seeded group");
        info.members_v2
            .get_mut(&local_hex)
            .expect("local seat")
            .role = x0x::groups::GroupRole::Member;
        let admin_hex = hex::encode(admin.agent_id().as_bytes());
        info.members_v2.insert(
            admin_hex.clone(),
            x0x::groups::GroupMember::new_admin(admin_hex, None, 0),
        );
        info.recompute_state_hash();
        admin
    }

    /// Insert a verified self-revocation of `subject`.
    async fn revoke_agent(state: &AppState, subject: &x0x::identity::AgentKeypair) {
        let record = x0x::revocation::RevocationRecord::sign(
            x0x::revocation::RevokedSubject::Agent(subject.agent_id()),
            subject.public_key(),
            subject.secret_key(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_secs(),
            Some("test".to_string()),
        )
        .expect("sign revocation");
        let revocation_set = state.agent.revocation_set();
        assert!(revocation_set
            .write()
            .await
            .verify_and_insert(record, None)
            .expect("self-revocation verifies"));
    }

    async fn seal_once(
        state: &Arc<AppState>,
        group_key: &str,
    ) -> x0x::kv::Result<x0x::kv::TreeKemKvStoreRecordV1> {
        use x0x::kv::TreeKemKvProtector;
        let info = state.named_groups.read().await[group_key].clone();
        let protector = treekem_store_protector(state, group_key, &info);
        let signing = x0x::kv::AuthorSigning::from_keypair(state.agent.identity().agent_keypair())
            .expect("signing");
        protector
            .seal_record(
                &signing,
                x0x::kv::KvMutationKind::Delta,
                &x0x::kv::KvStoreId::new([7; 32]),
                b"value",
                false,
            )
            .await
    }

    async fn ratchet_snapshot(state: &AppState, group_key: &str) -> Vec<u8> {
        let live = state.treekem_groups.read().await[group_key].clone();
        let guard = live.lock().await;
        guard.to_snapshot_bytes().expect("snapshot")
    }

    /// ADR 0110 §4 (D75): the only admin seat is revoked. An active member
    /// must not publish a KV record under the epoch the revoked admin can
    /// still decrypt. Red on f634bed: `seal_record` sealed and the ratchet
    /// moved.
    #[tokio::test]
    async fn treekem_kv_seal_is_withheld_while_every_admin_seat_is_revoked() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "e7".repeat(16);
        let admin = seed_treekem_group_with_foreign_admin(&state, &group_key).await;
        revoke_agent(&state, &admin).await;
        let before = ratchet_snapshot(&state, &group_key).await;

        let refused = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            seal_once(&state, &group_key),
        )
        .await
        .expect("the boundary check must not stall the seal");
        let error = refused.expect_err("no ciphertext while no eligible admin remains");
        assert!(
            matches!(&error, x0x::kv::KvError::SecureRecord(reason) if reason.starts_with("no_eligible_admin")),
            "typed refusal, got {error}"
        );
        assert_eq!(
            before,
            ratchet_snapshot(&state, &group_key).await,
            "a refused seal must not advance the send ratchet"
        );
    }

    /// No false refusal: the same group, with the admin NOT revoked,
    /// seals; and a revoked non-admin seat does not refuse either.
    #[tokio::test]
    async fn treekem_kv_seal_proceeds_while_an_admin_seat_is_unrevoked() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_key = "e8".repeat(16);
        let _admin = seed_treekem_group_with_foreign_admin(&state, &group_key).await;
        let other = x0x::identity::AgentKeypair::generate().expect("member key");
        {
            let mut groups = state.named_groups.write().await;
            let info = groups.get_mut(&group_key).expect("seeded group");
            let other_hex = hex::encode(other.agent_id().as_bytes());
            info.members_v2.insert(
                other_hex.clone(),
                x0x::groups::GroupMember::new_member(other_hex, None, None, 0),
            );
            info.recompute_state_hash();
        }
        revoke_agent(&state, &other).await;
        let record = seal_once(&state, &group_key)
            .await
            .expect("a group with an eligible admin seals");
        assert_eq!(record.version, 1);

        // A normal group (the local owner, no revocation) seals too.
        let (plain_state, _plain_dir) = encrypted_store_test_state().await;
        let plain_key = "e9".repeat(16);
        seed_treekem_group(&plain_state, &plain_key).await;
        seal_once(&plain_state, &plain_key)
            .await
            .expect("an ordinary group seals");
    }

    /// #1508 round 2: ADR 0110 §4 on the GSS KV plane. The GSS seal is
    /// synchronous, so the daemon's refresh hook, which runs before every
    /// seal, sets the context's hold from the async boundary check. Red on
    /// b4adc95: the seal after the revocation succeeded.
    #[tokio::test]
    async fn gss_kv_seal_is_withheld_while_every_admin_seat_is_revoked() {
        let (state, _dir) = encrypted_store_test_state().await;
        let admin = x0x::identity::AgentKeypair::generate().expect("admin key");
        let group_key = "ea".repeat(16);
        let mut info = GroupInfo::new(
            "gss".to_string(),
            String::new(),
            admin.agent_id(),
            group_key.clone(),
        );
        info.migrate_from_v1();
        let _ = info.rotate_shared_secret();
        info.add_member(
            hex::encode(state.agent.agent_id().as_bytes()),
            x0x::groups::GroupRole::Member,
            Some(hex::encode(admin.agent_id().as_bytes())),
            None,
        );
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info.clone());
        let ctx = Arc::new(x0x::groups::GssKvSecureContext::from_group(&info).expect("ctx"));
        let hook = gss_kv_refresh(
            &state,
            Arc::clone(&ctx),
            group_key.clone(),
            format!("group/{group_key}/gss"),
            admin.agent_id(),
        );
        let signing = x0x::kv::AuthorSigning::from_keypair(state.agent.identity().agent_keypair())
            .expect("signing");
        let store_id = x0x::kv::KvStoreId::new([9; 32]);

        hook().await;
        ctx.seal_authorized(&signing, x0x::kv::KvMutationKind::Delta, &store_id, b"v")
            .expect("no false refusal while the admin seat is unrevoked");

        revoke_agent(&state, &admin).await;
        hook().await;
        let error = ctx
            .seal_authorized(&signing, x0x::kv::KvMutationKind::Delta, &store_id, b"v")
            .expect_err("no GSS ciphertext while no eligible admin remains");
        assert!(
            matches!(&error, x0x::kv::KvError::SecureRecord(reason) if reason.starts_with("no_eligible_admin")),
            "typed refusal, got {error}"
        );
        assert!(
            ctx.is_active_member(&state.agent.agent_id()),
            "the hold does not invalidate the context: opens keep working"
        );
    }

    /// #1573 (#1508 rc12): a verified GSS removal waits for this
    /// survivor's share, so the removed member still holds the secret. The
    /// refresh hook holds every KV seal with the pending-removal reason;
    /// once the share installs (the epoch moves up) the seal works again.
    /// Before the fix the seal succeeded under the old secret.
    #[tokio::test]
    async fn gss_kv_seal_is_withheld_while_a_removal_waits_for_its_share() {
        let (state, _dir) = encrypted_store_test_state().await;
        let admin = x0x::identity::AgentKeypair::generate().expect("admin key");
        let group_key = "eb".repeat(16);
        let mut info = GroupInfo::new(
            "gss".to_string(),
            String::new(),
            admin.agent_id(),
            group_key.clone(),
        );
        info.migrate_from_v1();
        let _ = info.rotate_shared_secret();
        info.add_member(
            hex::encode(state.agent.agent_id().as_bytes()),
            x0x::groups::GroupRole::Member,
            Some(hex::encode(admin.agent_id().as_bytes())),
            None,
        );
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), info.clone());
        let ctx = Arc::new(x0x::groups::GssKvSecureContext::from_group(&info).expect("ctx"));
        let hook = gss_kv_refresh(
            &state,
            Arc::clone(&ctx),
            group_key.clone(),
            format!("group/{group_key}/gss"),
            admin.agent_id(),
        );
        let signing = x0x::kv::AuthorSigning::from_keypair(state.agent.identity().agent_keypair())
            .expect("signing");
        let store_id = x0x::kv::KvStoreId::new([9; 32]);

        super::super::named_groups::park_pending_gss_removal_for_test(&state, &group_key, &info);
        hook().await;
        let error = ctx
            .seal_authorized(&signing, x0x::kv::KvMutationKind::Delta, &store_id, b"v")
            .expect_err("no GSS ciphertext while a removal waits for its share");
        assert!(
            matches!(&error, x0x::kv::KvError::SecureRecord(reason)
                if reason == super::super::named_groups::GroupCiphertextHold::PendingGssRemoval.reason()),
            "typed refusal, got {error}"
        );

        // The share installs: the local epoch reaches the removal's.
        let mut keyed = info.clone();
        let _ = keyed.rotate_shared_secret();
        state
            .named_groups
            .write()
            .await
            .insert(group_key.clone(), keyed);
        hook().await;
        ctx.seal_authorized(&signing, x0x::kv::KvMutationKind::Delta, &store_id, b"v")
            .expect("the installed share ends the hold");
    }

    #[test]
    fn k3_clamp_store_join_wait_ms_bounds_to_max() {
        assert_eq!(clamp_store_join_wait_ms(0), 0);
        assert_eq!(clamp_store_join_wait_ms(5_000), 5_000);
        assert_eq!(
            clamp_store_join_wait_ms(MAX_STORE_JOIN_WAIT_MS),
            MAX_STORE_JOIN_WAIT_MS
        );
        assert_eq!(
            clamp_store_join_wait_ms(MAX_STORE_JOIN_WAIT_MS + 1),
            MAX_STORE_JOIN_WAIT_MS
        );
        assert_eq!(clamp_store_join_wait_ms(u64::MAX), MAX_STORE_JOIN_WAIT_MS);
    }

    #[tokio::test]
    async fn k3_join_without_wait_returns_immediately_unchanged() {
        let (state, _dir) = encrypted_store_test_state().await;
        let owner = x0x::identity::AgentKeypair::generate().expect("owner key");
        let owner_hex = hex::encode(owner.agent_id().as_bytes());

        let resp = join_kv_store(
            State(Arc::clone(&state)),
            Path("k3-no-wait".to_string()),
            Query(JoinStoreQuery::default()),
            Some(Json(JoinStoreRequest {
                expected_owner: Some(owner_hex),
                policy: None,
                wait_ms: None,
            })),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("parse json");
        assert_eq!(json["ok"], true);
        assert_eq!(json["id"], "k3-no-wait");
        assert!(json.get("synced").is_none());
        assert!(json.get("timed_out").is_none());
        assert!(json.get("wait_ms").is_none());
        assert!(json.get("waited_ms").is_none());
    }

    #[tokio::test]
    async fn k3_join_with_wait_times_out_when_no_state_arrives() {
        let (state, _dir) = encrypted_store_test_state().await;
        let owner = x0x::identity::AgentKeypair::generate().expect("owner key");
        let owner_hex = hex::encode(owner.agent_id().as_bytes());

        let resp = join_kv_store(
            State(Arc::clone(&state)),
            Path("k3-timeout-body".to_string()),
            Query(JoinStoreQuery::default()),
            Some(Json(JoinStoreRequest {
                expected_owner: Some(owner_hex),
                policy: None,
                wait_ms: Some(120),
            })),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let json: serde_json::Value = serde_json::from_slice(&body_bytes).expect("parse json");
        assert_eq!(json["ok"], true);
        assert_eq!(json["synced"], false);
        assert_eq!(json["timed_out"], true);
        assert_eq!(json["wait_ms"], 120);
        assert!(json["waited_ms"].as_u64().unwrap_or(0) >= 80);

        let resp_sk = join_kv_store(
            State(Arc::clone(&state)),
            Path("k3-timeout-query".to_string()),
            Query(JoinStoreQuery { wait_ms: Some(100) }),
            Some(Json(JoinStoreRequest {
                expected_owner: None,
                policy: Some("self_keyed".to_string()),
                wait_ms: None,
            })),
        )
        .await
        .into_response();
        assert_eq!(resp_sk.status(), StatusCode::OK);
        let sk_bytes = axum::body::to_bytes(resp_sk.into_body(), usize::MAX)
            .await
            .expect("read sk body");
        let sk_json: serde_json::Value = serde_json::from_slice(&sk_bytes).expect("parse sk json");
        assert_eq!(sk_json["ok"], true);
        assert_eq!(sk_json["synced"], false);
        assert_eq!(sk_json["timed_out"], true);
        assert_eq!(sk_json["wait_ms"], 100);
    }

    async fn wait_for_kv_store_registered(state: &AppState, topic: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !state.kv_stores.read().await.contains_key(topic) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("store handle was not registered in time");
    }

    #[tokio::test]
    async fn k3_join_with_wait_returns_synced_true_and_clamps_wait_above_max() {
        let (state, _dir) = encrypted_store_test_state().await;
        let owner = x0x::identity::AgentKeypair::generate().expect("owner key");
        let owner_id = owner.agent_id();
        let owner_hex = hex::encode(owner_id.as_bytes());
        let topic = "k3-synced-topic".to_string();

        let store_id = x0x::kv::KvStoreId::for_topic_owner(&topic, &owner_id);
        let owner_peer = saorsa_gossip_types::PeerId::new([7u8; 32]);
        let mut owner_store = x0x::kv::KvStore::new(
            store_id,
            topic.clone(),
            owner_id,
            x0x::kv::AccessPolicy::Signed,
        )
        .expect("owner store");
        owner_store
            .put(
                "greeting".to_string(),
                b"hello".to_vec(),
                "text/plain".to_string(),
                owner_peer,
            )
            .expect("owner put");
        let delta = owner_store.full_delta().expect("full delta");

        let join_state = Arc::clone(&state);
        let join_topic = topic.clone();
        let join_task = tokio::spawn(async move {
            let resp = join_kv_store(
                State(join_state),
                Path(join_topic),
                Query(JoinStoreQuery::default()),
                Some(Json(JoinStoreRequest {
                    expected_owner: Some(owner_hex),
                    policy: None,
                    wait_ms: Some(90_000),
                })),
            )
            .await
            .into_response();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse json");
            (status, json)
        });

        wait_for_kv_store_registered(&state, &topic).await;

        apply_direct_kv_store_delta(
            &state,
            owner_id,
            KvStoreDirectDelta {
                store_id: topic.clone(),
                peer_id: owner_peer,
                delta,
            },
        )
        .await;

        let (status, json) = tokio::time::timeout(Duration::from_secs(5), join_task)
            .await
            .expect("join wait must return promptly after state arrives")
            .expect("join task");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["ok"], true);
        assert_eq!(json["synced"], true);
        assert_eq!(json["timed_out"], false);
        assert_eq!(json["wait_ms"], MAX_STORE_JOIN_WAIT_MS);
        assert!(json["waited_ms"].as_u64().unwrap_or(u64::MAX) < 5_000);

        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("joined handle");
        let entry = handle
            .get("greeting")
            .await
            .expect("get key")
            .expect("synced key present");
        assert_eq!(entry.value, b"hello");
    }

    #[tokio::test]
    async fn k3_join_body_wait_ms_takes_precedence_over_query_wait_ms() {
        let (state, _dir) = encrypted_store_test_state().await;
        let owner = x0x::identity::AgentKeypair::generate().expect("owner key");
        let owner_hex = hex::encode(owner.agent_id().as_bytes());

        let resp = join_kv_store(
            State(Arc::clone(&state)),
            Path("k3-body-over-query".to_string()),
            Query(JoinStoreQuery {
                wait_ms: Some(15_000),
            }),
            Some(Json(JoinStoreRequest {
                expected_owner: Some(owner_hex),
                policy: None,
                wait_ms: Some(80),
            })),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse json");
        assert_eq!(json["ok"], true);
        assert_eq!(json["synced"], false);
        assert_eq!(json["timed_out"], true);
        assert_eq!(json["wait_ms"], 80);
        assert!(json["waited_ms"].as_u64().unwrap_or(u64::MAX) < 5_000);
    }

    #[tokio::test]
    async fn k3_join_self_keyed_rejected_direct_delta_does_not_mark_synced() {
        let (state, _dir) = encrypted_store_test_state().await;
        let sender = x0x::identity::AgentKeypair::generate().expect("sender key");
        let other = x0x::identity::AgentKeypair::generate().expect("other key");
        let topic = "k3-self-keyed-rejected-delta".to_string();

        let foreign_key = format!("{}/profile", hex::encode(other.agent_id().as_bytes()));
        let mut foreign_delta = x0x::kv::KvStoreDelta::new(1);
        foreign_delta.added.insert(
            foreign_key.clone(),
            (
                x0x::kv::KvEntry::new(foreign_key, b"forged".to_vec(), "text/plain".to_string()),
                (saorsa_gossip_types::PeerId::new([9u8; 32]), 1),
            ),
        );

        let join_state = Arc::clone(&state);
        let join_topic = topic.clone();
        let join_task = tokio::spawn(async move {
            let resp = join_kv_store(
                State(join_state),
                Path(join_topic),
                Query(JoinStoreQuery::default()),
                Some(Json(JoinStoreRequest {
                    expected_owner: None,
                    policy: Some("self_keyed".to_string()),
                    wait_ms: Some(400),
                })),
            )
            .await
            .into_response();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            serde_json::from_slice::<serde_json::Value>(&bytes).expect("parse json")
        });

        wait_for_kv_store_registered(&state, &topic).await;

        apply_direct_kv_store_delta(
            &state,
            sender.agent_id(),
            KvStoreDirectDelta {
                store_id: topic.clone(),
                peer_id: saorsa_gossip_types::PeerId::new([9u8; 32]),
                delta: foreign_delta,
            },
        )
        .await;

        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("joined handle");
        assert!(
            !handle.wait_for_initial_sync(Duration::ZERO).await,
            "rejected direct delta must leave initial_sync false"
        );
        assert!(
            !join_task.is_finished(),
            "join wait must still be pending after rejected delta"
        );

        let json = tokio::time::timeout(Duration::from_secs(5), join_task)
            .await
            .expect("join task timeout")
            .expect("join task");
        assert_eq!(json["ok"], true);
        assert_eq!(json["synced"], false);
        assert_eq!(json["timed_out"], true);
    }

    #[tokio::test]
    async fn k3_join_self_keyed_foreign_only_full_delta_merges_name_without_syncing() {
        let (state, _dir) = encrypted_store_test_state().await;
        let holder = x0x::identity::AgentKeypair::generate().expect("holder key");
        let other = x0x::identity::AgentKeypair::generate().expect("other key");
        let topic = "k3-self-keyed-foreign-full-delta".to_string();

        let foreign_key = format!("{}/profile", hex::encode(other.agent_id().as_bytes()));
        let mut holder_store = x0x::kv::KvStore::new_self_keyed(
            x0x::kv::KvStoreId::for_self_keyed_topic(&topic),
            String::new(),
        );
        holder_store.update_name(
            "relayed-directory".to_string(),
            saorsa_gossip_types::PeerId::new([9u8; 32]),
        );
        holder_store
            .put(
                foreign_key,
                b"other-val".to_vec(),
                "text/plain".to_string(),
                saorsa_gossip_types::PeerId::new([8u8; 32]),
            )
            .expect("holder stores foreign key");
        let foreign_full = holder_store.full_delta().expect("holder full delta");
        assert!(foreign_full.name_update.is_some());

        let join_state = Arc::clone(&state);
        let join_topic = topic.clone();
        let join_task = tokio::spawn(async move {
            let resp = join_kv_store(
                State(join_state),
                Path(join_topic),
                Query(JoinStoreQuery::default()),
                Some(Json(JoinStoreRequest {
                    expected_owner: None,
                    policy: Some("self_keyed".to_string()),
                    wait_ms: Some(400),
                })),
            )
            .await
            .into_response();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            serde_json::from_slice::<serde_json::Value>(&bytes).expect("parse json")
        });

        wait_for_kv_store_registered(&state, &topic).await;

        apply_direct_kv_store_delta(
            &state,
            holder.agent_id(),
            KvStoreDirectDelta {
                store_id: topic.clone(),
                peer_id: saorsa_gossip_types::PeerId::new([9u8; 32]),
                delta: foreign_full,
            },
        )
        .await;

        let handle = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .cloned()
            .expect("joined handle");
        assert_eq!(handle.name().await.expect("name"), "relayed-directory");
        assert!(handle.keys().await.expect("keys").is_empty());
        assert!(
            !handle.wait_for_initial_sync(Duration::ZERO).await,
            "metadata-only direct delta must leave initial_sync false"
        );
        assert!(
            !join_task.is_finished(),
            "join wait must still be pending after metadata-only delta"
        );

        let json = tokio::time::timeout(Duration::from_secs(5), join_task)
            .await
            .expect("join task timeout")
            .expect("join task");
        assert_eq!(json["ok"], true);
        assert_eq!(json["synced"], false);
        assert_eq!(json["timed_out"], true);
    }

    #[tokio::test]
    async fn delete_kv_store_removes_state_files_and_unsubscribes() {
        use axum::response::IntoResponse;

        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "m6-delete-proof-store";
        let state_sync_topic = format!("{topic}/state-sync");
        let main_tid = saorsa_gossip_types::TopicId::from_entity(topic.as_bytes());
        let side_tid = saorsa_gossip_types::TopicId::from_entity(state_sync_topic.as_bytes());
        let pubsub = state.agent.pubsub_for_test().expect("pubsub");

        let resp = create_kv_store(
            State(Arc::clone(&state)),
            Json(CreateStoreRequest {
                name: "m6-store".to_string(),
                topic: topic.to_string(),
                policy: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let (put_status, _) = put_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic.to_string(), "k1".to_string())),
            Json(PutValueRequest {
                value: BASE64.encode(b"hello"),
                content_type: Some("text/plain".to_string()),
            }),
        )
        .await;
        assert!(
            put_status == StatusCode::OK || put_status == StatusCode::ACCEPTED,
            "put should succeed, got {put_status}"
        );

        let store_id = state
            .kv_stores
            .read()
            .await
            .get(topic)
            .expect("live store handle")
            .store_id()
            .await;
        let snapshot_path = x0x::kv_snapshot_path(&state.kv_store_state_dir, &store_id);
        assert!(
            snapshot_path.exists(),
            "snapshot file must exist before delete"
        );
        assert!(pubsub.is_topic_subscribed(topic).await);
        assert!(pubsub.is_topic_subscribed(&state_sync_topic).await);
        let topics_before = pubsub.plumtree_topic_ids().await;
        assert!(topics_before.contains(&main_tid));
        assert!(topics_before.contains(&side_tid));

        let rider = ActorContext::Rider {
            sub_agent_id: "aa".repeat(32),
            token_id: 1,
            token_hash: "bb".repeat(32),
            groups: vec![],
            scopes: vec!["scratch:read_write".to_string()],
            stores: vec![],
        };
        let (rider_status, _) = delete_kv_store(
            Some(Extension(rider)),
            State(Arc::clone(&state)),
            Path(topic.to_string()),
        )
        .await;
        assert_eq!(rider_status, StatusCode::FORBIDDEN);
        assert!(state.kv_stores.read().await.contains_key(topic));

        let mut sse_rx = state.broadcast_tx.subscribe();
        let (del_status, Json(del_body)) = delete_kv_store(
            Some(Extension(ActorContext::Owner { durable: true })),
            State(Arc::clone(&state)),
            Path(topic.to_string()),
        )
        .await;
        assert_eq!(del_status, StatusCode::OK);
        assert_eq!(del_body["ok"], true);
        assert_eq!(del_body["id"], topic);

        let (keys_status, _) =
            list_kv_keys(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(keys_status, StatusCode::NOT_FOUND);
        let (get_status, _) = get_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic.to_string(), "k1".to_string())),
        )
        .await;
        assert_eq!(get_status, StatusCode::NOT_FOUND);

        let list_resp = list_kv_stores(State(Arc::clone(&state)))
            .await
            .into_response();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_bytes = axum::body::to_bytes(list_resp.into_body(), usize::MAX)
            .await
            .expect("body");
        let list_json: serde_json::Value = serde_json::from_slice(&list_bytes).expect("json");
        assert!(
            list_json["stores"]
                .as_array()
                .expect("stores array")
                .iter()
                .all(|s| s["id"] != topic),
            "deleted store must be absent from GET /stores"
        );

        assert!(!pubsub.is_topic_subscribed(topic).await);
        assert!(!pubsub.is_topic_subscribed(&state_sync_topic).await);
        let topics_after = pubsub.plumtree_topic_ids().await;
        assert!(!topics_after.contains(&main_tid));
        assert!(!topics_after.contains(&side_tid));

        assert!(!snapshot_path.exists(), "snapshot file must be removed");
        let manifest = crdt_subscriptions::read_manifest(&state.crdt_subscriptions_path).await;
        assert!(
            !manifest
                .entries
                .iter()
                .any(|e| e.kind == crdt_subscriptions::KIND_KV_STORE && e.id == topic),
            "subscription manifest entry must be removed"
        );

        let mut saw_deleted_event = false;
        while let Ok(ev) = sse_rx.try_recv() {
            if ev.event_type == "kv:deleted" && ev.data["store_id"] == topic {
                saw_deleted_event = true;
                break;
            }
        }
        assert!(saw_deleted_event, "expected kv:deleted SSE event");

        let (again_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(again_status, StatusCode::NOT_FOUND);
        let (missing_status, _) = delete_kv_store(
            None,
            State(Arc::clone(&state)),
            Path("does-not-exist".to_string()),
        )
        .await;
        assert_eq!(missing_status, StatusCode::NOT_FOUND);

        let recreate_resp = create_kv_store(
            State(Arc::clone(&state)),
            Json(CreateStoreRequest {
                name: "m6-store-fresh".to_string(),
                topic: topic.to_string(),
                policy: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(recreate_resp.status(), StatusCode::CREATED);
        let (fresh_keys_status, Json(fresh_keys)) =
            list_kv_keys(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(fresh_keys_status, StatusCode::OK);
        assert!(fresh_keys["keys"].as_array().expect("keys").is_empty());

        let _extra_sub = pubsub.subscribe(topic.to_string()).await;
        let (del2_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(del2_status, StatusCode::OK);
        assert!(
            pubsub.is_topic_subscribed(topic).await,
            "unrelated subscriber on the same topic must stay subscribed"
        );
        assert!(!pubsub.is_topic_subscribed(&state_sync_topic).await);
    }

    #[tokio::test]
    async fn delete_kv_store_revokes_in_flight_cloned_handle_persistence() {
        use axum::response::IntoResponse;

        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "m6-delete-in-flight-store";

        let resp = create_kv_store(
            State(Arc::clone(&state)),
            Json(CreateStoreRequest {
                name: "m6-in-flight".to_string(),
                topic: topic.to_string(),
                policy: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let cloned_handle = state
            .kv_stores
            .read()
            .await
            .get(topic)
            .expect("live store handle")
            .clone();
        let store_id = cloned_handle.store_id().await;
        let snapshot_path = x0x::kv_snapshot_path(&state.kv_store_state_dir, &store_id);
        let pre_put = cloned_handle
            .put_with_outcome(
                "k1".to_string(),
                b"before".to_vec(),
                "text/plain".to_string(),
            )
            .await
            .expect("pre-delete put");
        assert!(snapshot_path.exists());

        let (del_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(del_status, StatusCode::OK);
        assert!(!snapshot_path.exists());

        let late_put = cloned_handle
            .put_with_outcome(
                "late-key".to_string(),
                b"late".to_vec(),
                "text/plain".to_string(),
            )
            .await;
        assert!(
            late_put.is_err(),
            "late write through cloned handle must fail"
        );
        assert!(
            !snapshot_path.exists(),
            "late local write must not recreate deleted snapshot"
        );

        let _ = cloned_handle
            .apply_remote_delta(
                cloned_handle.peer_id(),
                &pre_put.delta,
                Some(state.agent.agent_id()),
            )
            .await;
        assert!(
            !snapshot_path.exists(),
            "late remote delta must not recreate deleted snapshot"
        );

        let recreate_resp = create_kv_store(
            State(Arc::clone(&state)),
            Json(CreateStoreRequest {
                name: "m6-in-flight-recreated".to_string(),
                topic: topic.to_string(),
                policy: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(recreate_resp.status(), StatusCode::CREATED);
        let (keys_status, Json(keys_body)) =
            list_kv_keys(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(keys_status, StatusCode::OK);
        assert!(keys_body["keys"].as_array().expect("keys").is_empty());
    }

    #[tokio::test]
    async fn delete_kv_store_returns_error_on_snapshot_removal_failure_and_is_retryable() {
        use axum::response::IntoResponse;

        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "m6-delete-retry-store";

        let resp = create_kv_store(
            State(Arc::clone(&state)),
            Json(CreateStoreRequest {
                name: "m6-retry".to_string(),
                topic: topic.to_string(),
                policy: None,
            }),
        )
        .await
        .into_response();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let store_id = state
            .kv_stores
            .read()
            .await
            .get(topic)
            .expect("live store handle")
            .store_id()
            .await;
        let snapshot_path = x0x::kv_snapshot_path(&state.kv_store_state_dir, &store_id);
        let _ = tokio::fs::remove_file(&snapshot_path).await;
        tokio::fs::create_dir_all(snapshot_path.join("blocker"))
            .await
            .expect("dir blocker");

        let mut sse_rx = state.broadcast_tx.subscribe();
        let (fail_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(fail_status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(state.kv_stores.read().await.contains_key(topic));
        let manifest_after_fail =
            crdt_subscriptions::read_manifest(&state.crdt_subscriptions_path).await;
        assert!(manifest_after_fail
            .entries
            .iter()
            .any(|e| e.kind == crdt_subscriptions::KIND_KV_STORE && e.id == topic));
        while let Ok(ev) = sse_rx.try_recv() {
            assert_ne!(ev.event_type, "kv:deleted");
        }

        tokio::fs::remove_dir_all(&snapshot_path)
            .await
            .expect("clear dir blocker");
        tokio::fs::write(&snapshot_path, b"stale")
            .await
            .expect("restore regular file");

        let (retry_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(retry_status, StatusCode::OK);
        assert!(!snapshot_path.exists());
        assert!(!state.kv_stores.read().await.contains_key(topic));
        let manifest_after_retry =
            crdt_subscriptions::read_manifest(&state.crdt_subscriptions_path).await;
        assert!(!manifest_after_retry
            .entries
            .iter()
            .any(|e| e.kind == crdt_subscriptions::KIND_KV_STORE && e.id == topic));
        let mut saw_deleted_event = false;
        while let Ok(ev) = sse_rx.try_recv() {
            if ev.event_type == "kv:deleted" && ev.data["store_id"] == topic {
                saw_deleted_event = true;
                break;
            }
        }
        assert!(saw_deleted_event, "expected kv:deleted SSE event on retry");
    }

    #[tokio::test]
    async fn delete_kv_store_cleans_up_failed_to_load_manifest_entry() {
        let (state, _dir) = encrypted_store_test_state().await;
        let topic = "m6-delete-corrupt-store";
        let store_id = x0x::kv::KvStoreId::for_topic_owner(topic, &state.agent.agent_id());
        let snapshot_path = x0x::kv_snapshot_path(&state.kv_store_state_dir, &store_id);
        tokio::fs::create_dir_all(&state.kv_store_state_dir)
            .await
            .expect("state dir");
        tokio::fs::write(&snapshot_path, b"corrupt-snapshot")
            .await
            .expect("write corrupt snapshot");
        crdt_subscriptions::record(
            &state,
            crdt_subscriptions::CrdtSubscriptionEntry {
                kind: crdt_subscriptions::KIND_KV_STORE.to_string(),
                id: topic.to_string(),
                name: "corrupt".to_string(),
                topic: topic.to_string(),
                role: crdt_subscriptions::ROLE_CREATED.to_string(),
                extra: serde_json::Map::new(),
            },
        )
        .await
        .expect("record manifest");
        assert!(!state.kv_stores.read().await.contains_key(topic));

        let (del_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(del_status, StatusCode::OK);
        assert!(!snapshot_path.exists());
        let manifest = crdt_subscriptions::read_manifest(&state.crdt_subscriptions_path).await;
        assert!(!manifest
            .entries
            .iter()
            .any(|e| e.kind == crdt_subscriptions::KIND_KV_STORE && e.id == topic));

        let (again_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.to_string())).await;
        assert_eq!(again_status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn delete_group_kv_store_removes_state_files_and_unsubscribes() {
        let (state, _dir) = encrypted_store_test_state().await;
        let treekem_key = "56".repeat(16);
        seed_treekem_group(&state, &treekem_key).await;

        let (code, Json(created)) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(treekem_key.clone()),
            Extension(ActorContext::Owner { durable: true }),
            Json(CreateGroupStoreRequest {
                name: "notes".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{created:?}");
        let topic = created["id"].as_str().expect("group store id").to_string();
        let state_sync_topic = format!("{topic}/state-sync");
        let pubsub = state.agent.pubsub_for_test().expect("pubsub");

        let (put_status, _) = put_kv_value(
            None,
            State(Arc::clone(&state)),
            Path((topic.clone(), "k1".to_string())),
            Json(PutValueRequest {
                value: BASE64.encode(b"secret"),
                content_type: Some("text/plain".to_string()),
            }),
        )
        .await;
        assert!(put_status == StatusCode::OK || put_status == StatusCode::ACCEPTED);

        let store_id = state
            .kv_stores
            .read()
            .await
            .get(&topic)
            .expect("live group store")
            .store_id()
            .await;
        let snapshot_path = x0x::kv_snapshot_path(&state.kv_store_state_dir, &store_id);
        assert!(snapshot_path.exists());
        assert!(pubsub.is_topic_subscribed(&topic).await);
        assert!(pubsub.is_topic_subscribed(&state_sync_topic).await);

        let (del_status, _) =
            delete_kv_store(None, State(Arc::clone(&state)), Path(topic.clone())).await;
        assert_eq!(del_status, StatusCode::OK);
        assert!(!snapshot_path.exists());
        assert!(!pubsub.is_topic_subscribed(&topic).await);
        assert!(!pubsub.is_topic_subscribed(&state_sync_topic).await);
        let manifest = crdt_subscriptions::read_manifest(&state.crdt_subscriptions_path).await;
        assert!(!manifest
            .entries
            .iter()
            .any(|e| e.kind == crdt_subscriptions::KIND_KV_STORE && e.id == topic));
        let (keys_status, _) = list_kv_keys(None, State(Arc::clone(&state)), Path(topic)).await;
        assert_eq!(keys_status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn import_legacy_page_store_serializes_with_kv_store_reservation() {
        let (state, _dir) = encrypted_store_test_state().await;
        let group_id = "92".repeat(16);
        seed_public_migration_group(&state, &group_id).await;
        let (source_id, _source_handle) = seed_legacy_page_source(&state, &group_id, "wiki").await;

        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((group_id.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();

        let (dest_store_id, dest_topic) =
            x0x::kv::encrypted::group_store_identity(&group_id, "wiki");
        let dest_snapshot = x0x::kv_snapshot_path(&state.kv_store_state_dir, &dest_store_id);
        assert!(!dest_snapshot.exists());

        let store_lock = crdt_subscriptions::handle_reservation(
            &state,
            crdt_subscriptions::KIND_KV_STORE,
            &dest_topic,
        )
        .await;
        let held = store_lock.lock().await;

        let mut import_task = tokio::spawn({
            let state = Arc::clone(&state);
            let group_id = group_id.clone();
            async move {
                import_legacy_page_store(
                    State(state),
                    Path((group_id, "wiki".to_string(), source_id)),
                    Extension(owner_actor()),
                    Json(ImportLegacyStoreRequest {
                        source_digest: digest,
                        idempotency_key: "serialize-with-delete".to_string(),
                    }),
                )
                .await
            }
        });

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(250), &mut import_task)
                .await
                .is_err(),
            "legacy import must wait while KIND_KV_STORE reservation is held"
        );
        assert!(
            !dest_snapshot.exists(),
            "legacy import must not create destination snapshot before acquiring KIND_KV_STORE reservation"
        );
        assert!(!state.kv_stores.read().await.contains_key(&dest_topic));

        drop(held);
        let (code, body) = tokio::time::timeout(std::time::Duration::from_secs(5), import_task)
            .await
            .expect("legacy import must complete after reservation is released")
            .expect("import task");
        assert!(
            code == StatusCode::OK || code == StatusCode::SERVICE_UNAVAILABLE,
            "unexpected status after releasing reservation: {code} {body:?}"
        );
        assert!(dest_snapshot.exists());
        assert!(state.kv_stores.read().await.contains_key(&dest_topic));
    }

    #[tokio::test]
    async fn group_store_restore_does_not_deadlock_with_create() {
        let (state, _dir) = encrypted_store_test_state().await;
        let create_group = "93".repeat(16);
        seed_public_migration_group(&state, &create_group).await;
        let (code, body) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(create_group.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{body:?}");
        let (_, create_topic) = x0x::kv::encrypted::group_store_identity(&create_group, "wiki");
        let create_entry =
            crdt_subscriptions::find(&state, crdt_subscriptions::KIND_KV_STORE, &create_topic)
                .await
                .expect("create manifest entry");
        let initial_handle = state
            .kv_stores
            .write()
            .await
            .remove(&create_topic)
            .expect("initial create handle");
        initial_handle.retire_and_drain().await;

        let create_lock = crdt_subscriptions::handle_reservation(
            &state,
            crdt_subscriptions::KIND_KV_STORE,
            &create_topic,
        )
        .await;
        let create_guard = create_lock.lock().await;
        let create_task = tokio::spawn({
            let state = Arc::clone(&state);
            let group_id = create_group.clone();
            async move {
                create_group_kv_store(
                    State(state),
                    Path(group_id),
                    Extension(owner_actor()),
                    Json(CreateGroupStoreRequest {
                        name: "wiki".to_string(),
                    }),
                )
                .await
            }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let restore_vs_create = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            restore_bound_gss_store(&state, &create_entry),
        )
        .await;
        drop(create_guard);
        let restored_create = restore_vs_create
            .expect("restore_bound_gss_store deadlocked against create_group_kv_store")
            .expect("restore_bound_gss_store failed");
        assert!(restored_create);
        let (code, body) = tokio::time::timeout(std::time::Duration::from_secs(5), create_task)
            .await
            .expect("create_group_kv_store timed out after restore")
            .expect("create task");
        assert_eq!(code, StatusCode::OK, "{body:?}");
    }

    #[tokio::test]
    async fn group_store_restore_does_not_deadlock_with_legacy_import() {
        let (state, _dir) = encrypted_store_test_state().await;
        let import_group = "94".repeat(16);
        seed_public_migration_group(&state, &import_group).await;
        let (source_id, _source_handle) =
            seed_legacy_page_source(&state, &import_group, "wiki").await;
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((import_group.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();

        let (code, body) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(import_group.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{body:?}");
        let (_, import_topic) = x0x::kv::encrypted::group_store_identity(&import_group, "wiki");
        let import_entry =
            crdt_subscriptions::find(&state, crdt_subscriptions::KIND_KV_STORE, &import_topic)
                .await
                .expect("import manifest entry");
        let initial_import_handle = state
            .kv_stores
            .write()
            .await
            .remove(&import_topic)
            .expect("initial import handle");
        initial_import_handle.retire_and_drain().await;

        let import_lock = crdt_subscriptions::handle_reservation(
            &state,
            crdt_subscriptions::KIND_KV_STORE,
            &import_topic,
        )
        .await;
        let import_guard = import_lock.lock().await;
        let import_task = tokio::spawn({
            let state = Arc::clone(&state);
            let group_id = import_group.clone();
            async move {
                import_legacy_page_store(
                    State(state),
                    Path((group_id, "wiki".to_string(), source_id)),
                    Extension(owner_actor()),
                    Json(ImportLegacyStoreRequest {
                        source_digest: digest,
                        idempotency_key: "restore-vs-import".to_string(),
                    }),
                )
                .await
            }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let restore_vs_import = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            restore_bound_gss_store(&state, &import_entry),
        )
        .await;
        drop(import_guard);
        let restored_import = restore_vs_import
            .expect("restore_bound_gss_store deadlocked against import_legacy_page_store")
            .expect("restore_bound_gss_store failed");
        assert!(restored_import);
        let (code, body) = tokio::time::timeout(std::time::Duration::from_secs(5), import_task)
            .await
            .expect("import_legacy_page_store timed out after restore")
            .expect("import task");
        assert!(
            code == StatusCode::OK || code == StatusCode::SERVICE_UNAVAILABLE,
            "unexpected import status after restore: {code} {body:?}"
        );
    }

    #[tokio::test]
    async fn delete_kv_store_does_not_trample_group_create_lease() {
        let (state, _dir) = encrypted_store_test_state().await;
        let create_group = "95".repeat(16);
        seed_public_migration_group(&state, &create_group).await;
        let (code, body) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(create_group.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{body:?}");
        let (create_store_id, create_topic) =
            x0x::kv::encrypted::group_store_identity(&create_group, "wiki");
        let create_snapshot = x0x::kv_snapshot_path(&state.kv_store_state_dir, &create_store_id);

        let create_lock = crdt_subscriptions::handle_reservation(
            &state,
            crdt_subscriptions::KIND_KV_STORE,
            &create_topic,
        )
        .await;
        let held = create_lock.lock().await;
        let delete_task = tokio::spawn({
            let state = Arc::clone(&state);
            let topic = create_topic.clone();
            async move { delete_kv_store(None, State(state), Path(topic)).await }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let create_task = tokio::spawn({
            let state = Arc::clone(&state);
            let group_id = create_group.clone();
            async move {
                create_group_kv_store(
                    State(state),
                    Path(group_id),
                    Extension(owner_actor()),
                    Json(CreateGroupStoreRequest {
                        name: "wiki".to_string(),
                    }),
                )
                .await
            }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        drop(held);

        let (del_code, del_body) =
            tokio::time::timeout(std::time::Duration::from_secs(5), delete_task)
                .await
                .expect("delete_kv_store timed out")
                .expect("delete task");
        assert_eq!(del_code, StatusCode::OK, "{del_body:?}");
        let (create_code, create_body) =
            tokio::time::timeout(std::time::Duration::from_secs(5), create_task)
                .await
                .expect("create_group_kv_store timed out")
                .expect("create task");
        assert_eq!(
            create_code, StatusCode::CREATED,
            "create_group_kv_store must reopen cleanly after delete without trampled-lease 500: {create_body:?}"
        );
        assert!(create_snapshot.exists());
        assert!(state.kv_stores.read().await.contains_key(&create_topic));
    }

    #[tokio::test]
    async fn delete_kv_store_does_not_trample_legacy_import_lease() {
        let (state, _dir) = encrypted_store_test_state().await;
        let import_group = "96".repeat(16);
        seed_public_migration_group(&state, &import_group).await;
        let (source_id, _source_handle) =
            seed_legacy_page_source(&state, &import_group, "wiki").await;
        let (_, listing) = list_legacy_page_imports(
            State(Arc::clone(&state)),
            Path((import_group.clone(), "wiki".to_string())),
            Extension(owner_actor()),
        )
        .await;
        let digest = listing.0["candidates"][0]["source_digest"]
            .as_str()
            .expect("source digest")
            .to_string();
        let (code, body) = create_group_kv_store(
            State(Arc::clone(&state)),
            Path(import_group.clone()),
            Extension(owner_actor()),
            Json(CreateGroupStoreRequest {
                name: "wiki".to_string(),
            }),
        )
        .await;
        assert_eq!(code, StatusCode::CREATED, "{body:?}");
        let (import_store_id, import_topic) =
            x0x::kv::encrypted::group_store_identity(&import_group, "wiki");
        let import_snapshot = x0x::kv_snapshot_path(&state.kv_store_state_dir, &import_store_id);

        let import_lock = crdt_subscriptions::handle_reservation(
            &state,
            crdt_subscriptions::KIND_KV_STORE,
            &import_topic,
        )
        .await;
        let held = import_lock.lock().await;
        let delete_task = tokio::spawn({
            let state = Arc::clone(&state);
            let topic = import_topic.clone();
            async move { delete_kv_store(None, State(state), Path(topic)).await }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        let import_task = tokio::spawn({
            let state = Arc::clone(&state);
            let group_id = import_group.clone();
            async move {
                import_legacy_page_store(
                    State(state),
                    Path((group_id, "wiki".to_string(), source_id)),
                    Extension(owner_actor()),
                    Json(ImportLegacyStoreRequest {
                        source_digest: digest,
                        idempotency_key: "delete-then-import".to_string(),
                    }),
                )
                .await
            }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        drop(held);

        let (del_code, del_body) =
            tokio::time::timeout(std::time::Duration::from_secs(5), delete_task)
                .await
                .expect("delete_kv_store timed out")
                .expect("delete task");
        assert_eq!(del_code, StatusCode::OK, "{del_body:?}");
        let (import_code, import_body) =
            tokio::time::timeout(std::time::Duration::from_secs(5), import_task)
                .await
                .expect("import_legacy_page_store timed out")
                .expect("import task");
        assert!(
            import_code == StatusCode::OK || import_code == StatusCode::SERVICE_UNAVAILABLE,
            "import_legacy_page_store must reopen cleanly after delete without trampled-lease 500: {import_code} {import_body:?}"
        );
        assert!(import_snapshot.exists());
        assert!(state.kv_stores.read().await.contains_key(&import_topic));
    }
}

#[cfg(test)]
#[path = "stores_writer_tests.rs"]
mod writer_tests;

#[cfg(test)]
#[path = "stores_absent_remove_tests.rs"]
mod absent_remove_tests;
