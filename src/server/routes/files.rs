//! Route handlers (`category: "files"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::sse::SseEvent;
use super::super::state::AppState;
use super::super::{api_error, bad_request, not_found, parse_agent_id_hex};
use crate as x0x;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use x0x::contacts::TrustLevel;
use x0x::identity::AgentId;

fn file_transfer_now() -> (u64, u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (now.as_secs(), now.as_millis() as u64)
}

pub(in crate::server) fn file_transfer_send_config() -> x0x::dm::DmSendConfig {
    let mut config = x0x::dm::DmSendConfig {
        prefer_raw_quic_if_connected: true,
        // #2187: file chunks must reach a reachable peer over raw QUIC, not
        // relay through the gossip mesh, so the preferred attempt dials.
        dial_for_raw_quic: true,
        stop_fallback_on_raw_error: false,
        upload_class: x0x::network::upload_cap::UploadClass::HoldBack,
        ..x0x::dm::DmSendConfig::default()
    };
    // File transfer has a stronger application-level ChunkAck after the
    // receiver persists each chunk, but the raw receive-ACK still matters for
    // stale raw connections: without it, ant-quic can report local send
    // success while the receiver never drains the chunk, leaving the sender to
    // fail only after the 60s application ack timeout. Keep the raw fast path,
    // but allow capability-aware gossip fallback when that raw receive-ACK
    // fails. DEFAULT_CHUNK_SIZE is sized to fit the DM envelope cap.
    config.raw_quic_receive_ack_timeout = Some(Duration::from_secs(8));
    config
}

fn file_transfer_control_send_config() -> x0x::dm::DmSendConfig {
    let mut config = file_transfer_send_config();
    // Offer/accept/reject/complete are low-volume control messages. They must
    // not be fire-and-forget: a stale raw connection can otherwise report local
    // send success while the peer never updates transfer state.
    config.raw_quic_receive_ack_timeout = Some(Duration::from_secs(8));
    config.stop_fallback_on_raw_error = false;
    config.upload_class = x0x::network::upload_cap::UploadClass::BriefWait;
    config
}

/// Maximum number of file chunks a sender may have in flight (sent but
/// not yet acked) at any time. Caps the broadcast/queue pressure that
/// caused the 100M chunk-loss regression on 2026-04-30 — the previous
/// fire-and-forget loop bursted 3200 chunks faster than the receiver's
/// disk write rate, overflowing tokio's `broadcast::channel(256)` and
/// silently shedding chunks. With a window of 8, the sender can never
/// have more than 8 chunks ahead of the receiver's last ack.
const FILE_CHUNK_WINDOW: u64 = 8;

/// Maximum time the sender will wait for a single chunk ack before
/// considering the transfer failed. Generous enough to cover one
/// cross-continent disk-write round-trip; the receiver disk write +
/// QUIC return path is the slow leg.
const FILE_CHUNK_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Which frame may complete this waiter. A chunk ack and a control ack
/// share `file_chunk_acks`, so the handler must match the kind before it
/// records a sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AckSlotKind {
    Chunk,
    Control,
}

/// Per-transfer chunk-ack slot. The sender registers this when it begins
/// streaming chunks; the file-message listener bumps `last_acked` and wakes
/// any waiter every time a matching ack lands for this transfer;
/// the sender's chunk loop blocks on `wait_for_chunk_window` when its in-flight
/// budget would exceed `FILE_CHUNK_WINDOW`.
pub(crate) struct FileChunkAckSlot {
    /// Highest contiguous sequence number the receiver has acked.
    /// `u64::MAX` is the sentinel for "no ack received yet".
    last_acked: AtomicU64,
    /// Notified every time `last_acked` changes.
    notify: tokio::sync::Notify,
    /// Peer allowed to complete this waiter. `None` keeps the chunk-ack
    /// slot open to the transfer's existing sender check. A control-ack
    /// slot stores the agent the control frame was sent to.
    expected_sender: Option<AgentId>,
    kind: AckSlotKind,
    /// Control callers joined on this slot. The map entry is removed only
    /// when the last caller releases the same `Arc`.
    waiters: AtomicUsize,
}

impl FileChunkAckSlot {
    pub(in crate::server) fn new() -> Self {
        Self {
            last_acked: AtomicU64::new(u64::MAX),
            notify: tokio::sync::Notify::new(),
            expected_sender: None,
            kind: AckSlotKind::Chunk,
            waiters: AtomicUsize::new(0),
        }
    }

    fn expecting(sender: AgentId) -> Self {
        Self {
            expected_sender: Some(sender),
            kind: AckSlotKind::Control,
            waiters: AtomicUsize::new(1),
            ..Self::new()
        }
    }

    fn accepts_sender(&self, sender: &AgentId) -> bool {
        self.expected_sender
            .is_none_or(|expected| expected == *sender)
    }

    /// A frame completes this waiter only when its kind and sender match.
    fn accepts_ack(&self, kind: AckSlotKind, sender: &AgentId) -> bool {
        self.kind == kind && self.accepts_sender(sender)
    }

    pub(in crate::server) fn record_ack(&self, sequence: u64) {
        // last_acked = max(last_acked, sequence), treating u64::MAX as -infinity.
        let mut current = self.last_acked.load(Ordering::SeqCst);
        loop {
            let new = if current == u64::MAX {
                sequence
            } else {
                current.max(sequence)
            };
            match self.last_acked.compare_exchange_weak(
                current,
                new,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
        self.notify.notify_waiters();
    }

    /// Highest contiguous sequence acked, or `-1` if none acked yet (the
    /// `u64::MAX` sentinel). For `welcome.trace` diagnostics.
    pub(in crate::server) fn highest_acked(&self) -> i64 {
        let v = self.last_acked.load(Ordering::SeqCst);
        if v == u64::MAX {
            -1
        } else {
            v as i64
        }
    }
}

/// Block until `last_acked >= n.saturating_sub(FILE_CHUNK_WINDOW)`, i.e.
/// until the sender's in-flight count would drop back to (or below) the
/// window. For the first `FILE_CHUNK_WINDOW` chunks this returns immediately
/// because the window isn't yet saturated.
pub(in crate::server) async fn wait_for_chunk_window(
    slot: &FileChunkAckSlot,
    n: u64,
) -> std::result::Result<(), String> {
    if n < FILE_CHUNK_WINDOW {
        return Ok(());
    }
    let required = n - FILE_CHUNK_WINDOW;
    let deadline = tokio::time::Instant::now() + FILE_CHUNK_ACK_TIMEOUT;
    loop {
        let acked = slot.last_acked.load(Ordering::SeqCst);
        if acked != u64::MAX && acked >= required {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(format!(
                "timeout waiting for file chunk ack >= {required}; last_acked={}",
                if acked == u64::MAX {
                    "<none>".to_string()
                } else {
                    acked.to_string()
                }
            ));
        }
        let notified = slot.notify.notified();
        tokio::pin!(notified);
        tokio::select! {
            _ = notified.as_mut() => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

const CONTROL_OP_OFFER: &str = "offer";
const CONTROL_OP_ACCEPT: &str = "accept";
const CONTROL_OP_REJECT: &str = "reject";
const CONTROL_ACK_TIMEOUT: Duration = Duration::from_secs(8);

static UNVERIFIED_FILE_FRAME_DROPS: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
pub(in crate::server) fn unverified_file_frame_drops() -> u64 {
    UNVERIFIED_FILE_FRAME_DROPS.load(Ordering::Relaxed)
}

fn control_op(msg: &x0x::files::FileMessage) -> Option<&'static str> {
    match msg {
        x0x::files::FileMessage::Offer(_) => Some(CONTROL_OP_OFFER),
        x0x::files::FileMessage::Accept { .. } => Some(CONTROL_OP_ACCEPT),
        x0x::files::FileMessage::Reject { .. } => Some(CONTROL_OP_REJECT),
        _ => None,
    }
}

fn control_transfer_id(msg: &x0x::files::FileMessage) -> Option<&str> {
    match msg {
        x0x::files::FileMessage::Offer(offer) => Some(&offer.transfer_id),
        x0x::files::FileMessage::Accept { transfer_id } => Some(transfer_id),
        x0x::files::FileMessage::Reject { transfer_id, .. } => Some(transfer_id),
        _ => None,
    }
}

fn control_ack_key(op: &str, transfer_id: &str) -> String {
    format!("ctrl:{op}:{transfer_id}")
}

#[cfg(test)]
type SentFileMessages = Arc<std::sync::Mutex<Vec<(AgentId, x0x::files::FileMessage)>>>;

#[cfg(test)]
#[derive(Clone)]
struct FileRouteTestHook {
    stub_egress: bool,
    fail_egress: bool,
    sent_messages: Option<SentFileMessages>,
    /// When set, delivery waits until this notify fires. Shutdown drops that wait.
    egress_gate: Option<Arc<tokio::sync::Notify>>,
    egress_entered: Arc<std::sync::atomic::AtomicBool>,
    pause_chunk_for: Option<String>,
    chunk_entered: Arc<std::sync::atomic::AtomicBool>,
    chunk_release: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(test)]
static FILE_ROUTE_TEST_HOOK: std::sync::Mutex<Option<FileRouteTestHook>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
static FILE_ROUTE_HOOK_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
fn file_route_test_hook() -> Option<FileRouteTestHook> {
    FILE_ROUTE_TEST_HOOK
        .lock()
        .expect("file route test hook")
        .clone()
}

#[cfg(test)]
struct FileRouteHookGuard {
    previous: Option<FileRouteTestHook>,
}

#[cfg(test)]
impl Drop for FileRouteHookGuard {
    fn drop(&mut self) {
        *FILE_ROUTE_TEST_HOOK.lock().expect("file route test hook") = self.previous.take();
    }
}

#[cfg(test)]
fn install_file_route_hook(hook: FileRouteTestHook) -> FileRouteHookGuard {
    let previous = FILE_ROUTE_TEST_HOOK
        .lock()
        .expect("file route test hook")
        .replace(hook);
    FileRouteHookGuard { previous }
}

async fn deliver_file_message(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> std::result::Result<x0x::dm::DmReceipt, String> {
    #[cfg(test)]
    if let Some(hook) = file_route_test_hook() {
        if let Some(log) = &hook.sent_messages {
            log.lock()
                .expect("sent_messages")
                .push((*agent_id, msg.clone()));
        }
        hook.egress_entered.store(true, Ordering::SeqCst);
        if let Some(gate) = hook.egress_gate {
            gate.notified().await;
        }
        if hook.fail_egress {
            return Err("simulated egress failure".to_string());
        }
        if hook.stub_egress {
            return Ok(x0x::dm::DmReceipt {
                request_id: [0; 16],
                accepted_at: std::time::Instant::now(),
                retries_used: 0,
                path: x0x::dm::DmPath::Loopback,
            });
        }
    }
    let payload = serde_json::to_vec(msg).map_err(|e| format!("serialization failed: {e}"))?;
    state
        .agent
        .send_direct_with_config(agent_id, payload, file_transfer_control_send_config())
        .await
        .map_err(|e| e.to_string())
}

async fn wait_for_control_ack(slot: &FileChunkAckSlot) -> std::result::Result<(), String> {
    let deadline = tokio::time::Instant::now() + CONTROL_ACK_TIMEOUT;
    loop {
        if slot.last_acked.load(Ordering::SeqCst) != u64::MAX {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err("peer did not accept the file control frame".to_string());
        }
        // `record_ack` calls `notify_waiters`, which stores no permit. Recheck
        // on a short interval so an ack that lands between the load and the
        // wait is still observed before the deadline.
        let notified = slot.notify.notified();
        tokio::pin!(notified);
        tokio::select! {
            _ = notified.as_mut() => {}
            _ = tokio::time::sleep(Duration::from_millis(25)) => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

async fn register_control_waiter(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    key: &str,
) -> Arc<FileChunkAckSlot> {
    let mut slots = state.file_chunk_acks.write().await;
    if let Some(existing) = slots.get(key).cloned() {
        if existing.kind == AckSlotKind::Control && existing.accepts_sender(agent_id) {
            existing.waiters.fetch_add(1, Ordering::SeqCst);
            return existing;
        }
    }
    let slot = Arc::new(FileChunkAckSlot::expecting(*agent_id));
    slots.insert(key.to_string(), Arc::clone(&slot));
    slot
}

async fn release_control_waiter(state: &Arc<AppState>, key: &str, slot: &Arc<FileChunkAckSlot>) {
    let mut slots = state.file_chunk_acks.write().await;
    let previous = slot.waiters.load(Ordering::SeqCst);
    if previous == 0 {
        return;
    }
    slot.waiters.fetch_sub(1, Ordering::SeqCst);
    if previous == 1
        && slots
            .get(key)
            .is_some_and(|current| Arc::ptr_eq(current, slot))
    {
        slots.remove(key);
    }
}

fn shutdown_error() -> String {
    "shutting down".to_string()
}

async fn send_file_message(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> std::result::Result<x0x::dm::DmReceipt, String> {
    let Some(op) = control_op(msg) else {
        return deliver_file_message(state, agent_id, msg).await;
    };
    let Some(transfer_id) = control_transfer_id(msg) else {
        return deliver_file_message(state, agent_id, msg).await;
    };
    // Wait only when a current verified advert sets bit 3. A v0.47.0 peer
    // does not advertise it. No verified advert uses that same path: the
    // transport receipt is success and the sender does not wait.
    if !peer_advertises_file_control_ack(state, agent_id) {
        return deliver_file_message(state, agent_id, msg).await;
    }
    let key = control_ack_key(op, transfer_id);
    let slot = register_control_waiter(state, agent_id, &key).await;
    if state.shutdown_started.is_cancelled() {
        release_control_waiter(state, &key, &slot).await;
        return Err(shutdown_error());
    }
    let sent = tokio::select! {
        biased;
        _ = state.shutdown_started.cancelled() => {
            release_control_waiter(state, &key, &slot).await;
            return Err(shutdown_error());
        }
        sent = deliver_file_message(state, agent_id, msg) => sent,
    };
    if let Err(error) = sent {
        release_control_waiter(state, &key, &slot).await;
        return Err(error);
    }
    let waited = tokio::select! {
        biased;
        _ = state.shutdown_started.cancelled() => {
            release_control_waiter(state, &key, &slot).await;
            return Err(shutdown_error());
        }
        waited = wait_for_control_ack(&slot) => waited,
    };
    release_control_waiter(state, &key, &slot).await;
    waited?;
    sent
}

fn file_control_ack_support(state: &AppState, peer: &AgentId) -> Option<bool> {
    state
        .agent
        .capability_store()
        .verified_registry_supports(peer, x0x::dm::CapabilityRegistry::FILE_CONTROL_ACK_V1)
}

fn peer_advertises_file_control_ack(state: &AppState, peer: &AgentId) -> bool {
    file_control_ack_support(state, peer) == Some(true)
}

/// `Some(false)` is a verified advert that lacks bit 3. That peer is v0.47.0.
fn peer_lacks_file_control_ack(state: &AppState, peer: &AgentId) -> bool {
    file_control_ack_support(state, peer) == Some(false)
}

async fn send_file_control_ack(state: &Arc<AppState>, peer: &AgentId, transfer_id: &str, op: &str) {
    // Do not send the frame to a peer whose verified advert lacks bit 3.
    // No verified advert still sends. That peer may already be waiting
    // because it holds this node's advert. A v0.47.0 peer ignores the tag.
    if peer_lacks_file_control_ack(state, peer) {
        return;
    }
    let ack = x0x::files::FileMessage::ControlAck {
        transfer_id: transfer_id.to_string(),
        op: op.to_string(),
    };
    if let Err(error) = deliver_file_message(state, peer, &ack).await {
        tracing::warn!(transfer_id, op, "failed to send file control ack: {error}");
    }
}

async fn send_file_chunk_message(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> std::result::Result<x0x::dm::DmReceipt, String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("serialization failed: {e}"))?;
    state
        .agent
        .send_direct_with_config(agent_id, payload, file_transfer_send_config())
        .await
        .map_err(|e| e.to_string())
}

/// POST /files/send — initiate a file transfer to an agent.
pub(in crate::server) async fn file_send_handler(
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
) -> impl IntoResponse {
    let agent_id_hex = body.get("agent_id").and_then(|v| v.as_str()).unwrap_or("");
    let filename = body
        .get("filename")
        .and_then(|v| v.as_str())
        .unwrap_or("unnamed");
    let size = body.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let sha256 = body.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
    let mut source_path = body
        .get("path")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if agent_id_hex.is_empty() || sha256.is_empty() {
        return bad_request("agent_id and sha256 are required");
    }

    let agent_id = match parse_agent_id_hex(agent_id_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"ok": false, "error": e})),
            );
        }
    };

    let transfer_id = uuid::Uuid::new_v4().to_string();
    let (now_secs, now_ms) = file_transfer_now();

    if source_path.is_empty() {
        if let Some(data_b64) = body
            .get("data_b64")
            .or_else(|| body.get("data_base64"))
            .and_then(|v| v.as_str())
        {
            let data = match BASE64.decode(data_b64) {
                Ok(data) => data,
                Err(e) => {
                    return bad_request(format!("invalid data_b64: {e}"));
                }
            };
            if data.len() as u64 != size {
                return bad_request("data_b64 length does not match size");
            }
            let actual_sha = hex::encode(Sha256::digest(&data));
            if !sha256.eq_ignore_ascii_case(&actual_sha) {
                return bad_request("data_b64 sha256 mismatch");
            }
            if let Err(e) = tokio::fs::create_dir_all(&state.transfers_dir).await {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to create transfer spool: {e}"),
                );
            }
            let spool_path = state.transfers_dir.join(format!("{transfer_id}.send"));
            if let Err(e) = tokio::fs::write(&spool_path, data).await {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to spool upload: {e}"),
                );
            }
            source_path = spool_path.to_string_lossy().into_owned();
        }
    }

    let chunk_size = x0x::files::DEFAULT_CHUNK_SIZE;
    let total_chunks = x0x::files::total_chunks_for_size(size, chunk_size);

    let remote_agent_hex = hex::encode(agent_id.as_bytes());
    let transfer = x0x::files::TransferState {
        transfer_id: transfer_id.clone(),
        direction: x0x::files::TransferDirection::Sending,
        remote_agent_id: remote_agent_hex,
        filename: filename.to_string(),
        total_size: size,
        bytes_transferred: 0,
        status: x0x::files::TransferStatus::Pending,
        sha256: sha256.to_string(),
        error: None,
        started_at: now_secs,
        started_at_unix_ms: now_ms,
        completed_at_unix_ms: None,
        source_path: if source_path.is_empty() {
            None
        } else {
            Some(source_path)
        },
        output_path: None,
        chunk_size,
        total_chunks,
        accept_dispatched: false,
        chunk_admit_held: false,
    };

    state
        .file_transfers
        .write()
        .await
        .insert(transfer_id.clone(), transfer);

    // Send offer to remote agent via direct messaging
    let offer = x0x::files::FileMessage::Offer(x0x::files::FileOffer {
        transfer_id: transfer_id.clone(),
        filename: filename.to_string(),
        size,
        sha256: sha256.to_string(),
        chunk_size,
        total_chunks,
    });

    match send_file_message(&state, &agent_id, &offer).await {
        Ok(receipt) => {
            tracing::info!(path = ?receipt.path, retries = receipt.retries_used, "File offer sent: {transfer_id} -> {agent_id_hex}");
            (
                StatusCode::OK,
                Json(serde_json::json!({"ok": true, "transfer_id": transfer_id})),
            )
        }
        Err(e) => {
            tracing::error!("Failed to send file offer: {e}");
            let mut transfers = state.file_transfers.write().await;
            if let Some(t) = transfers.get_mut(&transfer_id) {
                t.status = x0x::files::TransferStatus::Failed;
                t.error = Some(format!("Failed to send offer: {e}"));
                t.completed_at_unix_ms = Some(file_transfer_now().1);
            }
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("send offer failed: {e}"),
            )
        }
    }
}

/// GET /files/transfers — list all file transfers.
pub(in crate::server) async fn file_transfers_handler(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let transfers = state.file_transfers.read().await;
    let list: Vec<&x0x::files::TransferState> = transfers.values().collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({"ok": true, "transfers": list})),
    )
}

/// GET /files/transfers/:id — get a single transfer's status.
pub(in crate::server) async fn file_transfer_status_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let transfers = state.file_transfers.read().await;
    match transfers.get(&id) {
        Some(t) => (
            StatusCode::OK,
            Json(serde_json::json!({"ok": true, "transfer": t})),
        ),
        None => not_found("transfer not found"),
    }
}

/// POST /files/accept/:id — accept an incoming transfer.
pub(in crate::server) async fn file_accept_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let remote_agent_hex;
    {
        let mut transfers = state.file_transfers.write().await;
        match transfers.get_mut(&id) {
            Some(t)
                if t.direction == x0x::files::TransferDirection::Receiving
                    && t.status == x0x::files::TransferStatus::Complete =>
            {
                return (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response();
            }
            Some(t)
                if t.direction == x0x::files::TransferDirection::Receiving
                    && (t.status == x0x::files::TransferStatus::Pending
                        || (t.status == x0x::files::TransferStatus::InProgress
                            && t.accept_dispatched)) =>
            {
                t.status = x0x::files::TransferStatus::InProgress;
                t.accept_dispatched = true;
                remote_agent_hex = t.remote_agent_id.clone();
            }
            Some(_) => {
                return bad_request("transfer is not a pending receive").into_response();
            }
            None => {
                return not_found("transfer not found").into_response();
            }
        }
    }

    dispatch_file_accept(&state, &id, &remote_agent_hex).await
}

async fn dispatch_file_accept(
    state: &Arc<AppState>,
    id: &str,
    remote_agent_hex: &str,
) -> axum::response::Response {
    let agent_id = match parse_agent_id_hex(remote_agent_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"ok": false, "error": e})),
            )
                .into_response();
        }
    };

    let accept_msg = x0x::files::FileMessage::Accept {
        transfer_id: id.to_string(),
    };
    let delivery_failed = match send_file_message(state, &agent_id, &accept_msg).await {
        Ok(receipt) => {
            tracing::info!(path = ?receipt.path, retries = receipt.retries_used, "File accept sent: {id} -> {remote_agent_hex}");
            false
        }
        Err(e) => {
            tracing::warn!("Failed to send accept to sender: {e}");
            true
        }
    };

    if delivery_failed {
        // A missing control ack is not proof the sender ignored the accept.
        // Keep bytes already stored. Return an empty in-progress receive to
        // pending so the caller can retry, unless a chunk is already inside
        // admission. accept_dispatched stays set, so a later chunk is still
        // applied.
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(id) {
            revert_unconfirmed_empty_receive(t);
        }
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "accepted but failed to confirm the sender — retry is safe",
        )
        .into_response()
    } else {
        (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response()
    }
}

/// GET /files/requests — list pending file transfer requests from strangers.
pub(in crate::server) async fn file_requests_handler(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let ttl_ms = u64::try_from(state.file_requests.ttl().as_millis()).unwrap_or(u64::MAX);
    let requests: Vec<super::super::state::FileOfferRequestSummary> = state
        .file_requests
        .list(std::time::Instant::now())
        .into_iter()
        .map(|req| req.to_summary(ttl_ms))
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "count": requests.len(),
            "requests": requests,
        })),
    )
}

/// POST /files/requests/:id/accept — accept a stranger file offer request.
pub(in crate::server) async fn file_request_accept_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let Some(req) = state
        .file_requests
        .take_by_id(&id, std::time::Instant::now())
    else {
        return not_found("file request not found").into_response();
    };

    if is_sender_blocked_or_revoked(&state, &req.sender_agent_id, req.sender_machine_id).await {
        return api_error(StatusCode::FORBIDDEN, "sender is blocked or revoked").into_response();
    }

    if !is_safe_file_transfer_id(&req.transfer_id)
        || req.size > x0x::files::MAX_TRANSFER_SIZE
        || !is_safe_offer_filename(&req.filename)
    {
        return bad_request("invalid file request").into_response();
    }

    let (now_secs, now_ms) = file_transfer_now();
    {
        let mut transfers = state.file_transfers.write().await;
        if transfers
            .keys()
            .any(|existing| existing.eq_ignore_ascii_case(&req.transfer_id))
        {
            return api_error(StatusCode::CONFLICT, "transfer already exists").into_response();
        }
        let transfer = x0x::files::TransferState {
            transfer_id: req.transfer_id.clone(),
            direction: x0x::files::TransferDirection::Receiving,
            remote_agent_id: req.sender_hex.clone(),
            filename: req.filename,
            total_size: req.size,
            bytes_transferred: 0,
            status: x0x::files::TransferStatus::InProgress,
            sha256: req.sha256,
            error: None,
            started_at: now_secs,
            started_at_unix_ms: now_ms,
            completed_at_unix_ms: None,
            source_path: None,
            output_path: None,
            chunk_size: req.chunk_size,
            total_chunks: req.total_chunks,
            accept_dispatched: true,
            chunk_admit_held: false,
        };
        transfers.insert(req.transfer_id.clone(), transfer);
    }

    dispatch_file_accept(&state, &req.transfer_id, &req.sender_hex).await
}

/// DELETE /files/requests/:id — decline a stranger file offer request.
pub(in crate::server) async fn file_request_decline_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> axum::response::Response {
    let Some(req) = state
        .file_requests
        .take_by_id(&id, std::time::Instant::now())
    else {
        return not_found("file request not found").into_response();
    };

    if is_sender_blocked_or_revoked(&state, &req.sender_agent_id, req.sender_machine_id).await {
        return (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "transfer_id": req.transfer_id,
                "notified_sender": false,
            })),
        )
            .into_response();
    }

    let reject_msg = x0x::files::FileMessage::Reject {
        transfer_id: req.transfer_id.clone(),
        reason: "declined".to_string(),
    };
    // Send best-effort without waiting for a reject control-ack: the declined
    // request was never placed in file_transfers, so the stranger gate drops
    // any late ControlAck from the sender.
    match deliver_file_message(&state, &req.sender_agent_id, &reject_msg).await {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "transfer_id": req.transfer_id,
                "notified_sender": true,
            })),
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(
                transfer_id = %req.transfer_id,
                "Failed to send file reject on decline: {e}"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "transfer_id": req.transfer_id,
                    "notified_sender": false,
                    "warning": format!("declined locally but failed to notify sender: {e}"),
                })),
            )
                .into_response()
        }
    }
}

/// POST /files/reject/:id — reject an incoming transfer.
pub(in crate::server) async fn file_reject_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Option<Json<serde_json::Value>>,
) -> impl IntoResponse {
    let reason = body
        .as_ref()
        .and_then(|b| b.get("reason"))
        .and_then(|v| v.as_str())
        .unwrap_or("rejected by user")
        .to_string();

    let remote_agent_hex;
    {
        let mut transfers = state.file_transfers.write().await;
        match transfers.get_mut(&id) {
            Some(t) if t.status == x0x::files::TransferStatus::Pending => {
                t.status = x0x::files::TransferStatus::Rejected;
                t.error = Some(reason.clone());
                t.completed_at_unix_ms = Some(file_transfer_now().1);
                remote_agent_hex = t.remote_agent_id.clone();
            }
            Some(_) => {
                return bad_request("transfer is not pending");
            }
            None => {
                return not_found("transfer not found");
            }
        }
    }

    // The local transfer is already Rejected. A peer that advertises bit 3
    // must confirm that reject. A missing ack fails the call.
    let mut delivery_failed = false;
    let mut required_ack_missing = false;
    if let Ok(agent_id) = parse_agent_id_hex(&remote_agent_hex) {
        required_ack_missing = peer_advertises_file_control_ack(&state, &agent_id);
        let reject_msg = x0x::files::FileMessage::Reject {
            transfer_id: id.clone(),
            reason,
        };
        if let Err(e) = send_file_message(&state, &agent_id, &reject_msg).await {
            tracing::warn!("Failed to send reject to sender: {e}");
            delivery_failed = true;
        }
    }

    if delivery_failed && required_ack_missing {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "rejected locally but the peer did not confirm",
        )
    } else if delivery_failed {
        (
            StatusCode::OK,
            Json(
                serde_json::json!({"ok": true, "warning": "rejected locally but failed to notify sender"}),
            ),
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!({"ok": true})))
    }
}

// ---------------------------------------------------------------------------
// Doctor — local/runtime diagnostics
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Self-update (gossip-based + GitHub fallback)
// ---------------------------------------------------------------------------

/// Decode a transfer frame only after the DM layer verified its sender.
/// Raw QUIC sender IDs are self-asserted until their AgentId/MachineId binding
/// is verified; carrying that unchecked claim into a transfer permits spoofing.
pub(in crate::server) fn decode_file_message(
    message: &x0x::direct::DirectMessage,
) -> Option<(&AgentId, x0x::files::FileMessage)> {
    if message.payload.len() > x0x::files::MAX_FILE_MESSAGE_PAYLOAD_BYTES {
        return None;
    }
    if !message.verified {
        if serde_json::from_slice::<x0x::files::FileMessage>(&message.payload).is_ok() {
            let drops = UNVERIFIED_FILE_FRAME_DROPS.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(
                sender = %hex::encode(message.sender.as_bytes()),
                drops,
                "dropped unverified file frame; a transport ACK is not acceptance"
            );
        }
        return None;
    }
    // #1604: an unknown `file-*` frame is counted and logged; other direct
    // messages stay quiet.
    let payload = crate::wire_compat::decode_json("FileMessage", "file-", &message.payload).ok()?;
    Some((&message.sender, payload))
}

/// Dispatch an incoming `FileMessage` from the direct messaging channel.
pub(in crate::server) async fn handle_file_message(
    state: &Arc<AppState>,
    sender: &AgentId,
    sender_machine_id: Option<x0x::identity::MachineId>,
    msg: x0x::files::FileMessage,
    trust_decision: Option<x0x::trust::TrustDecision>,
    is_stranger_offer: bool,
) {
    match msg {
        x0x::files::FileMessage::Offer(offer) => {
            handle_file_offer(
                state,
                sender,
                sender_machine_id,
                offer,
                trust_decision,
                is_stranger_offer,
            )
            .await;
        }
        x0x::files::FileMessage::Accept { transfer_id } => {
            handle_file_accept(state, sender, &transfer_id).await;
        }
        x0x::files::FileMessage::Reject {
            transfer_id,
            reason,
        } => {
            handle_file_reject(state, sender, &transfer_id, &reason).await;
        }
        x0x::files::FileMessage::Chunk(chunk) => {
            handle_file_chunk(state, sender, chunk).await;
        }
        x0x::files::FileMessage::Complete(complete) => {
            handle_file_complete(state, sender, complete).await;
        }
        x0x::files::FileMessage::ChunkAck {
            transfer_id,
            sequence,
        } => {
            // Wake the sender's chunk loop. A control waiter lives in the
            // same map under `ctrl:<op>:<id>`. A chunk ack must not complete
            // it, even when the sender is the addressed peer.
            if let Some(slot) = state.file_chunk_acks.read().await.get(&transfer_id) {
                if slot.accepts_ack(AckSlotKind::Chunk, sender) {
                    slot.record_ack(sequence);
                } else {
                    tracing::warn!(
                        transfer_id,
                        sender = %hex::encode(sender.as_bytes()),
                        "ignored file chunk ack for a control waiter"
                    );
                }
            }
        }
        x0x::files::FileMessage::ControlAck { transfer_id, op } => {
            let key = control_ack_key(&op, &transfer_id);
            if let Some(slot) = state.file_chunk_acks.read().await.get(&key) {
                if slot.accepts_ack(AckSlotKind::Control, sender) {
                    slot.record_ack(0);
                } else {
                    tracing::warn!(
                        transfer_id,
                        op,
                        sender = %hex::encode(sender.as_bytes()),
                        "ignored file control ack from an unexpected agent"
                    );
                }
            }
        }
    }
}

async fn is_sender_blocked_or_revoked(
    state: &AppState,
    sender: &AgentId,
    machine_id: Option<x0x::identity::MachineId>,
) -> bool {
    {
        let contacts = state.contacts.read().await;
        if contacts.trust_level(sender) == TrustLevel::Blocked || contacts.is_revoked(sender) {
            return true;
        }
    }
    let rev_arc = state.agent.revocation_set();
    let revoked = rev_arc.read().await;
    revoked.is_agent_revoked(sender)
        || machine_id.is_some_and(|m| {
            revoked.is_machine_revoked(&m) || revoked.is_binding_revoked(sender, &m)
        })
}

fn is_safe_offer_filename(filename: &str) -> bool {
    !filename.trim().is_empty()
        && filename.len() <= 255
        && !filename.chars().any(char::is_control)
        && !filename.contains('/')
        && !filename.contains('\\')
        && filename != "."
        && filename != ".."
}

/// Handle an incoming file offer — queue stranger offers or create a receiving TransferState.
async fn handle_file_offer(
    state: &Arc<AppState>,
    sender: &AgentId,
    sender_machine_id: Option<x0x::identity::MachineId>,
    offer: x0x::files::FileOffer,
    trust_decision: Option<x0x::trust::TrustDecision>,
    is_stranger_offer: bool,
) {
    let sender_hex = hex::encode(sender.as_bytes());

    if is_sender_blocked_or_revoked(state, sender, sender_machine_id).await {
        tracing::info!("Rejected file offer from blocked/revoked agent: {sender_hex}");
        return;
    }

    if matches!(
        trust_decision,
        Some(
            x0x::trust::TrustDecision::RejectBlocked
                | x0x::trust::TrustDecision::RejectMachineMismatch
        )
    ) {
        tracing::info!("Rejected file offer from {sender_hex}: trust decision {trust_decision:?}");
        return;
    }

    if !is_safe_file_transfer_id(&offer.transfer_id) {
        tracing::warn!(
            "Rejected file offer from {sender_hex}: invalid transfer id {}",
            offer.transfer_id
        );
        return;
    }

    if offer.size > x0x::files::MAX_TRANSFER_SIZE {
        tracing::warn!(
            "Rejected file offer from {sender_hex}: size {} exceeds max {}",
            offer.size,
            x0x::files::MAX_TRANSFER_SIZE
        );
        return;
    }

    if is_stranger_offer {
        if !is_safe_offer_filename(&offer.filename) {
            tracing::warn!(
                "Rejected stranger file offer from {sender_hex}: invalid filename {}",
                offer.filename
            );
            return;
        }
        let transfer_id = offer.transfer_id.to_ascii_lowercase();
        {
            let transfers = state.file_transfers.read().await;
            if transfers
                .keys()
                .any(|existing| existing.eq_ignore_ascii_case(&transfer_id))
            {
                tracing::debug!(
                    transfer_id = %transfer_id,
                    sender = %sender_hex,
                    "dropped duplicate stranger file offer: transfer already active"
                );
                return;
            }
        }
        let (_, now_ms) = file_transfer_now();
        let req = super::super::state::FileOfferRequest {
            transfer_id: transfer_id.clone(),
            sender_agent_id: *sender,
            sender_machine_id,
            sender_hex: sender_hex.clone(),
            filename: offer.filename.clone(),
            size: offer.size,
            sha256: offer.sha256,
            chunk_size: offer.chunk_size,
            total_chunks: offer.total_chunks,
            received_at: std::time::Instant::now(),
            received_at_unix_ms: now_ms,
        };
        match state.file_requests.enqueue(req, std::time::Instant::now()) {
            super::super::state::FileRequestEnqueueOutcome::Inserted => {
                send_file_control_ack(state, sender, &transfer_id, CONTROL_OP_OFFER).await;
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: "file:request".to_string(),
                    data: serde_json::json!({
                        "transfer_id": transfer_id,
                        "filename": offer.filename,
                        "size": offer.size,
                        "sender": sender_hex,
                    }),
                });
            }
            outcome => {
                tracing::debug!(
                    transfer_id = %transfer_id,
                    sender = %sender_hex,
                    ?outcome,
                    "dropped stranger file offer silently"
                );
            }
        }
        return;
    }

    if trust_decision != Some(x0x::trust::TrustDecision::Accept) {
        tracing::warn!(
            transfer_id = %offer.transfer_id,
            sender = %sender_hex,
            ?trust_decision,
            "dropped non-Accept file offer that was not tagged as a stranger offer"
        );
        return;
    }

    let (now_secs, now_ms) = file_transfer_now();

    let transfer = x0x::files::TransferState {
        transfer_id: offer.transfer_id.clone(),
        direction: x0x::files::TransferDirection::Receiving,
        remote_agent_id: sender_hex.clone(),
        filename: offer.filename.clone(),
        total_size: offer.size,
        bytes_transferred: 0,
        status: x0x::files::TransferStatus::Pending,
        sha256: offer.sha256,
        error: None,
        started_at: now_secs,
        started_at_unix_ms: now_ms,
        completed_at_unix_ms: None,
        source_path: None,
        output_path: None,
        chunk_size: offer.chunk_size,
        total_chunks: offer.total_chunks,
        accept_dispatched: false,
        chunk_admit_held: false,
    };

    {
        let mut transfers = state.file_transfers.write().await;
        if transfers
            .keys()
            .any(|existing| existing.eq_ignore_ascii_case(&offer.transfer_id))
        {
            tracing::warn!(
                transfer_id = %offer.transfer_id,
                sender = %sender_hex,
                "refused duplicate trusted file offer: transfer already exists"
            );
            return;
        }
        transfers.insert(offer.transfer_id.clone(), transfer);
    }

    tracing::info!(
        "Incoming file offer: {} ({} bytes) from {}",
        offer.filename,
        offer.size,
        sender_hex
    );

    send_file_control_ack(state, sender, &offer.transfer_id, CONTROL_OP_OFFER).await;

    // Emit SSE event so apps can be notified
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: "file:offer".to_string(),
        data: serde_json::json!({
            "transfer_id": offer.transfer_id,
            "filename": offer.filename,
            "size": offer.size,
            "sender": sender_hex,
        }),
    });
}

fn is_safe_file_transfer_id(transfer_id: &str) -> bool {
    match uuid::Uuid::parse_str(transfer_id) {
        Ok(uuid) => transfer_id == uuid.hyphenated().to_string(),
        Err(_) => false,
    }
}

fn safe_file_transfer_part_path(
    transfers_dir: &FsPath,
    transfer_id: &str,
) -> std::result::Result<PathBuf, String> {
    if !is_safe_file_transfer_id(transfer_id) {
        return Err(format!("invalid file transfer id: {transfer_id}"));
    }
    Ok(transfers_dir.join(format!("{transfer_id}.part")))
}

const MAX_IN_FLIGHT_DUPLICATE_ACCEPT_ACKS: usize = 32;

struct DuplicateAcceptAckGuard {
    in_flight: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    transfer_id: String,
}

impl Drop for DuplicateAcceptAckGuard {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.transfer_id);
    }
}

fn spawn_duplicate_accept_control_ack(state: &Arc<AppState>, sender: &AgentId, transfer_id: &str) {
    if peer_lacks_file_control_ack(state, sender) {
        return;
    }
    let key = transfer_id.to_ascii_lowercase();
    {
        let mut in_flight = state
            .file_dup_accept_acks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if in_flight.contains(&key) || in_flight.len() >= MAX_IN_FLIGHT_DUPLICATE_ACCEPT_ACKS {
            tracing::debug!(
                transfer_id,
                in_flight = in_flight.len(),
                "coalesced duplicate file accept control ack"
            );
            return;
        }
        in_flight.insert(key.clone());
    }
    let guard = DuplicateAcceptAckGuard {
        in_flight: Arc::clone(&state.file_dup_accept_acks),
        transfer_id: key,
    };
    let task_state = Arc::clone(state);
    let recipient = *sender;
    let task_transfer_id = transfer_id.to_string();
    let _ = state.spawn_detached(async move {
        let _guard = guard;
        send_file_control_ack(
            &task_state,
            &recipient,
            &task_transfer_id,
            CONTROL_OP_ACCEPT,
        )
        .await;
    });
}

/// Handle an incoming accept — start streaming chunks to the receiver.
async fn handle_file_accept(state: &Arc<AppState>, sender: &AgentId, transfer_id: &str) {
    let sender_hex = hex::encode(sender.as_bytes());
    tracing::info!("File accept received: {transfer_id} from {sender_hex}");

    {
        let transfers = state.file_transfers.read().await;
        let Some(t) = transfers.get(transfer_id) else {
            tracing::warn!("Accept for unknown transfer: {transfer_id}");
            return;
        };
        if t.direction != x0x::files::TransferDirection::Sending {
            tracing::warn!("Accept for non-sending transfer: {transfer_id}");
            return;
        }
        // Authenticate: sender must match the remote_agent_id we sent the offer to
        if t.remote_agent_id != sender_hex {
            tracing::warn!(
                "Accept from wrong agent for {transfer_id}: expected {} got {sender_hex}",
                t.remote_agent_id
            );
            return;
        }
        match t.status {
            x0x::files::TransferStatus::Pending => {}
            // The accept already committed. A repeat is the receiver retrying
            // after a lost control ack. Reply off the listener so duplicate acks
            // never block file_transfer_listener for CONTROL_ACK_TIMEOUT.
            x0x::files::TransferStatus::InProgress | x0x::files::TransferStatus::Complete => {
                drop(transfers);
                spawn_duplicate_accept_control_ack(state, sender, transfer_id);
                return;
            }
            _ => {
                tracing::warn!("Accept for non-pending sending transfer: {transfer_id}");
                return;
            }
        }
    }

    let (source_path, sha256, remote_agent_hex) = {
        let mut transfers = state.file_transfers.write().await;
        let Some(t) = transfers.get_mut(transfer_id) else {
            tracing::warn!("Accept for unknown transfer: {transfer_id}");
            return;
        };
        if t.direction != x0x::files::TransferDirection::Sending {
            tracing::warn!("Accept for non-sending transfer: {transfer_id}");
            return;
        }
        if t.remote_agent_id != sender_hex {
            tracing::warn!(
                "Accept from wrong agent for {transfer_id}: expected {} got {sender_hex}",
                t.remote_agent_id
            );
            return;
        }
        match t.status {
            x0x::files::TransferStatus::Pending => {
                t.status = x0x::files::TransferStatus::InProgress;
                (
                    t.source_path.clone(),
                    t.sha256.clone(),
                    t.remote_agent_id.clone(),
                )
            }
            x0x::files::TransferStatus::InProgress | x0x::files::TransferStatus::Complete => {
                drop(transfers);
                spawn_duplicate_accept_control_ack(state, sender, transfer_id);
                return;
            }
            _ => {
                tracing::warn!("Accept for non-pending sending transfer: {transfer_id}");
                return;
            }
        }
    };

    let Some(path) = source_path else {
        tracing::error!("No source path for transfer {transfer_id}");
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            t.status = x0x::files::TransferStatus::Failed;
            t.error = Some("No source path available".to_string());
            t.completed_at_unix_ms = Some(file_transfer_now().1);
        }
        return;
    };

    let Ok(agent_id) = parse_agent_id_hex(&remote_agent_hex) else {
        tracing::error!("Invalid agent_id in transfer {transfer_id}");
        return;
    };

    send_file_control_ack(state, sender, transfer_id, CONTROL_OP_ACCEPT).await;

    // Spawn async task to stream chunks.
    //
    // #1274: the stream only reads the source file, sends chunks and keeps
    // the in-memory transfer status, so it is detached
    // (`AppState::spawn_detached`) and the shutdown drain may abort it, as a
    // process exit would. Before this, a long transfer or a stalled
    // receiver's ACK wait kept this AppState, and with it `history.db`,
    // alive after `shutdown_and_wait`.
    let task_state = Arc::clone(state);
    let task_transfer_id = transfer_id.to_string();
    if !state.spawn_detached(async move {
        stream_file_chunks(&task_state, &task_transfer_id, &path, &sha256, &agent_id).await;
    }) {
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            t.status = x0x::files::TransferStatus::Failed;
            t.error = Some("daemon is shutting down".to_string());
            t.completed_at_unix_ms = Some(file_transfer_now().1);
        }
    }
}

/// Stream file chunks to the receiver via direct messaging.
///
/// Sends chunks over the existing direct-QUIC path (`prefer_raw_quic_if_connected`)
/// with a windowed application-level ACK protocol on top: the sender registers
/// a `FileChunkAckSlot`, waits for `FileMessage::ChunkAck` from the receiver
/// to advance the in-flight window, and only allows up to `FILE_CHUNK_WINDOW`
/// chunks ahead of the last ack at any time. This caps queue pressure on the
/// receiver's `subscribe_direct` subscriber queue and prevents the silent
/// chunk-loss regression that bricked 100M transfers on 2026-04-30.
async fn stream_file_chunks(
    state: &Arc<AppState>,
    transfer_id: &str,
    source_path: &str,
    sha256: &str,
    agent_id: &AgentId,
) {
    use tokio::io::AsyncReadExt;

    // Register an ack slot before we start streaming so any acks that race
    // ahead of our first chunk are not dropped.
    let ack_slot = Arc::new(FileChunkAckSlot::new());
    state
        .file_chunk_acks
        .write()
        .await
        .insert(transfer_id.to_string(), Arc::clone(&ack_slot));

    // Helper that always cleans up the ack slot, regardless of how the
    // streaming task exits.
    let mark_failed = |state: &Arc<AppState>, transfer_id: &str, error: String| {
        let state = Arc::clone(state);
        let transfer_id = transfer_id.to_string();
        async move {
            let mut transfers = state.file_transfers.write().await;
            if let Some(t) = transfers.get_mut(&transfer_id) {
                t.status = x0x::files::TransferStatus::Failed;
                t.error = Some(error);
                t.completed_at_unix_ms = Some(file_transfer_now().1);
            }
        }
    };

    let mut file = match tokio::fs::File::open(source_path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Cannot open file {source_path}: {e}");
            mark_failed(state, transfer_id, format!("Cannot open file: {e}")).await;
            state.file_chunk_acks.write().await.remove(transfer_id);
            return;
        }
    };

    let mut buf = vec![0u8; x0x::files::DEFAULT_CHUNK_SIZE];
    let mut sequence: u64 = 0;

    loop {
        let n = match file.read(&mut buf).await {
            Ok(0) => break, // EOF
            Ok(n) => n,
            Err(e) => {
                tracing::error!("Read error on {source_path}: {e}");
                mark_failed(state, transfer_id, format!("Read error: {e}")).await;
                state.file_chunk_acks.write().await.remove(transfer_id);
                return;
            }
        };

        // Apply windowed back-pressure before sending: never have more than
        // FILE_CHUNK_WINDOW chunks ahead of the receiver's last ack.
        if let Err(e) = wait_for_chunk_window(&ack_slot, sequence).await {
            tracing::error!("Chunk window wait failed for {transfer_id}: {e}");
            mark_failed(state, transfer_id, e).await;
            state.file_chunk_acks.write().await.remove(transfer_id);
            return;
        }

        let chunk_data = BASE64.encode(&buf[..n]);
        let chunk_msg = x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
            transfer_id: transfer_id.to_string(),
            sequence,
            data: chunk_data,
        });

        if let Err(e) = send_file_chunk_message(state, agent_id, &chunk_msg).await {
            tracing::error!("Send chunk {sequence} failed: {e}");
            mark_failed(
                state,
                transfer_id,
                format!("Send failed at chunk {sequence}: {e}"),
            )
            .await;
            state.file_chunk_acks.write().await.remove(transfer_id);
            return;
        }

        // Update progress
        {
            let mut transfers = state.file_transfers.write().await;
            if let Some(t) = transfers.get_mut(transfer_id) {
                t.bytes_transferred += n as u64;
            }
        }

        sequence += 1;
    }

    // Drain the in-flight window: wait until the receiver has acked every
    // chunk we sent before declaring the transfer Complete. Without this,
    // the Complete message can arrive before the receiver has processed the
    // last few chunks, which is exactly what the receiver logged as
    // "file complete arrived before final chunk; deferring finalize".
    if sequence > 0 {
        let last_seq = sequence - 1;
        if let Err(e) = wait_for_final_acks(&ack_slot, last_seq).await {
            tracing::error!("Final chunk ack wait failed for {transfer_id}: {e}");
            mark_failed(state, transfer_id, e).await;
            state.file_chunk_acks.write().await.remove(transfer_id);
            return;
        }
    }

    // Send completion message
    let complete_msg = x0x::files::FileMessage::Complete(x0x::files::FileComplete {
        transfer_id: transfer_id.to_string(),
        sha256: sha256.to_string(),
    });

    if let Err(e) = send_file_message(state, agent_id, &complete_msg).await {
        tracing::error!("Send complete message failed: {e}");
        mark_failed(state, transfer_id, format!("Send complete failed: {e}")).await;
        state.file_chunk_acks.write().await.remove(transfer_id);
        return;
    }

    // Mark as complete on sender side
    {
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            t.status = x0x::files::TransferStatus::Complete;
            t.completed_at_unix_ms = Some(file_transfer_now().1);
        }
    }
    state.file_chunk_acks.write().await.remove(transfer_id);
    tracing::info!("File transfer complete (sender): {transfer_id}");
}

/// Block until the receiver has acked every chunk up to and including
/// `last_seq`. Used after the sender's final chunk so we don't send the
/// Complete envelope before the receiver has seen the chunks.
pub(in crate::server) async fn wait_for_final_acks(
    slot: &FileChunkAckSlot,
    last_seq: u64,
) -> std::result::Result<(), String> {
    let deadline = tokio::time::Instant::now() + FILE_CHUNK_ACK_TIMEOUT;
    loop {
        let acked = slot.last_acked.load(Ordering::SeqCst);
        if acked != u64::MAX && acked >= last_seq {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(format!(
                "timeout waiting for final chunk ack >= {last_seq}; last_acked={}",
                if acked == u64::MAX {
                    "<none>".to_string()
                } else {
                    acked.to_string()
                }
            ));
        }
        let notified = slot.notify.notified();
        tokio::pin!(notified);
        tokio::select! {
            _ = notified.as_mut() => {}
            _ = tokio::time::sleep_until(deadline) => {}
        }
    }
}

/// Handle an incoming reject — mark the sending transfer as rejected.
async fn handle_file_reject(
    state: &Arc<AppState>,
    sender: &AgentId,
    transfer_id: &str,
    reason: &str,
) {
    let sender_hex = hex::encode(sender.as_bytes());
    tracing::info!("File reject received: {transfer_id} from {sender_hex} — {reason}");
    {
        let transfers = state.file_transfers.read().await;
        match transfers.get(transfer_id) {
            Some(t)
                if t.direction == x0x::files::TransferDirection::Sending
                    && t.remote_agent_id == sender_hex
                    && !t.status.is_terminal() => {}
            Some(t) if t.direction == x0x::files::TransferDirection::Sending => {
                if t.remote_agent_id != sender_hex {
                    tracing::warn!(
                        "Reject from wrong agent for {transfer_id}: expected {} got {sender_hex}",
                        t.remote_agent_id
                    );
                } else {
                    tracing::debug!(
                        transfer_id,
                        status = ?t.status,
                        "ignoring repeat file reject for terminal sending transfer"
                    );
                }
                return;
            }
            _ => return,
        }
    }
    let applied = {
        let mut transfers = state.file_transfers.write().await;
        match transfers.get_mut(transfer_id) {
            Some(t)
                if t.direction == x0x::files::TransferDirection::Sending
                    && t.remote_agent_id == sender_hex
                    && !t.status.is_terminal() =>
            {
                t.status = x0x::files::TransferStatus::Rejected;
                t.error = Some(reason.to_string());
                t.completed_at_unix_ms = Some(file_transfer_now().1);
                true
            }
            _ => false,
        }
    };
    if applied {
        send_file_control_ack(state, sender, transfer_id, CONTROL_OP_REJECT).await;
    }
}

/// Handle an incoming file chunk — append to partial file.
/// Clean up partial file and hasher state for a failed transfer.
async fn cleanup_failed_transfer(state: &Arc<AppState>, transfer_id: &str) {
    // Remove .part file
    match safe_file_transfer_part_path(&state.transfers_dir, transfer_id) {
        Ok(part_path) => {
            let _ = tokio::fs::remove_file(&part_path).await;
        }
        Err(e) => {
            tracing::warn!("Skipping partial file cleanup: {e}");
        }
    }

    // Remove hasher + any buffered out-of-order chunks
    state.receive_hashers.write().await.remove(transfer_id);
    state.pending_file_chunks.write().await.remove(transfer_id);
}

/// Timeout recovery and chunk admission share this predicate. A chunk that
/// has been admitted holds `chunk_admit_held`, so this transition does not
/// move the receive back to pending underneath that chunk.
fn revert_unconfirmed_empty_receive(transfer: &mut x0x::files::TransferState) {
    if transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.status == x0x::files::TransferStatus::InProgress
        && transfer.bytes_transferred == 0
        && !transfer.chunk_admit_held
    {
        transfer.status = x0x::files::TransferStatus::Pending;
    }
}

struct ChunkAdmission {
    expected_sequence: u64,
    max_raw_bytes: usize,
}

fn validate_chunk_bounds(
    transfer: &x0x::files::TransferState,
    transfer_id: &str,
    expected_sequence: u64,
    chunk_sequence: u64,
    chunk_data_len: usize,
) -> Option<ChunkAdmission> {
    if transfer.chunk_size == 0 || transfer.total_size == 0 {
        tracing::warn!(
            transfer_id,
            chunk_size = transfer.chunk_size,
            total_size = transfer.total_size,
            "ignoring file chunk for zero-sized or zero-chunk transfer"
        );
        return None;
    }
    if chunk_sequence < expected_sequence {
        tracing::debug!(
            transfer_id,
            sequence = chunk_sequence,
            expected_sequence,
            "ignoring duplicate/stale file chunk"
        );
        return None;
    }
    let total_chunks = x0x::files::total_chunks_for_size(transfer.total_size, transfer.chunk_size);
    if chunk_sequence >= total_chunks {
        tracing::warn!(
            transfer_id,
            sequence = chunk_sequence,
            total_chunks,
            "ignoring out-of-range file chunk before base64 decode"
        );
        return None;
    }
    if chunk_sequence > expected_sequence.saturating_add(FILE_CHUNK_WINDOW) {
        tracing::warn!(
            transfer_id,
            sequence = chunk_sequence,
            expected_sequence,
            window = FILE_CHUNK_WINDOW,
            "ignoring out-of-window file chunk before base64 decode"
        );
        return None;
    }
    let chunk_offset = chunk_sequence.checked_mul(transfer.chunk_size as u64)?;
    if chunk_offset >= transfer.total_size {
        return None;
    }
    let max_raw_u64 = (transfer.total_size - chunk_offset)
        .min(transfer.chunk_size as u64)
        .min(x0x::files::MAX_FILE_MESSAGE_PAYLOAD_BYTES as u64);
    let max_raw_bytes = usize::try_from(max_raw_u64).unwrap_or(0);
    let max_b64_len = max_raw_bytes.div_ceil(3).saturating_mul(4);
    if chunk_data_len > max_b64_len {
        tracing::warn!(
            transfer_id,
            sequence = chunk_sequence,
            encoded_len = chunk_data_len,
            max_b64_len,
            "ignoring oversized file chunk before base64 decode"
        );
        return None;
    }
    Some(ChunkAdmission {
        expected_sequence,
        max_raw_bytes,
    })
}

fn check_chunk_admission_read(
    transfer: &x0x::files::TransferState,
    sender_hex: &str,
    transfer_id: &str,
    chunk_sequence: u64,
    chunk_data_len: usize,
) -> Option<ChunkAdmission> {
    let expected_sequence = if transfer.accept_dispatched
        && transfer.status == x0x::files::TransferStatus::Pending
        && transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.remote_agent_id == sender_hex
    {
        if transfer.chunk_size > 0 {
            transfer.bytes_transferred / transfer.chunk_size as u64
        } else {
            0
        }
    } else {
        match x0x::files::receive_chunk_expected_sequence(transfer, sender_hex) {
            Ok(sequence) => sequence,
            Err(x0x::files::FileChunkValidationError::WrongSender) => {
                tracing::warn!(
                    "Chunk from wrong agent for {transfer_id}: expected {} got {sender_hex}",
                    transfer.remote_agent_id
                );
                return None;
            }
            Err(_) => {
                tracing::warn!(
                    "Ignoring chunk for transfer {transfer_id} (dir={:?} status={:?})",
                    transfer.direction,
                    transfer.status
                );
                return None;
            }
        }
    };
    validate_chunk_bounds(
        transfer,
        transfer_id,
        expected_sequence,
        chunk_sequence,
        chunk_data_len,
    )
}

/// Promote a lost-ack receive and decide whether this chunk is admissible
/// under one write lock. The admit flag stays set until the byte count moves.
async fn begin_chunk_admission(
    state: &Arc<AppState>,
    sender_hex: &str,
    transfer_id: &str,
    chunk_sequence: u64,
    chunk_data_len: usize,
) -> Option<ChunkAdmission> {
    {
        let transfers = state.file_transfers.read().await;
        let Some(transfer) = transfers.get(transfer_id) else {
            tracing::warn!("Ignoring chunk for unknown transfer {transfer_id}");
            return None;
        };
        check_chunk_admission_read(
            transfer,
            sender_hex,
            transfer_id,
            chunk_sequence,
            chunk_data_len,
        )?;
    }

    let mut transfers = state.file_transfers.write().await;
    let Some(transfer) = transfers.get_mut(transfer_id) else {
        tracing::warn!("Ignoring chunk for unknown transfer {transfer_id}");
        return None;
    };
    let admission = check_chunk_admission_read(
        transfer,
        sender_hex,
        transfer_id,
        chunk_sequence,
        chunk_data_len,
    )?;
    if transfer.accept_dispatched
        && transfer.status == x0x::files::TransferStatus::Pending
        && transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.remote_agent_id == sender_hex
    {
        transfer.status = x0x::files::TransferStatus::InProgress;
    }
    transfer.chunk_admit_held = true;
    Some(admission)
}

async fn end_chunk_admission(state: &Arc<AppState>, transfer_id: &str) {
    let mut transfers = state.file_transfers.write().await;
    if let Some(transfer) = transfers.get_mut(transfer_id) {
        transfer.chunk_admit_held = false;
    }
}

#[cfg(test)]
async fn pause_after_chunk_admission(transfer_id: &str) {
    let Some(hook) = file_route_test_hook() else {
        return;
    };
    if hook.pause_chunk_for.as_deref() != Some(transfer_id) {
        return;
    }
    hook.chunk_entered.store(true, Ordering::SeqCst);
    while !hook.chunk_release.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn handle_file_chunk(state: &Arc<AppState>, sender: &AgentId, chunk: x0x::files::FileChunk) {
    let sender_hex = hex::encode(sender.as_bytes());
    let Some(admission) = begin_chunk_admission(
        state,
        &sender_hex,
        &chunk.transfer_id,
        chunk.sequence,
        chunk.data.len(),
    )
    .await
    else {
        return;
    };
    #[cfg(test)]
    pause_after_chunk_admission(&chunk.transfer_id).await;

    if chunk.sequence > admission.expected_sequence {
        let buffer_full = {
            let pending = state.pending_file_chunks.read().await;
            pending.get(&chunk.transfer_id).is_some_and(|entry| {
                !entry.contains_key(&chunk.sequence) && entry.len() >= FILE_CHUNK_WINDOW as usize
            })
        };
        if buffer_full {
            tracing::warn!(
                transfer_id = %chunk.transfer_id,
                sequence = chunk.sequence,
                "ignoring out-of-order file chunk before base64 decode: pending buffer full"
            );
            end_chunk_admission(state, &chunk.transfer_id).await;
            return;
        }
    }

    let data = match BASE64.decode(&chunk.data) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("Chunk decode error for {}: {e}", chunk.transfer_id);
            let mut transfers = state.file_transfers.write().await;
            if let Some(t) = transfers.get_mut(&chunk.transfer_id) {
                t.status = x0x::files::TransferStatus::Failed;
                t.error = Some(format!("Chunk decode error: {e}"));
                t.completed_at_unix_ms = Some(file_transfer_now().1);
                t.chunk_admit_held = false;
            }
            drop(transfers);
            cleanup_failed_transfer(state, &chunk.transfer_id).await;
            return;
        }
    };

    if data.len() > admission.max_raw_bytes {
        tracing::warn!(
            transfer_id = %chunk.transfer_id,
            sequence = chunk.sequence,
            decoded_len = data.len(),
            max_raw_bytes = admission.max_raw_bytes,
            "ignoring file chunk exceeding remaining transfer or chunk size"
        );
        end_chunk_admission(state, &chunk.transfer_id).await;
        return;
    }

    if chunk.sequence > admission.expected_sequence {
        let buffered = {
            let mut pending = state.pending_file_chunks.write().await;
            let entry = pending.entry(chunk.transfer_id.clone()).or_default();
            if !entry.contains_key(&chunk.sequence) && entry.len() >= FILE_CHUNK_WINDOW as usize {
                tracing::warn!(
                    transfer_id = %chunk.transfer_id,
                    sequence = chunk.sequence,
                    buffered = entry.len(),
                    "ignoring out-of-order file chunk: pending buffer full"
                );
                false
            } else {
                if entry.insert(chunk.sequence, data).is_some() {
                    tracing::debug!(
                        transfer_id = %chunk.transfer_id,
                        sequence = chunk.sequence,
                        "replaced buffered out-of-order file chunk"
                    );
                } else {
                    tracing::debug!(
                        transfer_id = %chunk.transfer_id,
                        sequence = chunk.sequence,
                        expected_sequence = admission.expected_sequence,
                        "buffered out-of-order file chunk"
                    );
                }
                true
            }
        };
        // Ack even for buffered chunks: it lets the sender's window advance.
        // The chunk is stored, so admission no longer blocks timeout recovery.
        end_chunk_admission(state, &chunk.transfer_id).await;
        if buffered {
            send_chunk_ack(state, sender, &chunk.transfer_id, chunk.sequence).await;
        }
        return;
    }

    let chunk_seq = chunk.sequence;
    if let Err(e) = apply_ready_file_chunks(state, &chunk.transfer_id, chunk.sequence, data).await {
        tracing::error!("File chunk apply failed for {}: {e}", chunk.transfer_id);
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(&chunk.transfer_id) {
            t.status = x0x::files::TransferStatus::Failed;
            t.error = Some(e);
            t.completed_at_unix_ms = Some(file_transfer_now().1);
            t.chunk_admit_held = false;
        }
        drop(transfers);
        cleanup_failed_transfer(state, &chunk.transfer_id).await;
        return;
    }

    // Successful apply — ack the chunk so the sender's in-flight window
    // can advance. Ack carries this chunk's sequence; if `apply_ready_file_chunks`
    // drained additional buffered chunks above this one, those were already
    // acked when they arrived (out-of-order buffer path above).
    send_chunk_ack(state, sender, &chunk.transfer_id, chunk_seq).await;
}

/// Send a `FileMessage::ChunkAck` back to the sender. Failures to send the
/// ack are logged but not propagated — the sender's ack-wait timeout will
/// surface a stuck transfer if too many acks go missing.
async fn send_chunk_ack(state: &Arc<AppState>, sender: &AgentId, transfer_id: &str, sequence: u64) {
    let ack = x0x::files::FileMessage::ChunkAck {
        transfer_id: transfer_id.to_string(),
        sequence,
    };
    if let Err(e) = send_file_message(state, sender, &ack).await {
        tracing::warn!(transfer_id, sequence, "failed to send file chunk ack: {e}");
    }
}

async fn apply_ready_file_chunks(
    state: &Arc<AppState>,
    transfer_id: &str,
    first_sequence: u64,
    first_data: Vec<u8>,
) -> std::result::Result<(), String> {
    use tokio::io::AsyncWriteExt;

    let part_path = safe_file_transfer_part_path(&state.transfers_dir, transfer_id)?;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&part_path)
        .await
        .map_err(|e| format!("Cannot write chunk: {e}"))?;

    let mut sequence = first_sequence;
    let mut data = first_data;

    loop {
        let (expected_sequence, new_total, total_size) = {
            let transfers = state.file_transfers.read().await;
            let t = transfers
                .get(transfer_id)
                .ok_or_else(|| "transfer disappeared during chunk apply".to_string())?;
            let expected = if t.chunk_size > 0 {
                t.bytes_transferred / t.chunk_size as u64
            } else {
                0
            };
            if sequence != expected {
                return Err(format!(
                    "Out-of-order chunk: expected {} got {}",
                    expected, sequence
                ));
            }
            let new_total = t.bytes_transferred + data.len() as u64;
            if new_total > t.total_size {
                return Err(format!(
                    "Received data exceeds declared file size: {} + {} > {}",
                    t.bytes_transferred,
                    data.len(),
                    t.total_size
                ));
            }
            (expected, new_total, t.total_size)
        };

        file.write_all(&data)
            .await
            .map_err(|e| format!("Write failed: {e}"))?;

        {
            let mut hashers = state.receive_hashers.write().await;
            hashers
                .entry(transfer_id.to_string())
                .or_insert_with(Sha256::new)
                .update(&data);
        }

        let maybe_expected_sha256 = {
            let mut transfers = state.file_transfers.write().await;
            let t = transfers
                .get_mut(transfer_id)
                .ok_or_else(|| "transfer disappeared while updating progress".to_string())?;
            t.bytes_transferred = new_total;
            t.chunk_admit_held = false;
            if t.bytes_transferred == t.total_size {
                Some(t.sha256.clone())
            } else {
                None
            }
        };

        if let Some(expected_sha256) = maybe_expected_sha256 {
            finalize_received_transfer(state, transfer_id, &expected_sha256).await;
            return Ok(());
        }

        let next_sequence = expected_sequence + 1;
        let maybe_buffered = {
            let mut pending = state.pending_file_chunks.write().await;
            let next = pending
                .get_mut(transfer_id)
                .and_then(|buffer| buffer.remove(&next_sequence));
            let empty = pending
                .get(transfer_id)
                .is_some_and(std::collections::BTreeMap::is_empty);
            if empty {
                pending.remove(transfer_id);
            }
            next
        };

        match maybe_buffered {
            Some(next) => {
                sequence = next_sequence;
                data = next;
            }
            None => {
                if new_total < total_size {
                    return Ok(());
                }
                return Ok(());
            }
        }
    }
}

async fn finalize_received_transfer(
    state: &Arc<AppState>,
    transfer_id: &str,
    expected_sha256: &str,
) {
    let part_path = match safe_file_transfer_part_path(&state.transfers_dir, transfer_id) {
        Ok(path) => path,
        Err(e) => {
            tracing::error!("Cannot finalize received transfer: {e}");
            let mut transfers = state.file_transfers.write().await;
            if let Some(t) = transfers.get_mut(transfer_id) {
                t.status = x0x::files::TransferStatus::Failed;
                t.error = Some(e);
                t.completed_at_unix_ms = Some(file_transfer_now().1);
            }
            return;
        }
    };

    let computed_hash = {
        let mut hashers = state.receive_hashers.write().await;
        match hashers.remove(transfer_id) {
            Some(hasher) => hex::encode(hasher.finalize()),
            None => {
                tracing::error!("No hasher found for transfer {transfer_id}");
                let mut transfers = state.file_transfers.write().await;
                if let Some(t) = transfers.get_mut(transfer_id) {
                    t.status = x0x::files::TransferStatus::Failed;
                    t.error = Some("No hash state found".to_string());
                    t.completed_at_unix_ms = Some(file_transfer_now().1);
                }
                return;
            }
        }
    };

    if computed_hash != expected_sha256 {
        tracing::error!(
            "SHA-256 mismatch for {transfer_id}: expected {} got {}",
            expected_sha256,
            computed_hash
        );
        let _ = tokio::fs::remove_file(&part_path).await;
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            t.status = x0x::files::TransferStatus::Failed;
            t.error = Some(format!(
                "SHA-256 mismatch: expected {} got {}",
                expected_sha256, computed_hash
            ));
            t.completed_at_unix_ms = Some(file_transfer_now().1);
        }
        return;
    }

    let raw_filename = {
        let transfers = state.file_transfers.read().await;
        transfers
            .get(transfer_id)
            .map(|t| t.filename.clone())
            .unwrap_or_else(|| transfer_id.to_string())
    };
    let filename = x0x::files::received_file_output_name(transfer_id, &raw_filename);

    let final_path = state.transfers_dir.join(&filename);
    if let Err(e) = tokio::fs::rename(&part_path, &final_path).await {
        tracing::error!("Failed to rename part file: {e}");
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            t.status = x0x::files::TransferStatus::Failed;
            t.error = Some(format!("Failed to finalize file: {e}"));
            t.completed_at_unix_ms = Some(file_transfer_now().1);
        }
        return;
    }

    {
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            t.status = x0x::files::TransferStatus::Complete;
            t.output_path = Some(final_path.to_string_lossy().to_string());
            t.completed_at_unix_ms = Some(file_transfer_now().1);
        }
    }
    state.pending_file_chunks.write().await.remove(transfer_id);

    let _ = state.broadcast_tx.send(SseEvent {
        event_type: "file:complete".to_string(),
        data: serde_json::json!({
            "transfer_id": transfer_id,
            "filename": filename,
            "sha256": computed_hash,
            "path": final_path.to_string_lossy(),
        }),
    });

    tracing::info!(
        "File transfer complete (receiver): {} -> {}",
        transfer_id,
        final_path.display()
    );
}

/// Handle a file-complete message — verify SHA-256 and finalize.
async fn handle_file_complete(
    state: &Arc<AppState>,
    sender: &AgentId,
    complete: x0x::files::FileComplete,
) {
    tracing::info!("File complete received: {}", complete.transfer_id);

    let sender_hex = hex::encode(sender.as_bytes());

    // Validate: transfer must exist, be receiving, be InProgress,
    // and the sender must match the original offer's remote_agent_id.
    // If the sender's complete arrives before the last chunk is processed,
    // defer finalization — the chunk handler will finalize as soon as the
    // declared byte count has been received.
    let (expected_sha256, bytes_transferred, total_size) = {
        let transfers = state.file_transfers.read().await;
        match transfers.get(&complete.transfer_id) {
            Some(t)
                if t.direction == x0x::files::TransferDirection::Receiving
                    && t.status == x0x::files::TransferStatus::InProgress =>
            {
                if t.remote_agent_id != sender_hex {
                    tracing::warn!(
                        "Complete from wrong agent for {}: expected {} got {sender_hex}",
                        complete.transfer_id,
                        t.remote_agent_id
                    );
                    return;
                }
                (t.sha256.clone(), t.bytes_transferred, t.total_size)
            }
            Some(t) => {
                tracing::warn!(
                    "Ignoring complete for transfer {} (dir={:?} status={:?})",
                    complete.transfer_id,
                    t.direction,
                    t.status
                );
                return;
            }
            None => {
                tracing::warn!(
                    "Ignoring complete for unknown transfer {}",
                    complete.transfer_id
                );
                return;
            }
        }
    };

    if bytes_transferred < total_size {
        tracing::info!(
            transfer_id = %complete.transfer_id,
            bytes_transferred,
            total_size,
            "file complete arrived before final chunk; deferring finalize until declared bytes are received"
        );
        return;
    }

    finalize_received_transfer(state, &complete.transfer_id, &expected_sha256).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Inert: only DirectMessage construction and JSON decoding; no agent,
    // AppState, tasks, sockets, filesystem writes, or daemon startup.
    #[test]
    fn n19_file_frames_require_verified_sender() {
        let sender = AgentId([0x19; 32]);
        let machine = x0x::identity::MachineId([0x20; 32]);
        let frames = [
            serde_json::json!({"type": "file-offer", "transfer_id": "id", "filename": "file", "size": 1, "sha256": "hash", "chunk_size": 1, "total_chunks": 1}),
            serde_json::json!({"type": "file-chunk", "transfer_id": "id", "sequence": 0, "data": "eA=="}),
            serde_json::json!({"type": "file-complete", "transfer_id": "id", "sha256": "hash"}),
            serde_json::json!({"type": "file-accept", "transfer_id": "id"}),
            serde_json::json!({"type": "file-reject", "transfer_id": "id", "reason": "no"}),
            serde_json::json!({"type": "file-chunk-ack", "transfer_id": "id", "sequence": 0}),
            serde_json::json!({"type": "file-control-ack", "transfer_id": "id", "op": "offer"}),
        ];
        for frame in frames {
            let payload = serde_json::to_vec(&frame).expect("serialize frame");
            let mut message = x0x::direct::DirectMessage::new(sender, machine, payload);
            // A raw peer claiming a known sender cannot enter ANY transfer arm.
            assert!(
                decode_file_message(&message).is_none(),
                "unverified {} must not be attributed to its claimed sender",
                frame["type"]
            );
            message.verified = true;
            let (accepted_sender, accepted) = decode_file_message(&message)
                .expect("verified frame must still reach the consumer");
            assert_eq!(*accepted_sender, sender);
            assert_eq!(
                serde_json::to_value(accepted).expect("serialize accepted"),
                frame
            );
        }
        let malformed = x0x::direct::DirectMessage::new_verified(
            sender,
            machine,
            b"not json".to_vec(),
            true,
            None,
        );
        assert!(decode_file_message(&malformed).is_none());
    }

    #[test]
    fn safe_file_transfer_id_accepts_canonical_uuid() {
        let transfer_id = uuid::Uuid::new_v4().to_string();
        assert!(is_safe_file_transfer_id(&transfer_id));

        let transfers_dir = PathBuf::from("/tmp/x0x-transfers");
        let part_path = safe_file_transfer_part_path(&transfers_dir, &transfer_id);
        assert_eq!(
            part_path,
            Ok(transfers_dir.join(format!("{transfer_id}.part")))
        );
    }

    #[test]
    fn safe_file_transfer_id_rejects_path_traversal_and_noncanonical_ids() {
        let uuid = uuid::Uuid::new_v4().to_string();
        let invalid_ids = vec![
            "../../escape".to_string(),
            "../escape".to_string(),
            "subdir/file".to_string(),
            r"subdir\file".to_string(),
            "..".to_string(),
            String::new(),
            uuid.to_uppercase(),
            format!("urn:uuid:{uuid}"),
            format!("{{{uuid}}}"),
        ];

        for transfer_id in invalid_ids {
            assert!(!is_safe_file_transfer_id(&transfer_id));
            assert!(
                safe_file_transfer_part_path(FsPath::new("/tmp/x0x-transfers"), &transfer_id)
                    .is_err()
            );
        }
    }

    #[test]
    fn control_ack_slot_accepts_only_the_addressed_peer() {
        let peer = x0x::identity::AgentId([1; 32]);
        let other = x0x::identity::AgentId([2; 32]);
        let slot = FileChunkAckSlot::expecting(peer);
        assert!(slot.accepts_sender(&peer));
        assert!(!slot.accepts_sender(&other));
        let chunk_slot = FileChunkAckSlot::new();
        assert!(chunk_slot.accepts_sender(&other));
    }

    #[test]
    fn file_chunk_ack_slot_records_max() {
        let slot = FileChunkAckSlot::new();
        assert_eq!(slot.last_acked.load(Ordering::SeqCst), u64::MAX);
        slot.record_ack(5);
        assert_eq!(slot.last_acked.load(Ordering::SeqCst), 5);
        // Older sequence does not regress the high-watermark.
        slot.record_ack(3);
        assert_eq!(slot.last_acked.load(Ordering::SeqCst), 5);
        // Higher sequence advances it.
        slot.record_ack(9);
        assert_eq!(slot.last_acked.load(Ordering::SeqCst), 9);
    }

    #[tokio::test]
    async fn wait_for_chunk_window_does_not_block_inside_window() {
        let slot = FileChunkAckSlot::new();
        // For chunks 0..FILE_CHUNK_WINDOW the window isn't saturated yet.
        for n in 0..FILE_CHUNK_WINDOW {
            wait_for_chunk_window(&slot, n)
                .await
                .expect("must return Ok inside the window");
        }
    }

    #[tokio::test]
    async fn wait_for_chunk_window_releases_when_ack_arrives() {
        let slot = Arc::new(FileChunkAckSlot::new());
        // Sending chunk N=FILE_CHUNK_WINDOW requires ack of chunk 0.
        let n = FILE_CHUNK_WINDOW;
        let waiter_slot = Arc::clone(&slot);
        let waiter = tokio::spawn(async move { wait_for_chunk_window(&waiter_slot, n).await });

        // Give the waiter a chance to park, then deliver the ack.
        tokio::time::sleep(Duration::from_millis(50)).await;
        slot.record_ack(0);

        let res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must release before the test timeout")
            .expect("waiter task did not panic");
        res.expect("must succeed once ack >= n - WINDOW arrives");
    }

    #[tokio::test]
    async fn wait_for_final_acks_returns_when_last_seq_acked() {
        let slot = Arc::new(FileChunkAckSlot::new());
        let waiter_slot = Arc::clone(&slot);
        let waiter = tokio::spawn(async move { wait_for_final_acks(&waiter_slot, 100).await });

        tokio::time::sleep(Duration::from_millis(50)).await;
        slot.record_ack(99); // not enough
        tokio::time::sleep(Duration::from_millis(50)).await;
        slot.record_ack(100); // exact match — must release

        let res = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter must release before the test timeout")
            .expect("waiter task did not panic");
        res.expect("must succeed once ack >= last_seq arrives");
    }

    #[test]
    fn file_transfer_control_messages_are_acked_but_chunks_are_windowed() {
        let control = file_transfer_control_send_config();
        assert!(control.prefer_raw_quic_if_connected);
        // #2187: file transfer dials for its preferred raw attempt.
        assert!(control.dial_for_raw_quic);
        assert!(!control.stop_fallback_on_raw_error);
        assert_eq!(
            control.raw_quic_receive_ack_timeout,
            Some(Duration::from_secs(8))
        );

        let chunk = file_transfer_send_config();
        assert!(chunk.prefer_raw_quic_if_connected);
        // #2187: file transfer dials for its preferred raw attempt.
        assert!(chunk.dial_for_raw_quic);
        assert!(!chunk.stop_fallback_on_raw_error);
        assert_eq!(
            chunk.raw_quic_receive_ack_timeout,
            Some(Duration::from_secs(8))
        );
    }

    fn empty_hook_notify() -> Arc<tokio::sync::Notify> {
        Arc::new(tokio::sync::Notify::new())
    }

    fn hook_flag() -> Arc<std::sync::atomic::AtomicBool> {
        Arc::new(std::sync::atomic::AtomicBool::new(false))
    }

    async fn wait_for_flag(flag: &std::sync::atomic::AtomicBool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !flag.load(Ordering::SeqCst) {
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for file-route test hook");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn route_state() -> (Arc<AppState>, tempfile::TempDir) {
        super::super::named_groups::tests::secure_endpoint_test_state()
            .await
            .expect("file route test state")
    }

    /// v0.47.0 `CapabilityRegistry::current` before bit 3 existed.
    fn v047_registry_bits() -> u64 {
        x0x::dm::CapabilityRegistry::SHARE_GRANT_V1
            | x0x::dm::CapabilityRegistry::PREDECESSOR_OFFER_V1
            | x0x::dm::CapabilityRegistry::PEER_EVIDENCE_V1
    }

    fn advertise_registry(state: &AppState, peer: x0x::identity::AgentId, bits: u64) {
        let mut capabilities = x0x::dm::DmCapabilities::v1_gossip_ready(vec![9; 16]);
        capabilities.application_registry = x0x::dm::CapabilityRegistry { version: 1, bits };
        assert!(
            state.agent.capability_store().insert(
                peer,
                x0x::identity::MachineId([4; 32]),
                capabilities,
                x0x::dm_capability::now_unix_ms(),
            ),
            "verified capability advert"
        );
    }

    #[tokio::test]
    async fn forged_chunk_ack_does_not_complete_control_waiter() {
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([7; 32]);
        let other = x0x::identity::AgentId([8; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let key = control_ack_key(CONTROL_OP_OFFER, &transfer_id);
        let control = register_control_waiter(&state, &peer, &key).await;
        let chunk_slot = Arc::new(FileChunkAckSlot::new());
        state
            .file_chunk_acks
            .write()
            .await
            .insert(transfer_id.clone(), Arc::clone(&chunk_slot));

        handle_file_message(
            &state,
            &peer,
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: key.clone(),
                sequence: 0,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert_eq!(
            control.last_acked.load(Ordering::SeqCst),
            u64::MAX,
            "a chunk ack must not complete a control waiter"
        );

        handle_file_message(
            &state,
            &other,
            None,
            x0x::files::FileMessage::ControlAck {
                transfer_id: transfer_id.clone(),
                op: CONTROL_OP_OFFER.to_string(),
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert_eq!(control.last_acked.load(Ordering::SeqCst), u64::MAX);

        handle_file_message(
            &state,
            &peer,
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: transfer_id.clone(),
                sequence: 4,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert_eq!(chunk_slot.last_acked.load(Ordering::SeqCst), 4);
        assert_eq!(control.last_acked.load(Ordering::SeqCst), u64::MAX);

        handle_file_message(
            &state,
            &peer,
            None,
            x0x::files::FileMessage::ControlAck {
                transfer_id,
                op: CONTROL_OP_OFFER.to_string(),
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert_eq!(control.last_acked.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn concurrent_control_waits_share_one_slot() {
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([3; 32]);
        let key = control_ack_key(CONTROL_OP_ACCEPT, "same-accept");
        let first = register_control_waiter(&state, &peer, &key).await;
        let second = register_control_waiter(&state, &peer, &key).await;
        assert!(
            Arc::ptr_eq(&first, &second),
            "a second accept must join the live slot"
        );
        assert_eq!(first.waiters.load(Ordering::SeqCst), 2);

        let first_wait = {
            let slot = Arc::clone(&first);
            tokio::spawn(async move { wait_for_control_ack(&slot).await })
        };
        let second_wait = {
            let slot = Arc::clone(&second);
            tokio::spawn(async move { wait_for_control_ack(&slot).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        first.record_ack(0);
        let first_result = tokio::time::timeout(Duration::from_secs(2), first_wait)
            .await
            .expect("first wait")
            .expect("first task");
        let second_result = tokio::time::timeout(Duration::from_secs(2), second_wait)
            .await
            .expect("second wait")
            .expect("second task");
        first_result.expect("joined slot receives the ack");
        second_result.expect("joined slot receives the ack");

        release_control_waiter(&state, &key, &first).await;
        assert!(state.file_chunk_acks.read().await.contains_key(&key));
        release_control_waiter(&state, &key, &second).await;
        assert!(!state.file_chunk_acks.read().await.contains_key(&key));
    }

    #[tokio::test]
    async fn control_waiter_timeout_release_keeps_the_live_slot() {
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([5; 32]);
        let key = control_ack_key(CONTROL_OP_ACCEPT, "live-accept");
        let timed_out = register_control_waiter(&state, &peer, &key).await;
        let live = register_control_waiter(&state, &peer, &key).await;
        assert!(Arc::ptr_eq(&timed_out, &live));

        let waiting = {
            let slot = Arc::clone(&live);
            tokio::spawn(async move { wait_for_control_ack(&slot).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The accept timeout path releases only the caller that finished.
        release_control_waiter(&state, &key, &timed_out).await;
        let current = state
            .file_chunk_acks
            .read()
            .await
            .get(&key)
            .cloned()
            .expect("live waiter must keep the map entry");
        assert!(Arc::ptr_eq(&current, &live));

        live.record_ack(0);
        tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("live wait")
            .expect("live task")
            .expect("ack still completes the remaining waiter");
        release_control_waiter(&state, &key, &live).await;
        assert!(!state.file_chunk_acks.read().await.contains_key(&key));
    }

    #[tokio::test]
    async fn chunk_admission_holds_while_accept_wait_expires() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        tokio::fs::create_dir_all(&state.transfers_dir)
            .await
            .expect("transfers dir");
        let sender = x0x::identity::AgentId([6; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let payload = b"test";
        let sha256 = hex::encode(Sha256::digest(payload));
        state.file_transfers.write().await.insert(
            transfer_id.clone(),
            x0x::files::TransferState {
                transfer_id: transfer_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: hex::encode(sender.as_bytes()),
                filename: "note.txt".to_string(),
                total_size: payload.len() as u64,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::Pending,
                sha256,
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: true,
                chunk_admit_held: false,
            },
        );
        let chunk_entered = hook_flag();
        let chunk_release = hook_flag();
        let entered = Arc::clone(&chunk_entered);
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: Some(transfer_id.clone()),
            chunk_entered,
            chunk_release: Arc::clone(&chunk_release),
        });
        let state_for_chunk = Arc::clone(&state);
        let chunk_id = transfer_id.clone();
        let chunk_task = tokio::spawn(async move {
            handle_file_chunk(
                &state_for_chunk,
                &sender,
                x0x::files::FileChunk {
                    transfer_id: chunk_id,
                    sequence: 0,
                    data: BASE64.encode(payload),
                },
            )
            .await;
        });
        wait_for_flag(&entered).await;
        {
            let mut transfers = state.file_transfers.write().await;
            let transfer = transfers
                .get_mut(&transfer_id)
                .expect("transfer remains during the pause");
            assert!(transfer.chunk_admit_held);
            assert_eq!(transfer.status, x0x::files::TransferStatus::InProgress);
            assert_eq!(transfer.bytes_transferred, 0);
            revert_unconfirmed_empty_receive(transfer);
            assert_eq!(
                transfer.status,
                x0x::files::TransferStatus::InProgress,
                "accept timeout must not return an admitted chunk to pending"
            );
        }
        chunk_release.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(5), chunk_task)
            .await
            .expect("chunk task")
            .expect("chunk task join");
        let transfer = state
            .file_transfers
            .read()
            .await
            .get(&transfer_id)
            .cloned()
            .expect("transfer after chunk");
        assert_eq!(transfer.bytes_transferred, payload.len() as u64);
        assert_eq!(transfer.status, x0x::files::TransferStatus::Complete);
        assert!(!transfer.chunk_admit_held);
    }

    #[tokio::test]
    async fn control_ack_wait_ends_on_shutdown_when_ack_is_withheld() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([4; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let key = control_ack_key(CONTROL_OP_ACCEPT, &transfer_id);
        let held = register_control_waiter(&state, &peer, &key).await;
        advertise_registry(&state, peer, x0x::dm::CapabilityRegistry::current().bits);
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        let state_for_send = Arc::clone(&state);
        let send_id = transfer_id.clone();
        let send = tokio::spawn(async move {
            send_file_message(
                &state_for_send,
                &peer,
                &x0x::files::FileMessage::Accept {
                    transfer_id: send_id,
                },
            )
            .await
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while held.waiters.load(Ordering::SeqCst) < 2 {
            if tokio::time::Instant::now() >= deadline {
                panic!("second accept did not join the control waiter");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        state.shutdown_started.cancel();
        let error = tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .expect("shutdown must not wait out the withheld ack")
            .expect("send task")
            .expect_err("withheld ack during shutdown is not success");
        assert!(error.contains("shutting down"), "{error}");
        assert!(
            state.file_chunk_acks.read().await.contains_key(&key),
            "shutdown must release only the cancelled caller"
        );
        assert_eq!(held.waiters.load(Ordering::SeqCst), 1);
        release_control_waiter(&state, &key, &held).await;
        assert!(!state.file_chunk_acks.read().await.contains_key(&key));
    }

    #[tokio::test]
    async fn control_delivery_selects_shutdown() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([9; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let key = control_ack_key(CONTROL_OP_OFFER, &transfer_id);
        advertise_registry(&state, peer, x0x::dm::CapabilityRegistry::current().bits);
        let entered = hook_flag();
        let gate = empty_hook_notify();
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: false,
            fail_egress: false,
            sent_messages: None,
            egress_gate: Some(Arc::clone(&gate)),
            egress_entered: Arc::clone(&entered),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        let state_for_send = Arc::clone(&state);
        let send_id = transfer_id.clone();
        let send = tokio::spawn(async move {
            send_file_message(
                &state_for_send,
                &peer,
                &x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                    transfer_id: send_id,
                    filename: "a.bin".to_string(),
                    size: 1,
                    sha256: "abc".to_string(),
                    chunk_size: 32,
                    total_chunks: 1,
                }),
            )
            .await
        });
        wait_for_flag(&entered).await;
        state.shutdown_started.cancel();
        let error = tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .expect("shutdown during delivery")
            .expect("send task")
            .expect_err("delivery must stop on shutdown");
        assert!(error.contains("shutting down"), "{error}");
        assert!(
            !state.file_chunk_acks.read().await.contains_key(&key),
            "the only caller must drop its slot on shutdown"
        );
        gate.notify_waiters();
    }

    #[tokio::test]
    async fn v047_peer_without_file_control_bit_keeps_a_stored_offer() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([11; 32]);
        advertise_registry(&state, peer, v047_registry_bits());
        assert_eq!(
            state.agent.capability_store().verified_registry_supports(
                &peer,
                x0x::dm::CapabilityRegistry::FILE_CONTROL_ACK_V1,
            ),
            Some(false),
            "a v0.47.0 advert must not advertise bit 3"
        );
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        let response = tokio::time::timeout(
            Duration::from_secs(2),
            file_send_handler(
                State(Arc::clone(&state)),
                Json(serde_json::json!({
                    "agent_id": hex::encode(peer.as_bytes()),
                    "filename": "old-peer.bin",
                    "size": 4,
                    "sha256": "abc",
                })),
            ),
        )
        .await
        .expect("a peer that does not advertise the bit must not wait for file-control-ack")
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let transfer = state
            .file_transfers
            .read()
            .await
            .values()
            .find(|transfer| transfer.filename == "old-peer.bin")
            .cloned()
            .expect("local send");
        assert_eq!(transfer.status, x0x::files::TransferStatus::Pending);
        assert!(transfer.error.is_none());
        assert!(
            state
                .file_chunk_acks
                .read()
                .await
                .keys()
                .all(|key| !key.starts_with("ctrl:")),
            "the old path must not register a control waiter"
        );
    }

    #[tokio::test]
    async fn peer_that_advertises_file_control_bit_waits_for_the_ack() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([12; 32]);
        advertise_registry(&state, peer, x0x::dm::CapabilityRegistry::current().bits);
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        let state_for_send = Arc::clone(&state);
        let send = tokio::spawn(async move {
            file_send_handler(
                State(state_for_send),
                Json(serde_json::json!({
                    "agent_id": hex::encode(peer.as_bytes()),
                    "filename": "new-peer.bin",
                    "size": 4,
                    "sha256": "abc",
                })),
            )
            .await
            .into_response()
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let transfer_id = loop {
            let slots = state.file_chunk_acks.read().await;
            if let Some(key) = slots.keys().find(|key| key.starts_with("ctrl:offer:")) {
                break key.trim_start_matches("ctrl:offer:").to_string();
            }
            drop(slots);
            if tokio::time::Instant::now() >= deadline {
                panic!("a peer that advertises bit 3 must wait for file-control-ack");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        handle_file_message(
            &state,
            &peer,
            None,
            x0x::files::FileMessage::ControlAck {
                transfer_id: transfer_id.clone(),
                op: CONTROL_OP_OFFER.to_string(),
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        let response = tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .expect("ack must release the waiter")
            .expect("send task");
        assert_eq!(response.status(), StatusCode::OK);
        let transfer = state
            .file_transfers
            .read()
            .await
            .get(&transfer_id)
            .cloned()
            .expect("local send");
        assert_eq!(transfer.status, x0x::files::TransferStatus::Pending);
        assert!(transfer.error.is_none());
    }

    #[tokio::test]
    async fn control_ack_is_sent_unless_a_verified_advert_lacks_the_bit() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let unknown = x0x::identity::AgentId([13; 32]);
        let old = x0x::identity::AgentId([14; 32]);
        let current = x0x::identity::AgentId([15; 32]);
        advertise_registry(&state, old, v047_registry_bits());
        advertise_registry(&state, current, x0x::dm::CapabilityRegistry::current().bits);
        let entered = hook_flag();
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: Arc::clone(&entered),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });

        send_file_control_ack(&state, &unknown, "id", CONTROL_OP_OFFER).await;
        assert!(
            entered.load(Ordering::SeqCst),
            "no verified advert still sends the frame"
        );

        entered.store(false, Ordering::SeqCst);
        send_file_control_ack(&state, &old, "id", CONTROL_OP_OFFER).await;
        assert!(
            !entered.load(Ordering::SeqCst),
            "a v0.47.0 advert must not receive file-control-ack"
        );

        send_file_control_ack(&state, &current, "id", CONTROL_OP_OFFER).await;
        assert!(
            entered.load(Ordering::SeqCst),
            "a peer that advertises bit 3 must receive file-control-ack"
        );
    }

    #[tokio::test]
    async fn reject_with_required_bit_fails_when_ack_is_withheld() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([16; 32]);
        advertise_registry(&state, peer, x0x::dm::CapabilityRegistry::current().bits);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            transfer_id.clone(),
            x0x::files::TransferState {
                transfer_id: transfer_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "reject-me.bin".to_string(),
                total_size: 4,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::Pending,
                sha256: "abc".to_string(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        let response = tokio::time::timeout(
            Duration::from_secs(12),
            file_reject_handler(State(Arc::clone(&state)), Path(transfer_id.clone()), None),
        )
        .await
        .expect("a withheld ack must fail inside the control wait")
        .into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("reject body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("reject json");
        assert_eq!(body["ok"], false, "{body}");
        let transfer = state
            .file_transfers
            .read()
            .await
            .get(&transfer_id)
            .cloned()
            .expect("local receive");
        assert_eq!(
            transfer.status,
            x0x::files::TransferStatus::Rejected,
            "the local rejection stays"
        );
    }

    async fn json_body(response: axum::response::Response) -> (StatusCode, serde_json::Value) {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("response body");
        let json = serde_json::from_slice(&bytes).expect("response json");
        (status, json)
    }

    #[tokio::test]
    async fn issue2581_file_correlation_passes_under_transfer_table_write_contention() {
        let (state, _dir) = route_state().await;
        let stranger = x0x::identity::AgentId([0x21; 32]);
        let stranger_hex = hex::encode(stranger.as_bytes());
        let send_id = uuid::Uuid::new_v4().to_string();
        let recv_id = uuid::Uuid::new_v4().to_string();
        {
            let mut transfers = state.file_transfers.write().await;
            transfers.insert(
                send_id.clone(),
                x0x::files::TransferState {
                    transfer_id: send_id.clone(),
                    direction: x0x::files::TransferDirection::Sending,
                    remote_agent_id: stranger_hex.clone(),
                    filename: "send.bin".to_string(),
                    total_size: 4,
                    bytes_transferred: 0,
                    status: x0x::files::TransferStatus::Pending,
                    sha256: "00".to_string(),
                    error: None,
                    started_at: 0,
                    started_at_unix_ms: 0,
                    completed_at_unix_ms: None,
                    source_path: None,
                    output_path: None,
                    chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                    total_chunks: 1,
                    accept_dispatched: false,
                    chunk_admit_held: false,
                },
            );
            transfers.insert(
                recv_id.clone(),
                x0x::files::TransferState {
                    transfer_id: recv_id.clone(),
                    direction: x0x::files::TransferDirection::Receiving,
                    remote_agent_id: stranger_hex,
                    filename: "recv.bin".to_string(),
                    total_size: 4,
                    bytes_transferred: 0,
                    status: x0x::files::TransferStatus::InProgress,
                    sha256: "00".to_string(),
                    error: None,
                    started_at: 0,
                    started_at_unix_ms: 0,
                    completed_at_unix_ms: None,
                    source_path: None,
                    output_path: None,
                    chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                    total_chunks: 1,
                    accept_dispatched: true,
                    chunk_admit_held: false,
                },
            );
        }

        let index = state.file_transfers.correlation_index();
        let write_guard = state.file_transfers.write().await;
        let queued_state = Arc::clone(&state);
        let waiter_entered = hook_flag();
        let waiter_entered_bg = Arc::clone(&waiter_entered);
        let queued_writer = tokio::spawn(async move {
            waiter_entered_bg.store(true, Ordering::SeqCst);
            let _w = queued_state.file_transfers.write().await;
        });
        wait_for_flag(&waiter_entered).await;
        tokio::task::yield_now().await;

        let now = std::time::Instant::now();
        for (label, payload) in [
            (
                "accept",
                serde_json::to_vec(&x0x::files::FileMessage::Accept {
                    transfer_id: send_id.clone(),
                })
                .unwrap(),
            ),
            (
                "chunk_ack",
                serde_json::to_vec(&x0x::files::FileMessage::ChunkAck {
                    transfer_id: send_id,
                    sequence: 0,
                })
                .unwrap(),
            ),
            (
                "chunk",
                serde_json::to_vec(&x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: recv_id.clone(),
                    sequence: 0,
                    data: String::new(),
                }))
                .unwrap(),
            ),
            (
                "complete",
                serde_json::to_vec(&x0x::files::FileMessage::Complete(
                    x0x::files::FileComplete {
                        transfer_id: recv_id,
                        sha256: "00".to_string(),
                    },
                ))
                .unwrap(),
            ),
        ] {
            assert!(
                x0x::files::correlate_file_continuation(&index, &stranger, &payload, now),
                "{label} must correlate even while file_transfers is write-locked and has a queued writer"
            );
        }

        drop(write_guard);
        queued_writer.await.expect("queued writer");
    }

    #[tokio::test]
    async fn issue2581_stranger_file_requests_queue_and_routes() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        let mut sse_rx = state.broadcast_tx.subscribe();

        let stranger = x0x::identity::AgentId([0x31; 32]);
        let stranger_hex = hex::encode(stranger.as_bytes());
        let other = x0x::identity::AgentId([0x32; 32]);
        let req_id = uuid::Uuid::new_v4().to_string();

        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: req_id.clone(),
                filename: "stranger.bin".to_string(),
                size: 128,
                sha256: "aa".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;

        let ev = sse_rx.try_recv().expect("SSE event emitted");
        assert_eq!(ev.event_type, "file:request");
        assert_eq!(ev.data["transfer_id"], req_id);

        let (_, reqs_body) = json_body(
            file_requests_handler(State(Arc::clone(&state)))
                .await
                .into_response(),
        )
        .await;
        assert_eq!(reqs_body["count"], 1);
        assert_eq!(reqs_body["requests"][0]["transfer_id"], req_id);
        assert_eq!(reqs_body["requests"][0]["remote_agent_id"], stranger_hex);

        let (_, tx_body) = json_body(
            file_transfers_handler(State(Arc::clone(&state)))
                .await
                .into_response(),
        )
        .await;
        assert_eq!(tx_body["transfers"].as_array().unwrap().len(), 0);
        let (tx_status, _) = json_body(
            file_transfer_status_handler(State(Arc::clone(&state)), Path(req_id.clone()))
                .await
                .into_response(),
        )
        .await;
        assert_eq!(tx_status, StatusCode::NOT_FOUND);

        let (acc_404, _) =
            json_body(file_accept_handler(State(Arc::clone(&state)), Path(req_id.clone())).await)
                .await;
        assert_eq!(acc_404, StatusCode::NOT_FOUND);
        let (rej_404, _) = json_body(
            file_reject_handler(State(Arc::clone(&state)), Path(req_id.clone()), None)
                .await
                .into_response(),
        )
        .await;
        assert_eq!(rej_404, StatusCode::NOT_FOUND);

        for dup_sender in [stranger, other] {
            handle_file_message(
                &state,
                &dup_sender,
                None,
                x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                    transfer_id: req_id.clone(),
                    filename: "overwritten.bin".to_string(),
                    size: 999,
                    sha256: "bb".to_string(),
                    chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                    total_chunks: 1,
                }),
                Some(x0x::trust::TrustDecision::Unknown),
                true,
            )
            .await;
        }
        let (_, reqs_after_dup) = json_body(
            file_requests_handler(State(Arc::clone(&state)))
                .await
                .into_response(),
        )
        .await;
        assert_eq!(reqs_after_dup["count"], 1);
        assert_eq!(reqs_after_dup["requests"][0]["filename"], "stranger.bin");
        assert_eq!(reqs_after_dup["requests"][0]["size"], 128);

        let valid_id = uuid::Uuid::new_v4().to_string();
        for bad_offer in [
            x0x::files::FileOffer {
                transfer_id: "../bad".to_string(),
                filename: "ok.bin".to_string(),
                size: 1,
                sha256: "00".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            },
            x0x::files::FileOffer {
                transfer_id: valid_id.clone(),
                filename: "huge.bin".to_string(),
                size: x0x::files::MAX_TRANSFER_SIZE + 1,
                sha256: "00".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            },
            x0x::files::FileOffer {
                transfer_id: valid_id,
                filename: "../escape.bin".to_string(),
                size: 1,
                sha256: "00".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            },
        ] {
            handle_file_message(
                &state,
                &stranger,
                None,
                x0x::files::FileMessage::Offer(bad_offer),
                Some(x0x::trust::TrustDecision::Unknown),
                true,
            )
            .await;
        }
        assert_eq!(state.file_requests.list(std::time::Instant::now()).len(), 1);

        {
            let gate = empty_hook_notify();
            let entered = hook_flag();
            let _gate_hook = install_file_route_hook(FileRouteTestHook {
                stub_egress: true,
                fail_egress: false,
                sent_messages: Some(Arc::clone(&sent)),
                egress_gate: Some(Arc::clone(&gate)),
                egress_entered: Arc::clone(&entered),
                pause_chunk_for: None,
                chunk_entered: hook_flag(),
                chunk_release: hook_flag(),
            });
            let state_accept = Arc::clone(&state);
            let accept_id = req_id.clone();
            let accept_task = tokio::spawn(async move {
                file_request_accept_handler(State(state_accept), Path(accept_id)).await
            });
            wait_for_flag(&entered).await;

            assert!(state.file_transfers.read().await.contains_key(&req_id));
            let chunk =
                serde_json::to_vec(&x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: req_id.clone(),
                    sequence: 0,
                    data: String::new(),
                }))
                .unwrap();
            assert!(x0x::files::correlate_file_continuation(
                &state.file_transfers.correlation_index(),
                &stranger,
                &chunk,
                std::time::Instant::now()
            ));

            gate.notify_one();
            let (acc_status, acc_body) = json_body(accept_task.await.expect("accept task")).await;
            assert_eq!(acc_status, StatusCode::OK);
            assert_eq!(acc_body["ok"], true);
        }
        assert_eq!(
            state.contacts.read().await.trust_level(&stranger),
            TrustLevel::Unknown,
            "accepting a file request must not grant contact trust"
        );
        assert!(sent.lock().unwrap().iter().any(|(to, msg)| {
            *to == stranger && matches!(msg, x0x::files::FileMessage::Accept { transfer_id } if transfer_id == &req_id)
        }));

        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: req_id.clone(),
                filename: "replay.bin".to_string(),
                size: 10,
                sha256: "cc".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;
        assert!(
            state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty()
        );

        let decline_id = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: decline_id.clone(),
                filename: "decline.bin".to_string(),
                size: 10,
                sha256: "dd".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;
        let _ = sse_rx.try_recv();
        let (dec_status, dec_body) = json_body(
            file_request_decline_handler(State(Arc::clone(&state)), Path(decline_id.clone())).await,
        )
        .await;
        assert_eq!(dec_status, StatusCode::OK);
        assert_eq!(dec_body["notified_sender"], true);
        assert!(
            state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty()
        );
        assert!(sent.lock().unwrap().iter().any(|(to, msg)| {
            *to == stranger
                && matches!(msg, x0x::files::FileMessage::Reject { transfer_id, reason } if transfer_id == &decline_id && reason == "declined")
        }));

        let fail_decline_id = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: fail_decline_id.clone(),
                filename: "fail-decline.bin".to_string(),
                size: 10,
                sha256: "ee".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;
        let _ = sse_rx.try_recv();
        {
            let _fail_hook = install_file_route_hook(FileRouteTestHook {
                stub_egress: false,
                fail_egress: true,
                sent_messages: Some(Arc::clone(&sent)),
                egress_gate: None,
                egress_entered: hook_flag(),
                pause_chunk_for: None,
                chunk_entered: hook_flag(),
                chunk_release: hook_flag(),
            });
            let (status, body) = json_body(
                file_request_decline_handler(
                    State(Arc::clone(&state)),
                    Path(fail_decline_id.clone()),
                )
                .await,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body["notified_sender"], false);
            assert!(
                state
                    .file_requests
                    .list(std::time::Instant::now())
                    .is_empty()
            );
        }

        let blocked_id = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &state,
            &other,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: blocked_id.clone(),
                filename: "blocked.bin".to_string(),
                size: 10,
                sha256: "ff".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;
        state
            .contacts
            .write()
            .await
            .set_trust(&other, TrustLevel::Blocked);
        let sent_before_blocked = sent.lock().unwrap().len();
        let (blk_acc_status, _) = json_body(
            file_request_accept_handler(State(Arc::clone(&state)), Path(blocked_id.clone())).await,
        )
        .await;
        assert_eq!(blk_acc_status, StatusCode::FORBIDDEN);
        assert_eq!(sent.lock().unwrap().len(), sent_before_blocked);

        let blocked_dec_id = uuid::Uuid::new_v4().to_string();
        state
            .contacts
            .write()
            .await
            .set_trust(&other, TrustLevel::Unknown);
        handle_file_message(
            &state,
            &other,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: blocked_dec_id.clone(),
                filename: "blocked-dec.bin".to_string(),
                size: 10,
                sha256: "ff".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;
        state
            .contacts
            .write()
            .await
            .set_trust(&other, TrustLevel::Blocked);
        let sent_before_blocked_dec = sent.lock().unwrap().len();
        let (blk_dec_status, blk_dec_body) = json_body(
            file_request_decline_handler(State(Arc::clone(&state)), Path(blocked_dec_id)).await,
        )
        .await;
        assert_eq!(blk_dec_status, StatusCode::OK);
        assert_eq!(blk_dec_body["notified_sender"], false);
        assert_eq!(sent.lock().unwrap().len(), sent_before_blocked_dec);

        let rev_kp = x0x::identity::AgentKeypair::generate().expect("rev kp");
        let rev_acc_id = uuid::Uuid::new_v4().to_string();
        let rev_dec_id = uuid::Uuid::new_v4().to_string();
        for tid in [&rev_acc_id, &rev_dec_id] {
            handle_file_message(
                &state,
                &rev_kp.agent_id(),
                None,
                x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                    transfer_id: tid.clone(),
                    filename: "rev.bin".to_string(),
                    size: 10,
                    sha256: "ff".to_string(),
                    chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                    total_chunks: 1,
                }),
                Some(x0x::trust::TrustDecision::Unknown),
                true,
            )
            .await;
        }
        {
            let rev_arc = state.agent.revocation_set();
            let mut rev_set = rev_arc.write().await;
            let rec = x0x::revocation::RevocationRecord::sign(
                x0x::revocation::RevokedSubject::Agent(rev_kp.agent_id()),
                rev_kp.public_key(),
                rev_kp.secret_key(),
                file_transfer_now().0,
                None,
            )
            .expect("sign");
            rev_set.verify_and_insert(rec, None).expect("insert");
        }
        let sent_before_rev = sent.lock().unwrap().len();
        let (rev_acc_status, _) = json_body(
            file_request_accept_handler(State(Arc::clone(&state)), Path(rev_acc_id.clone())).await,
        )
        .await;
        assert_eq!(rev_acc_status, StatusCode::FORBIDDEN);
        let (rev_dec_status, rev_dec_body) = json_body(
            file_request_decline_handler(State(Arc::clone(&state)), Path(rev_dec_id)).await,
        )
        .await;
        assert_eq!(rev_dec_status, StatusCode::OK);
        assert_eq!(rev_dec_body["notified_sender"], false);
        assert_eq!(sent.lock().unwrap().len(), sent_before_rev);

        let (missing_acc_status, _) = json_body(
            file_request_accept_handler(State(Arc::clone(&state)), Path(rev_acc_id.clone())).await,
        )
        .await;
        assert_eq!(missing_acc_status, StatusCode::NOT_FOUND);
        let (missing_dec_status, _) = json_body(
            file_request_decline_handler(State(Arc::clone(&state)), Path(rev_acc_id)).await,
        )
        .await;
        assert_eq!(missing_dec_status, StatusCode::NOT_FOUND);

        let trusted_id = uuid::Uuid::new_v4().to_string();
        while sse_rx.try_recv().is_ok() {}
        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: trusted_id.clone(),
                filename: "trusted.bin".to_string(),
                size: 42,
                sha256: "11".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        let trusted_ev = sse_rx.try_recv().expect("trusted SSE event");
        assert_eq!(trusted_ev.event_type, "file:offer");
        assert_eq!(trusted_ev.data["transfer_id"], trusted_id);
        assert!(state.file_transfers.read().await.contains_key(&trusted_id));
        assert!(
            state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty()
        );

        let ttl = Duration::from_secs(60);
        let queue = crate::server::state::FileRequestQueue::with_limits(ttl, 2, 3);
        let t0 = std::time::Instant::now();
        let make_req = |sender_id: AgentId, name: &str, ts: std::time::Instant| {
            crate::server::state::FileOfferRequest {
                transfer_id: uuid::Uuid::new_v4().to_string(),
                sender_agent_id: sender_id,
                sender_machine_id: None,
                sender_hex: hex::encode(sender_id.as_bytes()),
                filename: name.to_string(),
                size: 1,
                sha256: "00".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                received_at: ts,
                received_at_unix_ms: 1,
            }
        };
        let r1 = make_req(stranger, "r1", t0);
        let r2 = make_req(stranger, "r2", t0);
        let r3 = make_req(stranger, "r3", t0);
        let r4 = make_req(other, "r4", t0);
        let r5 = make_req(AgentId([0x33; 32]), "r5", t0);
        assert_eq!(
            queue.enqueue(r1.clone(), t0),
            crate::server::state::FileRequestEnqueueOutcome::Inserted
        );
        assert_eq!(
            queue.enqueue(r2, t0),
            crate::server::state::FileRequestEnqueueOutcome::Inserted
        );
        assert_eq!(
            queue.enqueue(r3, t0),
            crate::server::state::FileRequestEnqueueOutcome::SenderCapReached
        );
        assert_eq!(
            queue.enqueue(r4, t0),
            crate::server::state::FileRequestEnqueueOutcome::Inserted
        );
        assert_eq!(
            queue.enqueue(r5, t0),
            crate::server::state::FileRequestEnqueueOutcome::GlobalCapReached
        );
        assert_eq!(queue.list(t0).len(), 3);
        let t_expired = t0 + ttl + Duration::from_secs(1);
        assert!(queue.list(t_expired).is_empty());
        assert!(queue.take_by_id(&r1.transfer_id, t_expired).is_none());
        assert_eq!(
            queue.enqueue(make_req(stranger, "fresh", t_expired), t_expired),
            crate::server::state::FileRequestEnqueueOutcome::Inserted
        );
    }

    #[tokio::test]
    async fn stranger_request_decline_with_control_ack_peer_returns_immediately() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let stranger = x0x::identity::AgentId([0x34; 32]);
        advertise_registry(
            &state,
            stranger,
            x0x::dm::CapabilityRegistry::current().bits,
        );
        assert!(peer_advertises_file_control_ack(&state, &stranger));

        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });

        let transfer_id = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: transfer_id.clone(),
                filename: "decline-ack-peer.bin".to_string(),
                size: 16,
                sha256: "aa".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            file_request_decline_handler(State(Arc::clone(&state)), Path(transfer_id.clone())),
        )
        .await
        .expect("decline must not wait for a reject control ack");
        let (status, body) = json_body(response).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["transfer_id"], transfer_id);
        assert_eq!(body["notified_sender"], true);
        assert!(
            state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty()
        );
        assert!(state.file_chunk_acks.read().await.is_empty());
        assert!(sent.lock().unwrap().iter().any(|(to, msg)| {
            *to == stranger
                && matches!(
                    msg,
                    x0x::files::FileMessage::Reject { transfer_id: id, reason }
                        if id == &transfer_id && reason == "declined"
                )
        }));
    }

    #[test]
    fn decode_file_message_enforces_payload_size_ceiling() {
        let sender = AgentId([0x41; 32]);
        let machine = x0x::identity::MachineId([0x42; 32]);
        let full_chunk =
            serde_json::to_vec(&x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                transfer_id: uuid::Uuid::new_v4().to_string(),
                sequence: 0,
                data: BASE64.encode(vec![0xab; x0x::files::DEFAULT_CHUNK_SIZE]),
            }))
            .expect("serialize full chunk");
        assert!(full_chunk.len() <= x0x::files::MAX_FILE_MESSAGE_PAYLOAD_BYTES);
        let ok_msg =
            x0x::direct::DirectMessage::new_verified(sender, machine, full_chunk, true, None);
        assert!(decode_file_message(&ok_msg).is_some());

        let oversized_chunk =
            serde_json::to_vec(&x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                transfer_id: uuid::Uuid::new_v4().to_string(),
                sequence: 0,
                data: "A".repeat(x0x::files::MAX_FILE_MESSAGE_PAYLOAD_BYTES),
            }))
            .expect("serialize oversized chunk");
        assert!(oversized_chunk.len() > x0x::files::MAX_FILE_MESSAGE_PAYLOAD_BYTES);
        let too_big_msg =
            x0x::direct::DirectMessage::new_verified(sender, machine, oversized_chunk, true, None);
        assert!(decode_file_message(&too_big_msg).is_none());
    }

    #[tokio::test]
    async fn repeat_file_reject_on_terminal_sending_transfer_is_ignored() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([0x43; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });

        let make_sending = |id: &str,
                            status: x0x::files::TransferStatus,
                            error: Option<&str>,
                            completed_at_unix_ms: Option<u64>| {
            x0x::files::TransferState {
                transfer_id: id.to_string(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: peer_hex.clone(),
                filename: "file.bin".to_string(),
                total_size: 32,
                bytes_transferred: 0,
                status,
                sha256: "00".to_string(),
                error: error.map(str::to_string),
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms,
                source_path: None,
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            }
        };

        let complete_id = uuid::Uuid::new_v4().to_string();
        let failed_id = uuid::Uuid::new_v4().to_string();
        let rejected_id = uuid::Uuid::new_v4().to_string();
        let pending_id = uuid::Uuid::new_v4().to_string();
        {
            let mut transfers = state.file_transfers.write().await;
            transfers.insert(
                complete_id.clone(),
                make_sending(
                    &complete_id,
                    x0x::files::TransferStatus::Complete,
                    None,
                    Some(100),
                ),
            );
            transfers.insert(
                failed_id.clone(),
                make_sending(
                    &failed_id,
                    x0x::files::TransferStatus::Failed,
                    Some("boom"),
                    Some(200),
                ),
            );
            transfers.insert(
                rejected_id.clone(),
                make_sending(
                    &rejected_id,
                    x0x::files::TransferStatus::Rejected,
                    Some("initial"),
                    Some(300),
                ),
            );
            transfers.insert(
                pending_id.clone(),
                make_sending(&pending_id, x0x::files::TransferStatus::Pending, None, None),
            );
        }

        // Holding a read guard proves terminal rejects never attempt a write lock.
        {
            let _read_guard = state.file_transfers.read().await;
            for tid in [&complete_id, &failed_id, &rejected_id] {
                tokio::time::timeout(
                    Duration::from_millis(500),
                    handle_file_reject(&state, &peer, tid, "repeat"),
                )
                .await
                .expect("terminal reject must not wait for a write lock");
            }
        }
        {
            let transfers = state.file_transfers.read().await;
            let c = transfers.get(&complete_id).expect("complete");
            assert_eq!(c.status, x0x::files::TransferStatus::Complete);
            assert!(c.error.is_none());
            assert_eq!(c.completed_at_unix_ms, Some(100));

            let f = transfers.get(&failed_id).expect("failed");
            assert_eq!(f.status, x0x::files::TransferStatus::Failed);
            assert_eq!(f.error.as_deref(), Some("boom"));
            assert_eq!(f.completed_at_unix_ms, Some(200));

            let r = transfers.get(&rejected_id).expect("rejected");
            assert_eq!(r.status, x0x::files::TransferStatus::Rejected);
            assert_eq!(r.error.as_deref(), Some("initial"));
            assert_eq!(r.completed_at_unix_ms, Some(300));
        }
        assert!(sent.lock().unwrap().is_empty());

        handle_file_reject(&state, &peer, &pending_id, "first-reason").await;
        let first_completed_at = {
            let transfers = state.file_transfers.read().await;
            let p = transfers.get(&pending_id).expect("pending->rejected");
            assert_eq!(p.status, x0x::files::TransferStatus::Rejected);
            assert_eq!(p.error.as_deref(), Some("first-reason"));
            p.completed_at_unix_ms.expect("completed_at set")
        };
        assert_eq!(sent.lock().unwrap().len(), 1);
        assert!(matches!(
            &sent.lock().unwrap()[0],
            (to, x0x::files::FileMessage::ControlAck { transfer_id, op })
                if *to == peer && transfer_id == &pending_id && op == CONTROL_OP_REJECT
        ));

        handle_file_reject(&state, &peer, &pending_id, "second-reason").await;
        {
            let transfers = state.file_transfers.read().await;
            let p = transfers.get(&pending_id).expect("stays rejected");
            assert_eq!(p.status, x0x::files::TransferStatus::Rejected);
            assert_eq!(p.error.as_deref(), Some("first-reason"));
            assert_eq!(p.completed_at_unix_ms, Some(first_completed_at));
        }
        assert_eq!(sent.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn duplicate_file_accept_does_not_block_and_preserves_retry() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([0x44; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let in_progress_id = uuid::Uuid::new_v4().to_string();
        let complete_id = uuid::Uuid::new_v4().to_string();
        {
            let mut transfers = state.file_transfers.write().await;
            for (tid, status) in [
                (&in_progress_id, x0x::files::TransferStatus::InProgress),
                (&complete_id, x0x::files::TransferStatus::Complete),
            ] {
                transfers.insert(
                    tid.clone(),
                    x0x::files::TransferState {
                        transfer_id: tid.clone(),
                        direction: x0x::files::TransferDirection::Sending,
                        remote_agent_id: peer_hex.clone(),
                        filename: "dup.bin".to_string(),
                        total_size: 32,
                        bytes_transferred: 0,
                        status,
                        sha256: "00".to_string(),
                        error: None,
                        started_at: 0,
                        started_at_unix_ms: 0,
                        completed_at_unix_ms: None,
                        source_path: None,
                        output_path: None,
                        chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                        total_chunks: 1,
                        accept_dispatched: false,
                        chunk_admit_held: false,
                    },
                );
            }
        }

        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let gate = empty_hook_notify();
        let entered = hook_flag();
        let hook_guard = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: Some(Arc::clone(&gate)),
            egress_entered: Arc::clone(&entered),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });

        // Holding a read guard proves duplicate accepts avoid write locks and do not block.
        {
            let _read_guard = state.file_transfers.read().await;
            tokio::time::timeout(
                Duration::from_millis(500),
                handle_file_accept(&state, &peer, &in_progress_id),
            )
            .await
            .expect("duplicate accept on InProgress must not block");
        }
        wait_for_flag(&entered).await;

        // Second duplicate while the first ack is still in flight is coalesced.
        tokio::time::timeout(
            Duration::from_millis(500),
            handle_file_accept(&state, &peer, &in_progress_id),
        )
        .await
        .expect("coalesced duplicate accept must not block");

        gate.notify_waiters();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !state
            .file_dup_accept_acks
            .lock()
            .expect("dup accept acks")
            .is_empty()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "dup ack did not clear"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let count_for = |id: &str| {
            sent.lock()
                .unwrap()
                .iter()
                .filter(|(to, msg)| {
                    *to == peer
                        && matches!(
                            msg,
                            x0x::files::FileMessage::ControlAck { transfer_id, op }
                                if transfer_id == id && op == CONTROL_OP_ACCEPT
                        )
                })
                .count()
        };
        assert_eq!(count_for(&in_progress_id), 1);

        // Complete sending transfer also replies asynchronously without blocking.
        let complete_gate = empty_hook_notify();
        let complete_entered = hook_flag();
        drop(hook_guard);
        let _complete_hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: Some(Arc::clone(&complete_gate)),
            egress_entered: Arc::clone(&complete_entered),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        tokio::time::timeout(
            Duration::from_millis(500),
            handle_file_accept(&state, &peer, &complete_id),
        )
        .await
        .expect("duplicate accept on Complete must not block");
        wait_for_flag(&complete_entered).await;
        complete_gate.notify_waiters();

        // Once the prior ack finishes, a legitimate retry sends another ControlAck.
        let _ungated = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        handle_file_accept(&state, &peer, &in_progress_id).await;
        let retry_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while count_for(&in_progress_id) < 2 || count_for(&complete_id) < 1 {
            assert!(
                tokio::time::Instant::now() < retry_deadline,
                "duplicate accept retry did not deliver ControlAck"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count_for(&in_progress_id), 2);
        assert_eq!(count_for(&complete_id), 1);
    }

    #[tokio::test]
    async fn handle_file_chunk_checks_sequence_and_size_before_base64_and_bounds_pending() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        tokio::fs::create_dir_all(&state.transfers_dir)
            .await
            .expect("transfers dir");
        let sender = x0x::identity::AgentId([0x45; 32]);
        let sender_hex = hex::encode(sender.as_bytes());
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });

        let transfer_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            transfer_id.clone(),
            x0x::files::TransferState {
                transfer_id: transfer_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: sender_hex.clone(),
                filename: "bounds.bin".to_string(),
                total_size: 192,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: "00".to_string(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                chunk_size: 16,
                total_chunks: 12,
                accept_dispatched: true,
                chunk_admit_held: false,
            },
        );

        let chunk_payload = BASE64.encode([0x11u8; 16]);
        handle_file_chunk(
            &state,
            &sender,
            x0x::files::FileChunk {
                transfer_id: transfer_id.clone(),
                sequence: 0,
                data: chunk_payload.clone(),
            },
        )
        .await;
        assert_eq!(
            state
                .file_transfers
                .read()
                .await
                .get(&transfer_id)
                .expect("transfer")
                .bytes_transferred,
            16
        );

        let invalid_cases = [
            (0, "!!!not-base64!!!".to_string()),
            (1 + FILE_CHUNK_WINDOW + 1, "!!!not-base64!!!".to_string()),
            (12, "!!!not-base64!!!".to_string()),
            (1, "!".repeat(16usize.div_ceil(3) * 4 + 1)),
        ];
        for (sequence, data) in invalid_cases {
            handle_file_chunk(
                &state,
                &sender,
                x0x::files::FileChunk {
                    transfer_id: transfer_id.clone(),
                    sequence,
                    data,
                },
            )
            .await;
            let t = state
                .file_transfers
                .read()
                .await
                .get(&transfer_id)
                .cloned()
                .expect("transfer intact");
            assert_eq!(t.status, x0x::files::TransferStatus::InProgress);
            assert!(t.error.is_none());
            assert!(!t.chunk_admit_held);
            assert!(state.pending_file_chunks.read().await.is_empty());
        }

        // Fill pending_file_chunks to FILE_CHUNK_WINDOW with sequences 2..=9.
        for sequence in 2..=(1 + FILE_CHUNK_WINDOW) {
            handle_file_chunk(
                &state,
                &sender,
                x0x::files::FileChunk {
                    transfer_id: transfer_id.clone(),
                    sequence,
                    data: chunk_payload.clone(),
                },
            )
            .await;
        }
        assert_eq!(
            state
                .pending_file_chunks
                .read()
                .await
                .get(&transfer_id)
                .expect("pending map")
                .len(),
            FILE_CHUNK_WINDOW as usize
        );

        // One more out-of-order chunk past the window is rejected without acking or growing.
        let overflow_seq = 1 + FILE_CHUNK_WINDOW + 1;
        handle_file_chunk(
            &state,
            &sender,
            x0x::files::FileChunk {
                transfer_id: transfer_id.clone(),
                sequence: overflow_seq,
                data: chunk_payload,
            },
        )
        .await;
        assert_eq!(
            state
                .pending_file_chunks
                .read()
                .await
                .get(&transfer_id)
                .expect("pending map")
                .len(),
            FILE_CHUNK_WINDOW as usize
        );
        assert!(!sent.lock().unwrap().iter().any(|(_, msg)| {
            matches!(
                msg,
                x0x::files::FileMessage::ChunkAck { transfer_id: id, sequence }
                    if id == &transfer_id && *sequence == overflow_seq
            )
        }));

        // Decoded-size overflow within base64 padding slack (4-byte file, 8-char b64 -> 6 bytes).
        let small_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            small_id.clone(),
            x0x::files::TransferState {
                transfer_id: small_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: sender_hex,
                filename: "small.bin".to_string(),
                total_size: 4,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: "00".to_string(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                chunk_size: 16,
                total_chunks: 1,
                accept_dispatched: true,
                chunk_admit_held: false,
            },
        );
        let slack_b64 = BASE64.encode(b"123456");
        assert_eq!(slack_b64.len(), 8);
        handle_file_chunk(
            &state,
            &sender,
            x0x::files::FileChunk {
                transfer_id: small_id.clone(),
                sequence: 0,
                data: slack_b64,
            },
        )
        .await;
        let small = state
            .file_transfers
            .read()
            .await
            .get(&small_id)
            .cloned()
            .expect("small transfer");
        assert_eq!(small.bytes_transferred, 0);
        assert_eq!(small.status, x0x::files::TransferStatus::InProgress);
        assert!(!small.chunk_admit_held);
    }

    #[tokio::test]
    async fn file_offer_requires_accept_trust_and_refuses_duplicate_transfer_id() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_egress: false,
            sent_messages: Some(Arc::clone(&sent)),
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
        });
        let mut sse_rx = state.broadcast_tx.subscribe();

        let peer = x0x::identity::AgentId([0x41; 32]);
        let other = x0x::identity::AgentId([0x42; 32]);
        let peer_hex = hex::encode(peer.as_bytes());
        let offer_for = |id: &str, name: &str, size: u64, sha256: &str| x0x::files::FileOffer {
            transfer_id: id.to_string(),
            filename: name.to_string(),
            size,
            sha256: sha256.to_string(),
            chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
        };

        for decision in [
            None,
            Some(x0x::trust::TrustDecision::Unknown),
            Some(x0x::trust::TrustDecision::AcceptWithFlag),
            Some(x0x::trust::TrustDecision::RejectBlocked),
            Some(x0x::trust::TrustDecision::RejectMachineMismatch),
        ] {
            let tid = uuid::Uuid::new_v4().to_string();
            handle_file_message(
                &state,
                &peer,
                None,
                x0x::files::FileMessage::Offer(offer_for(&tid, "blocked.bin", 16, "aa")),
                decision,
                false,
            )
            .await;
            assert!(state.file_transfers.read().await.is_empty());
            let requests_empty = state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty();
            assert!(requests_empty);
            assert!(sse_rx.try_recv().is_err());
            assert!(sent.lock().unwrap().is_empty());
        }

        for decision in [
            x0x::trust::TrustDecision::RejectBlocked,
            x0x::trust::TrustDecision::RejectMachineMismatch,
        ] {
            let tid = uuid::Uuid::new_v4().to_string();
            handle_file_message(
                &state,
                &peer,
                None,
                x0x::files::FileMessage::Offer(offer_for(&tid, "denied.bin", 16, "bb")),
                Some(decision),
                true,
            )
            .await;
            assert!(state.file_transfers.read().await.is_empty());
            let requests_empty = state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty();
            assert!(requests_empty);
            assert!(sse_rx.try_recv().is_err());
            assert!(sent.lock().unwrap().is_empty());
        }

        let stranger_id = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &state,
            &peer,
            None,
            x0x::files::FileMessage::Offer(offer_for(&stranger_id, "stranger.bin", 24, "cc")),
            Some(x0x::trust::TrustDecision::Unknown),
            true,
        )
        .await;
        assert!(state.file_transfers.read().await.is_empty());
        let queued = state.file_requests.list(std::time::Instant::now());
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].transfer_id, stranger_id);
        let stranger_ev = sse_rx.try_recv().expect("file:request SSE event");
        assert_eq!(stranger_ev.event_type, "file:request");
        assert_eq!(stranger_ev.data["transfer_id"], stranger_id);

        sent.lock().unwrap().clear();
        let trusted_id = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &state,
            &peer,
            None,
            x0x::files::FileMessage::Offer(offer_for(&trusted_id, "trusted.bin", 42, "11")),
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert_eq!(state.file_transfers.read().await.len(), 1);
        let trusted_ev = sse_rx.try_recv().expect("file:offer SSE event");
        assert_eq!(trusted_ev.event_type, "file:offer");
        assert_eq!(trusted_ev.data["transfer_id"], trusted_id);
        assert_eq!(sent.lock().unwrap().len(), 1);

        sent.lock().unwrap().clear();
        for dup_sender in [peer, other] {
            handle_file_message(
                &state,
                &dup_sender,
                None,
                x0x::files::FileMessage::Offer(offer_for(&trusted_id, "overwrite.bin", 999, "ff")),
                Some(x0x::trust::TrustDecision::Accept),
                false,
            )
            .await;
        }
        assert!(sse_rx.try_recv().is_err());
        assert!(sent.lock().unwrap().is_empty());
        {
            let transfers = state.file_transfers.read().await;
            assert_eq!(transfers.len(), 1);
            let entry = transfers.get(&trusted_id).expect("original transfer kept");
            assert_eq!(entry.remote_agent_id, peer_hex);
            assert_eq!(entry.filename, "trusted.bin");
            assert_eq!(entry.total_size, 42);
            assert_eq!(entry.sha256, "11");
        }

        let lower_id = uuid::Uuid::new_v4().to_string();
        let upper_id = lower_id.to_ascii_uppercase();
        state.file_transfers.write().await.insert(
            upper_id.clone(),
            x0x::files::TransferState {
                transfer_id: upper_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: peer_hex.clone(),
                filename: "existing-upper.bin".to_string(),
                total_size: 77,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::Pending,
                sha256: "22".to_string(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        handle_file_message(
            &state,
            &other,
            None,
            x0x::files::FileMessage::Offer(offer_for(&lower_id, "lower-dup.bin", 555, "ee")),
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert!(sse_rx.try_recv().is_err());
        assert!(sent.lock().unwrap().is_empty());
        {
            let transfers = state.file_transfers.read().await;
            assert_eq!(transfers.len(), 2);
            assert!(!transfers.contains_key(&lower_id));
            let entry = transfers.get(&upper_id).expect("uppercase entry kept");
            assert_eq!(entry.remote_agent_id, peer_hex);
            assert_eq!(entry.filename, "existing-upper.bin");
            assert_eq!(entry.total_size, 77);
            assert_eq!(entry.sha256, "22");
        }
    }
}
