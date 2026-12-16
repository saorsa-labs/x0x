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

/// Maximum number of concurrent detached outbound file chunk ACK sends.
pub(in crate::server) const FILE_ACK_MAX_IN_FLIGHT: usize = 16;

/// Maximum number of concurrent detached outbound file control ACK sends,
/// isolated from chunk ACK permits so heavy chunk traffic cannot starve
/// offer/accept/reject confirmations.
pub(in crate::server) const FILE_CONTROL_ACK_MAX_IN_FLIGHT: usize = 16;

#[derive(Debug, Clone, Copy)]
struct PendingChunkAck {
    sender: AgentId,
    sequence: u64,
}

#[derive(Default)]
pub(in crate::server) struct PendingChunkAckQueue {
    order: std::collections::VecDeque<String>,
    entries: std::collections::HashMap<String, PendingChunkAck>,
}

impl PendingChunkAckQueue {
    fn record(&mut self, transfer_id: String, sender: AgentId, sequence: u64) {
        if let Some(entry) = self.entries.get_mut(&transfer_id) {
            if sequence >= entry.sequence {
                entry.sequence = sequence;
                entry.sender = sender;
            }
            return;
        }
        self.entries
            .insert(transfer_id.clone(), PendingChunkAck { sender, sequence });
        self.order.push_back(transfer_id);
    }

    fn pop_front(&mut self) -> Option<(String, PendingChunkAck)> {
        while let Some(transfer_id) = self.order.pop_front() {
            if let Some(ack) = self.entries.remove(&transfer_id) {
                return Some((transfer_id, ack));
            }
        }
        None
    }

    fn remove(&mut self, transfer_id: &str) -> Option<PendingChunkAck> {
        let removed = self.entries.remove(transfer_id);
        if removed.is_some() {
            self.order.retain(|id| id != transfer_id);
        }
        removed
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    fn get_sequence(&self, transfer_id: &str) -> Option<u64> {
        self.entries.get(transfer_id).map(|entry| entry.sequence)
    }
}

fn lock_pending_chunk_acks(state: &AppState) -> std::sync::MutexGuard<'_, PendingChunkAckQueue> {
    state
        .pending_file_chunk_acks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Maximum per-frame send attempts for file chunks and the final Complete frame.
const FILE_CHUNK_SEND_MAX_ATTEMPTS: usize = 5;

/// Base exponential backoff between chunk/complete send retries (1s, 2s, 4s, 8s).
const FILE_CHUNK_RETRY_BASE_BACKOFF: Duration = Duration::from_secs(1);

/// Overall per-frame retry wall-clock budget before failing the transfer.
const FILE_CHUNK_RETRY_BUDGET: Duration = Duration::from_secs(120);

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
const CONTROL_ACK_TIMEOUT: Duration = Duration::from_secs(20);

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
#[derive(Clone)]
struct FileRouteTestHook {
    stub_egress: bool,
    /// When set, delivery waits until this notify fires. Shutdown drops that wait.
    egress_gate: Option<Arc<tokio::sync::Notify>>,
    gate_only_chunk_acks: bool,
    egress_entered: Arc<std::sync::atomic::AtomicBool>,
    pause_chunk_for: Option<String>,
    chunk_entered: Arc<std::sync::atomic::AtomicBool>,
    chunk_release: Arc<std::sync::atomic::AtomicBool>,
    fail_first_egress_sends: Option<Arc<AtomicUsize>>,
    egress_sent: Option<Arc<std::sync::Mutex<Vec<x0x::files::FileMessage>>>>,
    chunk_retry_base_backoff: Option<Duration>,
    chunk_retry_budget: Option<Duration>,
}

#[cfg(test)]
impl Default for FileRouteTestHook {
    fn default() -> Self {
        Self {
            stub_egress: false,
            egress_gate: None,
            gate_only_chunk_acks: false,
            egress_entered: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pause_chunk_for: None,
            chunk_entered: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            chunk_release: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            fail_first_egress_sends: None,
            egress_sent: None,
            chunk_retry_base_backoff: None,
            chunk_retry_budget: None,
        }
    }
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
struct FileRouteHookGuard;

#[cfg(test)]
impl Drop for FileRouteHookGuard {
    fn drop(&mut self) {
        *FILE_ROUTE_TEST_HOOK.lock().expect("file route test hook") = None;
    }
}

#[cfg(test)]
fn install_file_route_hook(hook: FileRouteTestHook) -> FileRouteHookGuard {
    *FILE_ROUTE_TEST_HOOK.lock().expect("file route test hook") = Some(hook);
    FileRouteHookGuard
}

#[cfg(test)]
async fn maybe_intercept_egress(
    msg: &x0x::files::FileMessage,
) -> Option<std::result::Result<x0x::dm::DmReceipt, String>> {
    let hook = file_route_test_hook()?;
    hook.egress_entered.store(true, Ordering::SeqCst);
    if let Some(log) = hook.egress_sent {
        log.lock().expect("egress sent log").push(msg.clone());
    }
    if let Some(gate) = hook.egress_gate {
        if !hook.gate_only_chunk_acks || matches!(msg, x0x::files::FileMessage::ChunkAck { .. }) {
            gate.notified().await;
        }
    }
    if let Some(remaining) = hook.fail_first_egress_sends {
        let mut current = remaining.load(Ordering::SeqCst);
        while let Some(next) = current.checked_sub(1) {
            match remaining.compare_exchange_weak(current, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return Some(Err("injected egress failure".to_string())),
                Err(observed) => current = observed,
            }
        }
    }
    if hook.stub_egress {
        return Some(Ok(x0x::dm::DmReceipt {
            request_id: [0; 16],
            accepted_at: std::time::Instant::now(),
            retries_used: 0,
            path: x0x::dm::DmPath::Loopback,
        }));
    }
    None
}

#[cfg(test)]
fn chunk_retry_base_backoff() -> Duration {
    file_route_test_hook()
        .and_then(|hook| hook.chunk_retry_base_backoff)
        .unwrap_or(FILE_CHUNK_RETRY_BASE_BACKOFF)
}

#[cfg(not(test))]
fn chunk_retry_base_backoff() -> Duration {
    FILE_CHUNK_RETRY_BASE_BACKOFF
}

#[cfg(test)]
fn chunk_retry_budget() -> Duration {
    file_route_test_hook()
        .and_then(|hook| hook.chunk_retry_budget)
        .unwrap_or(FILE_CHUNK_RETRY_BUDGET)
}

#[cfg(not(test))]
fn chunk_retry_budget() -> Duration {
    FILE_CHUNK_RETRY_BUDGET
}

enum FileSendError {
    Transient(String),
    Permanent(String),
}

impl FileSendError {
    fn into_message(self) -> String {
        match self {
            Self::Transient(msg) | Self::Permanent(msg) => msg,
        }
    }

    fn from_dm_error(err: x0x::dm::DmError) -> Self {
        let permanent = is_permanent_dm_error(&err);
        let msg = err.to_string();
        if permanent {
            Self::Permanent(msg)
        } else {
            Self::Transient(msg)
        }
    }
}

fn is_permanent_dm_error(err: &x0x::dm::DmError) -> bool {
    matches!(
        err,
        x0x::dm::DmError::PayloadTooLarge { .. }
            | x0x::dm::DmError::RecipientRejected { .. }
            | x0x::dm::DmError::RecipientPairingDenied { .. }
            | x0x::dm::DmError::RecipientMachineRevoked { .. }
            | x0x::dm::DmError::RecipientUpgradeRequired { .. }
            | x0x::dm::DmError::AckSemanticsUnavailable(_)
            | x0x::dm::DmError::IdempotencyConflict(_)
    )
}

async fn deliver_file_message_with_config(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
    config: x0x::dm::DmSendConfig,
) -> std::result::Result<x0x::dm::DmReceipt, FileSendError> {
    #[cfg(test)]
    if let Some(res) = maybe_intercept_egress(msg).await {
        return res.map_err(FileSendError::Transient);
    }
    let payload = serde_json::to_vec(msg)
        .map_err(|e| FileSendError::Permanent(format!("serialization failed: {e}")))?;
    state
        .agent
        .send_direct_with_config(agent_id, payload, config)
        .await
        .map_err(FileSendError::from_dm_error)
}

async fn deliver_file_message(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> std::result::Result<x0x::dm::DmReceipt, String> {
    deliver_file_message_with_config(state, agent_id, msg, file_transfer_control_send_config())
        .await
        .map_err(FileSendError::into_message)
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

/// Spawn an outbound `FileMessage::ControlAck` on a detached task bounded by
/// `state.file_control_ack_permits` so the file listener never blocks on reverse
/// delivery and chunk ACK traffic cannot starve control ACKs.
fn dispatch_file_control_ack(
    state: &Arc<AppState>,
    peer: &AgentId,
    transfer_id: &str,
    op: &'static str,
) {
    if peer_lacks_file_control_ack(state, peer) {
        return;
    }
    let Ok(permit) = Arc::clone(&state.file_control_ack_permits).try_acquire_owned() else {
        tracing::warn!(
            transfer_id,
            op,
            max_in_flight = FILE_CONTROL_ACK_MAX_IN_FLIGHT,
            "dropping file control ack: outbound control ack concurrency limit reached"
        );
        return;
    };
    let task_state = Arc::clone(state);
    let peer = *peer;
    let transfer_id = transfer_id.to_string();
    state.spawn_detached(async move {
        let _permit = permit;
        tokio::select! {
            biased;
            _ = task_state.shutdown_started.cancelled() => {}
            _ = send_file_control_ack(&task_state, &peer, &transfer_id, op) => {}
        }
    });
}

async fn send_file_chunk_message(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> std::result::Result<x0x::dm::DmReceipt, FileSendError> {
    deliver_file_message_with_config(state, agent_id, msg, file_transfer_send_config()).await
}

async fn send_file_stream_frame_with_retry<F, Fut>(
    state: &Arc<AppState>,
    transfer_id: &str,
    frame_label: &str,
    mut send_once: F,
) -> std::result::Result<x0x::dm::DmReceipt, String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<x0x::dm::DmReceipt, FileSendError>>,
{
    let max_attempts = FILE_CHUNK_SEND_MAX_ATTEMPTS;
    let base_backoff = chunk_retry_base_backoff();
    let budget = chunk_retry_budget();
    let deadline = tokio::time::Instant::now() + budget;
    let mut last_err: Option<String> = None;

    for attempt in 1..=max_attempts {
        if state.shutdown_started.is_cancelled() {
            return Err(shutdown_error());
        }
        let res = tokio::select! {
            biased;
            _ = state.shutdown_started.cancelled() => return Err(shutdown_error()),
            _ = tokio::time::sleep_until(deadline) => {
                let detail = last_err.as_deref().unwrap_or("send timed out");
                return Err(format!(
                    "retry budget ({:.1}s) exhausted on {frame_label}: {detail}",
                    budget.as_secs_f64()
                ));
            }
            res = send_once() => res,
        };
        match res {
            Ok(receipt) => return Ok(receipt),
            Err(FileSendError::Permanent(err)) => {
                tracing::warn!(
                    transfer_id,
                    frame = frame_label,
                    attempt,
                    error = %err,
                    "file transfer frame send hit permanent error; not retrying"
                );
                return Err(err);
            }
            Err(FileSendError::Transient(err)) => {
                last_err = Some(err.clone());
                if attempt >= max_attempts {
                    return Err(err);
                }
                let backoff = base_backoff.saturating_mul(1u32 << (attempt - 1));
                let now = tokio::time::Instant::now();
                if now >= deadline || deadline.saturating_duration_since(now) <= backoff {
                    tracing::warn!(
                        transfer_id,
                        frame = frame_label,
                        attempt,
                        max_attempts,
                        error = %err,
                        "file transfer frame send failed and retry budget is exhausted"
                    );
                    return Err(format!(
                        "retry budget ({:.1}s) exhausted after attempt {attempt}/{max_attempts}: {err}",
                        budget.as_secs_f64()
                    ));
                }
                tracing::warn!(
                    transfer_id,
                    frame = frame_label,
                    attempt,
                    max_attempts,
                    backoff_ms = backoff.as_millis() as u64,
                    error = %err,
                    "file transfer frame send failed; retrying after backoff"
                );
                tokio::select! {
                    biased;
                    _ = state.shutdown_started.cancelled() => return Err(shutdown_error()),
                    _ = tokio::time::sleep(backoff) => {}
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| "send failed".to_string()))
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

    let transfer = x0x::files::TransferState {
        transfer_id: transfer_id.clone(),
        direction: x0x::files::TransferDirection::Sending,
        remote_agent_id: agent_id_hex.to_string(),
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
) -> impl IntoResponse {
    let remote_agent_hex;
    {
        let mut transfers = state.file_transfers.write().await;
        match transfers.get_mut(&id) {
            Some(t)
                if t.direction == x0x::files::TransferDirection::Receiving
                    && t.status == x0x::files::TransferStatus::Complete =>
            {
                return (StatusCode::OK, Json(serde_json::json!({"ok": true})));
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
                return bad_request("transfer is not a pending receive");
            }
            None => {
                return not_found("transfer not found");
            }
        }
    }

    // Send accept message back to the sender
    let agent_id = match parse_agent_id_hex(&remote_agent_hex) {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"ok": false, "error": e})),
            );
        }
    };

    let accept_msg = x0x::files::FileMessage::Accept {
        transfer_id: id.clone(),
    };
    let delivery_failed = match send_file_message(&state, &agent_id, &accept_msg).await {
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
        if let Some(t) = transfers.get_mut(&id) {
            revert_unconfirmed_empty_receive(t);
        }
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "accepted but failed to confirm the sender — retry is safe",
        )
    } else {
        (StatusCode::OK, Json(serde_json::json!({"ok": true})))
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
    msg: x0x::files::FileMessage,
) {
    match msg {
        x0x::files::FileMessage::Offer(offer) => {
            handle_file_offer(state, sender, offer).await;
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

/// Handle an incoming file offer — create a receiving TransferState.
async fn handle_file_offer(state: &Arc<AppState>, sender: &AgentId, offer: x0x::files::FileOffer) {
    let sender_hex = hex::encode(sender.as_bytes());

    // Trust filtering: reject offers from blocked agents
    {
        let contacts = state.contacts.read().await;
        if let Some(contact) = contacts.get(sender) {
            if contact.trust_level == TrustLevel::Blocked {
                tracing::info!("Rejected file offer from blocked agent: {sender_hex}");
                return;
            }
        }
    }

    if !is_safe_file_transfer_id(&offer.transfer_id) {
        tracing::warn!(
            "Rejected file offer from {sender_hex}: invalid transfer id {}",
            offer.transfer_id
        );
        return;
    }

    // Size limit check
    if offer.size > x0x::files::MAX_TRANSFER_SIZE {
        tracing::warn!(
            "Rejected file offer from {sender_hex}: size {} exceeds max {}",
            offer.size,
            x0x::files::MAX_TRANSFER_SIZE
        );
        return;
    }

    tracing::info!(
        "Incoming file offer: {} ({} bytes) from {}",
        offer.filename,
        offer.size,
        sender_hex
    );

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

    state
        .file_transfers
        .write()
        .await
        .insert(offer.transfer_id.clone(), transfer);

    dispatch_file_control_ack(state, sender, &offer.transfer_id, CONTROL_OP_OFFER);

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

/// Handle an incoming accept — start streaming chunks to the receiver.
async fn handle_file_accept(state: &Arc<AppState>, sender: &AgentId, transfer_id: &str) {
    let sender_hex = hex::encode(sender.as_bytes());
    tracing::info!("File accept received: {transfer_id} from {sender_hex}");

    let mut started = None;
    {
        let mut transfers = state.file_transfers.write().await;
        let Some(t) = transfers.get_mut(transfer_id) else {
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
            x0x::files::TransferStatus::Pending => {
                t.status = x0x::files::TransferStatus::InProgress;
                started = Some((
                    t.source_path.clone(),
                    t.sha256.clone(),
                    t.remote_agent_id.clone(),
                ));
            }
            // The accept already committed. A repeat is the receiver retrying
            // after a lost control ack. Reply again. Do not start a second stream.
            x0x::files::TransferStatus::InProgress | x0x::files::TransferStatus::Complete => {}
            _ => {
                tracing::warn!("Accept for non-pending sending transfer: {transfer_id}");
                return;
            }
        }
    }
    let Some((source_path, sha256, remote_agent_hex)) = started else {
        dispatch_file_control_ack(state, sender, transfer_id, CONTROL_OP_ACCEPT);
        return;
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

    dispatch_file_control_ack(state, sender, transfer_id, CONTROL_OP_ACCEPT);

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

        let frame_label = format!("chunk {sequence}");
        if let Err(e) = send_file_stream_frame_with_retry(state, transfer_id, &frame_label, || {
            send_file_chunk_message(state, agent_id, &chunk_msg)
        })
        .await
        {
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

    if let Err(e) = send_file_stream_frame_with_retry(state, transfer_id, "complete", || {
        deliver_file_message_with_config(
            state,
            agent_id,
            &complete_msg,
            file_transfer_control_send_config(),
        )
    })
    .await
    {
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
    let applied = {
        let mut transfers = state.file_transfers.write().await;
        match transfers.get_mut(transfer_id) {
            Some(t)
                if t.direction == x0x::files::TransferDirection::Sending
                    && t.remote_agent_id == sender_hex =>
            {
                t.status = x0x::files::TransferStatus::Rejected;
                t.error = Some(reason.to_string());
                t.completed_at_unix_ms = Some(file_transfer_now().1);
                true
            }
            Some(t) if t.direction == x0x::files::TransferDirection::Sending => {
                tracing::warn!(
                    "Reject from wrong agent for {transfer_id}: expected {} got {sender_hex}",
                    t.remote_agent_id
                );
                false
            }
            _ => false,
        }
    };
    if applied {
        dispatch_file_control_ack(state, sender, transfer_id, CONTROL_OP_REJECT);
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

    // Remove hasher + any buffered out-of-order chunks or pending acks
    state.receive_hashers.write().await.remove(transfer_id);
    state.pending_file_chunks.write().await.remove(transfer_id);
    lock_pending_chunk_acks(state).remove(transfer_id);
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

enum ChunkAdmission {
    Admitted(u64),
    AlreadyComplete,
    Rejected,
}

/// Promote a lost-ack receive and decide whether this chunk is admissible
/// under one write lock. The admit flag stays set until the byte count moves.
async fn begin_chunk_admission(
    state: &Arc<AppState>,
    sender_hex: &str,
    transfer_id: &str,
    chunk_sequence: u64,
) -> ChunkAdmission {
    let mut transfers = state.file_transfers.write().await;
    let Some(transfer) = transfers.get_mut(transfer_id) else {
        tracing::warn!("Ignoring chunk for unknown transfer {transfer_id}");
        return ChunkAdmission::Rejected;
    };
    if transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.remote_agent_id == sender_hex
        && transfer.status == x0x::files::TransferStatus::Complete
        && chunk_sequence < transfer.total_chunks
    {
        return ChunkAdmission::AlreadyComplete;
    }
    if transfer.accept_dispatched
        && transfer.status == x0x::files::TransferStatus::Pending
        && transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.remote_agent_id == sender_hex
    {
        transfer.status = x0x::files::TransferStatus::InProgress;
    }
    match x0x::files::receive_chunk_expected_sequence(transfer, sender_hex) {
        Ok(sequence) => {
            transfer.chunk_admit_held = true;
            ChunkAdmission::Admitted(sequence)
        }
        Err(x0x::files::FileChunkValidationError::WrongSender) => {
            tracing::warn!(
                "Chunk from wrong agent for {transfer_id}: expected {} got {sender_hex}",
                transfer.remote_agent_id
            );
            ChunkAdmission::Rejected
        }
        Err(_) => {
            tracing::warn!(
                "Ignoring chunk for transfer {transfer_id} (dir={:?} status={:?})",
                transfer.direction,
                transfer.status
            );
            ChunkAdmission::Rejected
        }
    }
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
    let expected_sequence =
        match begin_chunk_admission(state, &sender_hex, &chunk.transfer_id, chunk.sequence).await {
            ChunkAdmission::Admitted(seq) => seq,
            ChunkAdmission::AlreadyComplete => {
                tracing::debug!(
                    transfer_id = %chunk.transfer_id,
                    sequence = chunk.sequence,
                    "re-acking duplicate chunk for completed transfer"
                );
                dispatch_chunk_ack(state, sender, &chunk.transfer_id, chunk.sequence);
                return;
            }
            ChunkAdmission::Rejected => return,
        };
    #[cfg(test)]
    pause_after_chunk_admission(&chunk.transfer_id).await;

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

    if chunk.sequence < expected_sequence {
        tracing::debug!(
            transfer_id = %chunk.transfer_id,
            sequence = chunk.sequence,
            expected_sequence,
            "re-acking duplicate/stale file chunk"
        );
        end_chunk_admission(state, &chunk.transfer_id).await;
        dispatch_chunk_ack(state, sender, &chunk.transfer_id, chunk.sequence);
        return;
    }

    if chunk.sequence > expected_sequence {
        let mut pending = state.pending_file_chunks.write().await;
        let entry = pending.entry(chunk.transfer_id.clone()).or_default();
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
                expected_sequence,
                "buffered out-of-order file chunk"
            );
        }
        // Ack even for buffered chunks: it lets the sender's window advance.
        // The chunk is stored, so admission no longer blocks timeout recovery.
        end_chunk_admission(state, &chunk.transfer_id).await;
        dispatch_chunk_ack(state, sender, &chunk.transfer_id, chunk.sequence);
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
    dispatch_chunk_ack(state, sender, &chunk.transfer_id, chunk_seq);
}

/// Spawn an outbound `FileMessage::ChunkAck` on a detached task bounded by
/// `state.file_ack_permits` so the file listener never blocks on reverse delivery.
/// When all permits are in use, coalesce the highest sequence per transfer and
/// drain it when an in-flight ack task finishes so the final chunk ack is never dropped.
fn dispatch_chunk_ack(state: &Arc<AppState>, sender: &AgentId, transfer_id: &str, sequence: u64) {
    let (permit, seq_to_send) = {
        let mut pending = lock_pending_chunk_acks(state);
        match Arc::clone(&state.file_ack_permits).try_acquire_owned() {
            Ok(permit) => {
                let seq = pending
                    .remove(transfer_id)
                    .map_or(sequence, |prev| prev.sequence.max(sequence));
                (permit, seq)
            }
            Err(_) => {
                pending.record(transfer_id.to_string(), *sender, sequence);
                tracing::debug!(
                    transfer_id,
                    sequence,
                    max_in_flight = FILE_ACK_MAX_IN_FLIGHT,
                    "coalesced file chunk ack while outbound ack permits are saturated"
                );
                return;
            }
        }
    };

    let task_state = Arc::clone(state);
    let sender = *sender;
    let transfer_id = transfer_id.to_string();
    state.spawn_detached(async move {
        let mut permit = Some(permit);
        let mut current = Some((sender, transfer_id, seq_to_send));
        while let Some((peer, tid, seq)) = current {
            tokio::select! {
                biased;
                _ = task_state.shutdown_started.cancelled() => break,
                _ = send_chunk_ack(&task_state, &peer, &tid, seq) => {}
            }
            if task_state.shutdown_started.is_cancelled() {
                break;
            }
            let mut pending = lock_pending_chunk_acks(&task_state);
            if let Some((next_tid, next_ack)) = pending.pop_front() {
                current = Some((next_ack.sender, next_tid, next_ack.sequence));
            } else {
                // Release the permit under the pending lock so a concurrent
                // dispatch_chunk_ack cannot observe permit exhaustion after
                // this worker already saw an empty queue.
                drop(permit.take());
                current = None;
            }
        }
    });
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
            x0x::files::FileMessage::ChunkAck {
                transfer_id: key.clone(),
                sequence: 0,
            },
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
            x0x::files::FileMessage::ControlAck {
                transfer_id: transfer_id.clone(),
                op: CONTROL_OP_OFFER.to_string(),
            },
        )
        .await;
        assert_eq!(control.last_acked.load(Ordering::SeqCst), u64::MAX);

        handle_file_message(
            &state,
            &peer,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: transfer_id.clone(),
                sequence: 4,
            },
        )
        .await;
        assert_eq!(chunk_slot.last_acked.load(Ordering::SeqCst), 4);
        assert_eq!(control.last_acked.load(Ordering::SeqCst), u64::MAX);

        handle_file_message(
            &state,
            &peer,
            x0x::files::FileMessage::ControlAck {
                transfer_id,
                op: CONTROL_OP_OFFER.to_string(),
            },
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
            pause_chunk_for: Some(transfer_id.clone()),
            chunk_entered,
            chunk_release: Arc::clone(&chunk_release),
            ..FileRouteTestHook::default()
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
            ..FileRouteTestHook::default()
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
            egress_gate: Some(Arc::clone(&gate)),
            egress_entered: Arc::clone(&entered),
            ..FileRouteTestHook::default()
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
            ..FileRouteTestHook::default()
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
            ..FileRouteTestHook::default()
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
            x0x::files::FileMessage::ControlAck {
                transfer_id: transfer_id.clone(),
                op: CONTROL_OP_OFFER.to_string(),
            },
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
            egress_entered: Arc::clone(&entered),
            ..FileRouteTestHook::default()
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
            ..FileRouteTestHook::default()
        });
        let response = tokio::time::timeout(
            CONTROL_ACK_TIMEOUT + Duration::from_secs(4),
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

    fn test_receiving_transfer(
        transfer_id: &str,
        sender: &AgentId,
        filename: &str,
        total_size: u64,
        sha256: String,
    ) -> x0x::files::TransferState {
        let chunk_size = x0x::files::DEFAULT_CHUNK_SIZE;
        x0x::files::TransferState {
            transfer_id: transfer_id.to_string(),
            direction: x0x::files::TransferDirection::Receiving,
            remote_agent_id: hex::encode(sender.as_bytes()),
            filename: filename.to_string(),
            total_size,
            bytes_transferred: 0,
            status: x0x::files::TransferStatus::InProgress,
            sha256,
            error: None,
            started_at: 0,
            started_at_unix_ms: 0,
            completed_at_unix_ms: None,
            source_path: None,
            output_path: None,
            chunk_size,
            total_chunks: x0x::files::total_chunks_for_size(total_size, chunk_size),
            accept_dispatched: true,
            chunk_admit_held: false,
        }
    }

    async fn wait_for_egress_count(
        log: &Arc<std::sync::Mutex<Vec<x0x::files::FileMessage>>>,
        expected_len: usize,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if log.lock().expect("egress log").len() >= expected_len {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "timed out waiting for {expected_len} egress frames (got {})",
                    log.lock().expect("egress log").len()
                );
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test]
    async fn chunk_retry_succeeds_after_n_failures() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, dir) = route_state().await;
        let peer = x0x::identity::AgentId([21; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let payload = b"hello retry world";
        let sha256 = hex::encode(Sha256::digest(payload));
        let source_path = dir.path().join("retry-ok.bin");
        tokio::fs::write(&source_path, payload)
            .await
            .expect("write source");
        let source_path_str = source_path.to_string_lossy().into_owned();

        state.file_transfers.write().await.insert(
            transfer_id.clone(),
            x0x::files::TransferState {
                transfer_id: transfer_id.clone(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "retry-ok.bin".to_string(),
                total_size: payload.len() as u64,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: sha256.clone(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: Some(source_path_str.clone()),
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );

        let fail_counter = Arc::new(AtomicUsize::new(3));
        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_first_egress_sends: Some(Arc::clone(&fail_counter)),
            egress_sent: Some(Arc::clone(&sent_log)),
            chunk_retry_base_backoff: Some(Duration::from_millis(5)),
            chunk_retry_budget: Some(Duration::from_secs(5)),
            ..FileRouteTestHook::default()
        });

        let task_state = Arc::clone(&state);
        let task_tid = transfer_id.clone();
        let task_sha = sha256.clone();
        let stream_task = tokio::spawn(async move {
            stream_file_chunks(&task_state, &task_tid, &source_path_str, &task_sha, &peer).await;
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let transferred = state
                .file_transfers
                .read()
                .await
                .get(&transfer_id)
                .map(|t| t.bytes_transferred)
                .unwrap_or(0);
            if transferred == payload.len() as u64 {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("chunk send did not succeed after retries");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(fail_counter.load(Ordering::SeqCst), 0);

        // Also exercise retries on the trailing Complete frame.
        fail_counter.store(2, Ordering::SeqCst);
        handle_file_message(
            &state,
            &peer,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: transfer_id.clone(),
                sequence: 0,
            },
        )
        .await;

        tokio::time::timeout(Duration::from_secs(2), stream_task)
            .await
            .expect("stream task must finish")
            .expect("stream task join");

        let transfer = state
            .file_transfers
            .read()
            .await
            .get(&transfer_id)
            .cloned()
            .expect("transfer state");
        assert_eq!(transfer.status, x0x::files::TransferStatus::Complete);
        assert!(transfer.error.is_none(), "{:?}", transfer.error);

        let sent = sent_log.lock().expect("egress log");
        let chunk_attempts = sent
            .iter()
            .filter(|m| matches!(m, x0x::files::FileMessage::Chunk(_)))
            .count();
        let complete_attempts = sent
            .iter()
            .filter(|m| matches!(m, x0x::files::FileMessage::Complete(_)))
            .count();
        assert_eq!(chunk_attempts, 4, "3 failures + 1 success");
        assert_eq!(complete_attempts, 3, "2 failures + 1 success");
    }

    #[tokio::test]
    async fn chunk_fails_after_retry_budget_exhausted() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, dir) = route_state().await;
        let peer = x0x::identity::AgentId([22; 32]);
        let payload = b"retry-exhaustion";
        let sha256 = hex::encode(Sha256::digest(payload));
        let source_path = dir.path().join("retry-fail.bin");
        tokio::fs::write(&source_path, payload)
            .await
            .expect("write source");
        let source_path_str = source_path.to_string_lossy().into_owned();

        // Case 1: max attempts (5) exhausted while still within budget.
        let tid_attempts = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            tid_attempts.clone(),
            x0x::files::TransferState {
                transfer_id: tid_attempts.clone(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "retry-fail.bin".to_string(),
                total_size: payload.len() as u64,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: sha256.clone(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: Some(source_path_str.clone()),
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        let sent_attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook_attempts = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_first_egress_sends: Some(Arc::new(AtomicUsize::new(10))),
            egress_sent: Some(Arc::clone(&sent_attempts)),
            chunk_retry_base_backoff: Some(Duration::from_millis(5)),
            chunk_retry_budget: Some(Duration::from_secs(5)),
            ..FileRouteTestHook::default()
        });
        tokio::time::timeout(
            Duration::from_secs(2),
            stream_file_chunks(&state, &tid_attempts, &source_path_str, &sha256, &peer),
        )
        .await
        .expect("max attempts exhaustion must finish quickly");
        let failed_attempts = state
            .file_transfers
            .read()
            .await
            .get(&tid_attempts)
            .cloned()
            .expect("transfer");
        assert_eq!(failed_attempts.status, x0x::files::TransferStatus::Failed);
        assert!(
            failed_attempts
                .error
                .as_deref()
                .unwrap_or("")
                .contains("Send failed at chunk 0"),
            "{:?}",
            failed_attempts.error
        );
        assert_eq!(sent_attempts.lock().expect("log").len(), 5);
        drop(_hook_attempts);

        // Case 2: overall per-chunk wall-clock budget exhausted before 5 attempts.
        let tid_budget = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            tid_budget.clone(),
            x0x::files::TransferState {
                transfer_id: tid_budget.clone(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "retry-budget.bin".to_string(),
                total_size: payload.len() as u64,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: sha256.clone(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: Some(source_path_str.clone()),
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        let sent_budget = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook_budget = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            fail_first_egress_sends: Some(Arc::new(AtomicUsize::new(10))),
            egress_sent: Some(Arc::clone(&sent_budget)),
            chunk_retry_base_backoff: Some(Duration::from_millis(80)),
            chunk_retry_budget: Some(Duration::from_millis(120)),
            ..FileRouteTestHook::default()
        });
        tokio::time::timeout(
            Duration::from_secs(2),
            stream_file_chunks(&state, &tid_budget, &source_path_str, &sha256, &peer),
        )
        .await
        .expect("budget exhaustion must stop within budget");
        let failed_budget = state
            .file_transfers
            .read()
            .await
            .get(&tid_budget)
            .cloned()
            .expect("transfer");
        assert_eq!(failed_budget.status, x0x::files::TransferStatus::Failed);
        assert!(
            failed_budget
                .error
                .as_deref()
                .unwrap_or("")
                .contains("budget"),
            "{:?}",
            failed_budget.error
        );
        let budget_attempts = sent_budget.lock().expect("log").len();
        assert!(
            (1..5).contains(&budget_attempts),
            "expected fewer than 5 attempts before budget expiry, got {budget_attempts}"
        );
    }

    #[tokio::test]
    async fn duplicate_chunk_is_reacked() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        tokio::fs::create_dir_all(&state.transfers_dir)
            .await
            .expect("transfers dir");
        let sender = x0x::identity::AgentId([23; 32]);
        let wrong_sender = x0x::identity::AgentId([24; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();

        let chunk0 = vec![b'a'; x0x::files::DEFAULT_CHUNK_SIZE];
        let chunk1 = b"tail".to_vec();
        let mut hasher = Sha256::new();
        hasher.update(&chunk0);
        hasher.update(&chunk1);
        let sha256 = hex::encode(hasher.finalize());
        let total_size = (chunk0.len() + chunk1.len()) as u64;

        state.file_transfers.write().await.insert(
            transfer_id.clone(),
            test_receiving_transfer(&transfer_id, &sender, "dup.bin", total_size, sha256),
        );

        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            ..FileRouteTestHook::default()
        });

        let msg0 = x0x::files::FileChunk {
            transfer_id: transfer_id.clone(),
            sequence: 0,
            data: BASE64.encode(&chunk0),
        };
        let msg1 = x0x::files::FileChunk {
            transfer_id: transfer_id.clone(),
            sequence: 1,
            data: BASE64.encode(&chunk1),
        };

        handle_file_chunk(&state, &sender, msg0.clone()).await;
        wait_for_egress_count(&sent_log, 1).await;

        // Re-deliver chunk 0 (lost ack scenario) while transfer is still InProgress.
        handle_file_chunk(&state, &sender, msg0.clone()).await;
        wait_for_egress_count(&sent_log, 2).await;
        assert_eq!(
            state
                .file_transfers
                .read()
                .await
                .get(&transfer_id)
                .map(|t| t.bytes_transferred),
            Some(chunk0.len() as u64),
            "duplicate chunk must not double-count bytes"
        );

        // Complete the transfer with chunk 1, then re-deliver chunk 1 as a duplicate.
        handle_file_chunk(&state, &sender, msg1.clone()).await;
        wait_for_egress_count(&sent_log, 3).await;
        assert_eq!(
            state
                .file_transfers
                .read()
                .await
                .get(&transfer_id)
                .map(|t| t.status),
            Some(x0x::files::TransferStatus::Complete)
        );

        handle_file_chunk(&state, &sender, msg1).await;
        wait_for_egress_count(&sent_log, 4).await;

        // Wrong sender duplicate must never emit an ack.
        handle_file_chunk(&state, &wrong_sender, msg0).await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let acks: Vec<u64> = sent_log
            .lock()
            .expect("egress log")
            .iter()
            .filter_map(|m| match m {
                x0x::files::FileMessage::ChunkAck {
                    transfer_id: tid,
                    sequence,
                } if tid == &transfer_id => Some(*sequence),
                _ => None,
            })
            .collect();
        assert_eq!(acks, vec![0, 0, 1, 1]);
    }

    #[tokio::test]
    async fn listener_not_blocked_by_slow_ack() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        tokio::fs::create_dir_all(&state.transfers_dir)
            .await
            .expect("transfers dir");
        let sender = x0x::identity::AgentId([25; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();

        let chunk0 = vec![b'x'; x0x::files::DEFAULT_CHUNK_SIZE];
        let chunk1 = b"end".to_vec();
        let mut hasher = Sha256::new();
        hasher.update(&chunk0);
        hasher.update(&chunk1);
        let sha256 = hex::encode(hasher.finalize());
        let total_size = (chunk0.len() + chunk1.len()) as u64;

        state.file_transfers.write().await.insert(
            transfer_id.clone(),
            test_receiving_transfer(&transfer_id, &sender, "nonblock.bin", total_size, sha256),
        );

        let gate = empty_hook_notify();
        let entered = hook_flag();
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_gate: Some(Arc::clone(&gate)),
            egress_entered: Arc::clone(&entered),
            ..FileRouteTestHook::default()
        });

        tokio::time::timeout(
            Duration::from_secs(1),
            handle_file_message(
                &state,
                &sender,
                x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: transfer_id.clone(),
                    sequence: 0,
                    data: BASE64.encode(&chunk0),
                }),
            ),
        )
        .await
        .expect("chunk 0 must return immediately without waiting on slow ack");

        wait_for_flag(&entered).await;
        assert_eq!(
            state.file_ack_permits.available_permits(),
            FILE_ACK_MAX_IN_FLIGHT - 1,
            "detached ack holds one permit while blocked on egress_gate"
        );

        // Subsequent chunk and another transfer's offer proceed while chunk 0's ack is stuck.
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_file_message(
                &state,
                &sender,
                x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: transfer_id.clone(),
                    sequence: 1,
                    data: BASE64.encode(&chunk1),
                }),
            ),
        )
        .await
        .expect("chunk 1 must not be blocked by chunk 0's slow ack");

        let offer_id = uuid::Uuid::new_v4().to_string();
        tokio::time::timeout(
            Duration::from_secs(1),
            handle_file_message(
                &state,
                &sender,
                x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                    transfer_id: offer_id.clone(),
                    filename: "second.bin".to_string(),
                    size: 10,
                    sha256: "abc".to_string(),
                    chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                    total_chunks: 1,
                }),
            ),
        )
        .await
        .expect("offer must not be blocked by slow chunk acks");

        assert_eq!(
            state
                .file_transfers
                .read()
                .await
                .get(&transfer_id)
                .map(|t| t.status),
            Some(x0x::files::TransferStatus::Complete)
        );
        assert!(state.file_transfers.read().await.contains_key(&offer_id));
        assert_eq!(
            state.file_ack_permits.available_permits(),
            FILE_ACK_MAX_IN_FLIGHT - 2
        );
        assert_eq!(
            state.file_control_ack_permits.available_permits(),
            FILE_CONTROL_ACK_MAX_IN_FLIGHT - 1
        );

        // Release all gated ack tasks and verify both semaphore pools return.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while state.file_ack_permits.available_permits() < FILE_ACK_MAX_IN_FLIGHT
            || state.file_control_ack_permits.available_permits() < FILE_CONTROL_ACK_MAX_IN_FLIGHT
        {
            gate.notify_waiters();
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "permits did not drain: chunk_available={}, control_available={}",
                    state.file_ack_permits.available_permits(),
                    state.file_control_ack_permits.available_permits()
                );
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn pending_chunk_ack_queue_coalesces_highest_and_removes() {
        let sender = x0x::identity::AgentId([31; 32]);
        let mut queue = PendingChunkAckQueue::default();

        queue.record("tx-a".to_string(), sender, 2);
        queue.record("tx-a".to_string(), sender, 5);
        queue.record("tx-a".to_string(), sender, 3);
        assert_eq!(queue.get_sequence("tx-a"), Some(5));

        queue.record("tx-b".to_string(), sender, 1);
        assert_eq!(
            queue.pop_front().map(|(id, ack)| (id, ack.sequence)),
            Some(("tx-a".to_string(), 5))
        );
        assert_eq!(
            queue.pop_front().map(|(id, ack)| (id, ack.sequence)),
            Some(("tx-b".to_string(), 1))
        );
        assert!(queue.is_empty());

        queue.record("tx-c".to_string(), sender, 4);
        queue.record("tx-d".to_string(), sender, 7);
        assert!(queue.remove("tx-c").is_some());
        assert_eq!(
            queue.pop_front().map(|(id, ack)| (id, ack.sequence)),
            Some(("tx-d".to_string(), 7))
        );
        assert!(queue.pop_front().is_none());
        assert!(queue.is_empty());
    }

    #[tokio::test]
    async fn chunk_ack_permit_exhaustion_delivers_final_ack_and_completes_transfer() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (sender_state, sender_dir) = route_state().await;
        let (receiver_state, _receiver_dir) = route_state().await;
        tokio::fs::create_dir_all(&receiver_state.transfers_dir)
            .await
            .expect("receiver transfers dir");

        let sender_id = sender_state.agent.agent_id();
        let receiver_id = receiver_state.agent.agent_id();

        let gate = empty_hook_notify();
        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_gate: Some(Arc::clone(&gate)),
            gate_only_chunk_acks: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            ..FileRouteTestHook::default()
        });

        // Saturate every chunk-ack permit with blocked outbound acks on a filler transfer.
        let filler_tid = uuid::Uuid::new_v4().to_string();
        let mut filler_state = test_receiving_transfer(
            &filler_tid,
            &sender_id,
            "filler.bin",
            FILE_ACK_MAX_IN_FLIGHT as u64 + 1,
            "unused".to_string(),
        );
        filler_state.chunk_size = 1;
        filler_state.total_chunks = FILE_ACK_MAX_IN_FLIGHT as u64 + 1;
        receiver_state
            .file_transfers
            .write()
            .await
            .insert(filler_tid.clone(), filler_state);

        for seq in 0..FILE_ACK_MAX_IN_FLIGHT as u64 {
            handle_file_chunk(
                &receiver_state,
                &sender_id,
                x0x::files::FileChunk {
                    transfer_id: filler_tid.clone(),
                    sequence: seq,
                    data: BASE64.encode([b'f']),
                },
            )
            .await;
        }
        wait_for_egress_count(&sent_log, FILE_ACK_MAX_IN_FLIGHT).await;
        assert_eq!(receiver_state.file_ack_permits.available_permits(), 0);

        // Prepare a 3-chunk target transfer on both sender and receiver.
        let target_tid = uuid::Uuid::new_v4().to_string();
        let chunk0 = vec![b'a'; x0x::files::DEFAULT_CHUNK_SIZE];
        let chunk1 = vec![b'b'; x0x::files::DEFAULT_CHUNK_SIZE];
        let chunk2 = b"final".to_vec();
        let mut full_payload = Vec::with_capacity(chunk0.len() + chunk1.len() + chunk2.len());
        full_payload.extend_from_slice(&chunk0);
        full_payload.extend_from_slice(&chunk1);
        full_payload.extend_from_slice(&chunk2);
        let sha256 = hex::encode(Sha256::digest(&full_payload));
        let total_size = full_payload.len() as u64;

        let source_path = sender_dir.path().join("exhausted.bin");
        tokio::fs::write(&source_path, &full_payload)
            .await
            .expect("write source");
        let source_path_str = source_path.to_string_lossy().into_owned();

        sender_state.file_transfers.write().await.insert(
            target_tid.clone(),
            x0x::files::TransferState {
                transfer_id: target_tid.clone(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: hex::encode(receiver_id.as_bytes()),
                filename: "exhausted.bin".to_string(),
                total_size,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: sha256.clone(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: Some(source_path_str.clone()),
                output_path: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 3,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        receiver_state.file_transfers.write().await.insert(
            target_tid.clone(),
            test_receiving_transfer(&target_tid, &sender_id, "exhausted.bin", total_size, sha256),
        );

        let task_sender = Arc::clone(&sender_state);
        let task_tid = target_tid.clone();
        let task_sha = sender_state
            .file_transfers
            .read()
            .await
            .get(&target_tid)
            .expect("sender transfer")
            .sha256
            .clone();
        let stream_task = tokio::spawn(async move {
            stream_file_chunks(
                &task_sender,
                &task_tid,
                &source_path_str,
                &task_sha,
                &receiver_id,
            )
            .await;
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let transferred = sender_state
                .file_transfers
                .read()
                .await
                .get(&target_tid)
                .map(|t| t.bytes_transferred)
                .unwrap_or(0);
            if transferred == total_size {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("sender did not finish streaming chunks");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Deliver all 3 chunks to the receiver while chunk-ack permits are 0.
        for (seq, bytes) in [chunk0, chunk1, chunk2].into_iter().enumerate() {
            handle_file_chunk(
                &receiver_state,
                &sender_id,
                x0x::files::FileChunk {
                    transfer_id: target_tid.clone(),
                    sequence: seq as u64,
                    data: BASE64.encode(&bytes),
                },
            )
            .await;
        }
        assert_eq!(
            receiver_state
                .file_transfers
                .read()
                .await
                .get(&target_tid)
                .map(|t| t.status),
            Some(x0x::files::TransferStatus::Complete)
        );
        assert_eq!(receiver_state.file_ack_permits.available_permits(), 0);
        assert_eq!(
            lock_pending_chunk_acks(&receiver_state).get_sequence(&target_tid),
            Some(2),
            "pending chunk acks must coalesce to the final chunk sequence"
        );

        // Control acks must still dispatch while chunk-ack permits are exhausted.
        let offer_tid = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &receiver_state,
            &sender_id,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: offer_tid.clone(),
                filename: "control.bin".to_string(),
                size: 4,
                sha256: "abc".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
        )
        .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let has_control_ack = sent_log.lock().expect("egress log").iter().any(|m| {
                matches!(
                    m,
                    x0x::files::FileMessage::ControlAck { transfer_id, op }
                        if transfer_id == &offer_tid && op == CONTROL_OP_OFFER
                )
            });
            if has_control_ack {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("control ack was starved while chunk-ack permits were exhausted");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Clear the gate so drained acks send cleanly, then wake the blocked tasks.
        if let Some(hook) = FILE_ROUTE_TEST_HOOK
            .lock()
            .expect("file route test hook")
            .as_mut()
        {
            hook.egress_gate = None;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while receiver_state.file_ack_permits.available_permits() < FILE_ACK_MAX_IN_FLIGHT {
            gate.notify_waiters();
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "chunk ack permits did not drain: available={}",
                    receiver_state.file_ack_permits.available_permits()
                );
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(lock_pending_chunk_acks(&receiver_state).is_empty());

        let target_acks: Vec<u64> = sent_log
            .lock()
            .expect("egress log")
            .iter()
            .filter_map(|m| match m {
                x0x::files::FileMessage::ChunkAck {
                    transfer_id,
                    sequence,
                } if transfer_id == &target_tid => Some(*sequence),
                _ => None,
            })
            .collect();
        assert_eq!(
            target_acks,
            vec![2],
            "coalesced pending ack must deliver the final chunk sequence"
        );

        handle_file_message(
            &sender_state,
            &receiver_id,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: target_tid.clone(),
                sequence: 2,
            },
        )
        .await;

        tokio::time::timeout(Duration::from_secs(2), stream_task)
            .await
            .expect("sender stream task must complete once final ack arrives")
            .expect("stream task join");

        let sender_transfer = sender_state
            .file_transfers
            .read()
            .await
            .get(&target_tid)
            .cloned()
            .expect("sender transfer");
        assert_eq!(sender_transfer.status, x0x::files::TransferStatus::Complete);
        assert!(
            sender_transfer.error.is_none(),
            "{:?}",
            sender_transfer.error
        );
        assert!(sent_log.lock().expect("egress log").iter().any(|m| {
            matches!(
                m,
                x0x::files::FileMessage::Complete(c) if c.transfer_id == target_tid
            )
        }));
    }

    #[tokio::test]
    async fn permanent_frame_send_error_is_not_retried() {
        assert!(is_permanent_dm_error(&x0x::dm::DmError::PayloadTooLarge {
            len: 200,
            max: 100,
        }));
        assert!(is_permanent_dm_error(
            &x0x::dm::DmError::RecipientRejected {
                reason: "blocked".to_string(),
            }
        ));
        assert!(!is_permanent_dm_error(&x0x::dm::DmError::Timeout {
            retries: 1,
            elapsed: Duration::from_secs(1),
            reason: x0x::dm::TimeoutReason::AckTimeout,
            stages: None,
        }));
        assert!(!is_permanent_dm_error(
            &x0x::dm::DmError::RecipientUndiscovered("pending".to_string())
        ));
        assert!(!is_permanent_dm_error(
            &x0x::dm::DmError::PeerDisconnected {
                reason: "closed".to_string(),
            }
        ));

        let (state, _dir) = route_state().await;
        let attempts = Arc::new(AtomicUsize::new(0));
        let result = send_file_stream_frame_with_retry(&state, "tx-perm", "chunk 0", || {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Err(FileSendError::Permanent("payload too large".to_string()))
            }
        })
        .await;

        assert_eq!(result.unwrap_err(), "payload too large");
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }
}
