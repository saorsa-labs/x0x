//! Route handlers (`category: "files"` in `src/api/mod.rs`).
//!
//! Extracted verbatim from `src/server/mod.rs` as part of the #125 / WS1.4
//! server decomposition. The router registrations stay in the parent module.

use super::super::sse::{emit_broadcast, SseEvent};
use super::super::state::AppState;
use super::super::{api_error, bad_request, not_found, parse_agent_id_hex};
use crate as x0x;
use axum::extract::{Path, Query, State};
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

pub(in crate::server) const FILE_PROGRESS_EVENT: &str = "file:progress";
const FILE_ACCEPTED_EVENT: &str = "file:accepted";
const FILE_REJECTED_EVENT: &str = "file:rejected";
const FILE_DECLINED_EVENT: &str = "file:declined";
const FILE_FAILED_EVENT: &str = "file:failed";
const FILE_COMPLETE_EVENT: &str = "file:complete";
const FILE_DELETED_EVENT: &str = "file:deleted";

/// At most one `file:progress` event per transfer in this window.
const FILE_PROGRESS_WINDOW: Duration = Duration::from_millis(250);

fn transfer_state_api_json(
    t: &x0x::files::TransferState,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut value = serde_json::to_value(t)?;
    if let Some(obj) = value.as_object_mut() {
        if let Some(started_utc) =
            x0x_api::timestamp::try_format_utc_rfc3339_ms(t.started_at_unix_ms)
        {
            obj.insert(
                "started_at_utc".to_string(),
                serde_json::Value::String(started_utc),
            );
        }
        if let Some(completed_ms) = t.completed_at_unix_ms {
            if let Some(completed_utc) = x0x_api::timestamp::try_format_utc_rfc3339_ms(completed_ms)
            {
                obj.insert(
                    "completed_at_utc".to_string(),
                    serde_json::Value::String(completed_utc),
                );
            }
        }
    }
    Ok(value)
}

fn transfer_event_data(t: &x0x::files::TransferState) -> serde_json::Value {
    let mut data = serde_json::json!({
        "transfer_id": t.transfer_id,
        "direction": t.direction,
        "remote_agent_id": t.remote_agent_id,
        "filename": t.filename,
        "status": t.status,
        "bytes_transferred": t.bytes_transferred,
        "total_size": t.total_size,
        "started_at_unix_ms": t.started_at_unix_ms,
    });
    if let Some(started_utc) = x0x_api::timestamp::try_format_utc_rfc3339_ms(t.started_at_unix_ms) {
        data["started_at_utc"] = serde_json::json!(started_utc);
    }
    if let Some(completed_ms) = t.completed_at_unix_ms {
        data["completed_at_unix_ms"] = serde_json::json!(completed_ms);
        if let Some(completed_utc) = x0x_api::timestamp::try_format_utc_rfc3339_ms(completed_ms) {
            data["completed_at_utc"] = serde_json::json!(completed_utc);
        }
    }
    if let Some(error) = &t.error {
        data["error"] = serde_json::json!(error);
    }
    data
}

/// Callers hold the transfer table lock, so events leave in the order of the
/// state changes they report.
fn emit_transfer_event(state: &AppState, event_type: &str, t: &x0x::files::TransferState) {
    emit_broadcast(state, event_type, transfer_event_data(t));
}

/// The first terminal status stands, so a client sees one terminal event for
/// each transfer.
fn fail_transfer(state: &AppState, t: &mut x0x::files::TransferState, error: String) {
    if t.status.is_terminal() {
        return;
    }
    t.status = x0x::files::TransferStatus::Failed;
    t.error = Some(error);
    t.completed_at_unix_ms = Some(file_transfer_now().1);
    emit_transfer_event(state, FILE_FAILED_EVENT, t);
}

async fn mark_transfer_failed(state: &AppState, transfer_id: &str, error: String) {
    let mut transfers = state.file_transfers.write().await;
    if let Some(t) = transfers.get_mut(transfer_id) {
        fail_transfer(state, t, error);
    }
}

/// Emit one `file:progress` with the latest byte count when the window ends.
/// A transfer that ended inside the window emits only its terminal event.
fn schedule_file_progress(state: &Arc<AppState>, transfer_id: &str) {
    if !state.file_transfers.arm_progress(transfer_id) {
        return;
    }
    let task_state = Arc::clone(state);
    let id = transfer_id.to_string();
    let spawned = state.spawn_detached(async move {
        tokio::time::sleep(FILE_PROGRESS_WINDOW).await;
        task_state.file_transfers.disarm_progress(&id);
        let transfers = task_state.file_transfers.read().await;
        if let Some(t) = transfers
            .get(&id)
            .filter(|t| t.status == x0x::files::TransferStatus::InProgress)
        {
            emit_transfer_event(&task_state, FILE_PROGRESS_EVENT, t);
        }
    });
    if !spawned {
        state.file_transfers.disarm_progress(transfer_id);
    }
}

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

/// #2647: while the sender waits for a chunk ack, re-send the chunks that are
/// still unacked after this long without ack progress. The chunk send itself
/// can succeed while the receiver's chunk ack is lost or fails on a slow or
/// NAT-hard reverse path; the receiver re-acks a duplicate chunk, so the
/// re-send lets the sender recover instead of failing at
/// FILE_CHUNK_ACK_TIMEOUT. The wait still fails at that overall deadline.
const FILE_CHUNK_ACK_RETRANSMIT_AFTER: Duration = Duration::from_secs(5);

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
    /// slot open to callers that construct [`Self::new`] directly. Outgoing
    /// file transfers and control-ack slots bind the addressed peer.
    expected_sender: Option<AgentId>,
    kind: AckSlotKind,
    /// Exclusive upper bound on valid chunk sequences for outgoing transfers.
    max_chunks: Option<u64>,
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
            max_chunks: None,
            waiters: AtomicUsize::new(0),
        }
    }

    fn for_chunk_transfer(recipient: AgentId, total_chunks: u64) -> Self {
        Self {
            expected_sender: Some(recipient),
            kind: AckSlotKind::Chunk,
            max_chunks: Some(total_chunks),
            ..Self::new()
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

    fn accepts_chunk_sequence(&self, sequence: u64) -> bool {
        sequence != u64::MAX && self.max_chunks.is_none_or(|total| sequence < total)
    }

    pub(in crate::server) fn record_ack(&self, sequence: u64) {
        if sequence == u64::MAX {
            return;
        }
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

/// Everything the sender needs to re-send unacked chunks while it waits.
struct ChunkRetransmit<'a> {
    state: &'a Arc<AppState>,
    transfer_id: &'a str,
    agent_id: &'a AgentId,
    unacked: &'a mut UnackedSentChunks,
}

/// Block until `last_acked >= n.saturating_sub(FILE_CHUNK_WINDOW)`, i.e.
/// until the sender's in-flight count would drop back to (or below) the
/// window. For the first `FILE_CHUNK_WINDOW` chunks this returns immediately
/// because the window isn't yet saturated.
pub(in crate::server) async fn wait_for_chunk_window(
    slot: &FileChunkAckSlot,
    n: u64,
) -> std::result::Result<(), String> {
    wait_for_chunk_ack(slot, n.checked_sub(FILE_CHUNK_WINDOW), "file chunk", None).await
}

async fn wait_for_chunk_window_with_retransmit(
    slot: &FileChunkAckSlot,
    n: u64,
    retransmit: Option<&mut ChunkRetransmit<'_>>,
) -> std::result::Result<(), String> {
    wait_for_chunk_ack(
        slot,
        n.checked_sub(FILE_CHUNK_WINDOW),
        "file chunk",
        retransmit,
    )
    .await
}

/// Wait until the receiver's high-water ack reaches required.
///
/// required == None means nothing has to be acked yet. When retransmit is
/// set, the unacked chunks are re-sent whenever no ack progress arrives for
/// chunk_ack_retransmit_after(), and the wait still fails at
/// chunk_ack_timeout() measured from the start of this wait.
async fn wait_for_chunk_ack(
    slot: &FileChunkAckSlot,
    required: Option<u64>,
    what: &str,
    mut retransmit: Option<&mut ChunkRetransmit<'_>>,
) -> std::result::Result<(), String> {
    let Some(required) = required else {
        return Ok(());
    };
    let deadline = tokio::time::Instant::now() + chunk_ack_timeout();
    let stall = chunk_ack_retransmit_after();
    let mut seen_acked = slot.last_acked.load(Ordering::SeqCst);
    let mut stall_deadline = tokio::time::Instant::now() + stall;
    loop {
        let acked = slot.last_acked.load(Ordering::SeqCst);
        if acked != u64::MAX && acked >= required {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(format!(
                "timeout waiting for {what} ack >= {required}; last_acked={}",
                if acked == u64::MAX {
                    "<none>".to_string()
                } else {
                    acked.to_string()
                }
            ));
        }
        if acked != seen_acked {
            // Progress: give the receiver a fresh stall interval.
            seen_acked = acked;
            stall_deadline = now + stall;
        }
        let notified = slot.notify.notified();
        tokio::pin!(notified);
        let can_retransmit = retransmit.is_some();
        if can_retransmit && now >= stall_deadline {
            if let Some(ctx) = retransmit.as_deref_mut() {
                ctx.unacked
                    .retransmit(ctx.state, ctx.transfer_id, ctx.agent_id, slot, deadline)
                    .await;
            }
            stall_deadline = tokio::time::Instant::now() + stall;
            continue;
        }
        let wake_at = if can_retransmit {
            stall_deadline.min(deadline)
        } else {
            deadline
        };
        tokio::select! {
            _ = notified.as_mut() => {}
            _ = tokio::time::sleep_until(wake_at) => {}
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
type SentFileMessages = Arc<std::sync::Mutex<Vec<(AgentId, x0x::files::FileMessage)>>>;

#[cfg(test)]
#[derive(Clone)]
struct FileRouteTestHook {
    stub_egress: bool,
    fail_egress: bool,
    sent_messages: Option<SentFileMessages>,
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
    chunk_ack_timeout: Option<Duration>,
    chunk_ack_retransmit_after: Option<Duration>,
}

#[cfg(test)]
impl Default for FileRouteTestHook {
    fn default() -> Self {
        Self {
            stub_egress: false,
            fail_egress: false,
            sent_messages: None,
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
            chunk_ack_timeout: None,
            chunk_ack_retransmit_after: None,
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

#[cfg(test)]
async fn maybe_intercept_egress(
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> Option<std::result::Result<x0x::dm::DmReceipt, String>> {
    let hook = file_route_test_hook()?;
    if let Some(log) = &hook.sent_messages {
        if let Ok(mut guard) = log.lock() {
            guard.push((*agent_id, msg.clone()));
        }
    }
    hook.egress_entered.store(true, Ordering::SeqCst);
    if let Some(log) = hook.egress_sent {
        if let Ok(mut guard) = log.lock() {
            guard.push(msg.clone());
        }
    }
    if let Some(gate) = hook.egress_gate {
        if !hook.gate_only_chunk_acks || matches!(msg, x0x::files::FileMessage::ChunkAck { .. }) {
            gate.notified().await;
        }
    }
    if hook.fail_egress {
        return Some(Err("simulated egress failure".to_string()));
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

#[cfg(test)]
fn chunk_ack_timeout() -> Duration {
    file_route_test_hook()
        .and_then(|hook| hook.chunk_ack_timeout)
        .unwrap_or(FILE_CHUNK_ACK_TIMEOUT)
}

#[cfg(not(test))]
fn chunk_ack_timeout() -> Duration {
    FILE_CHUNK_ACK_TIMEOUT
}

#[cfg(test)]
fn chunk_ack_retransmit_after() -> Duration {
    file_route_test_hook()
        .and_then(|hook| hook.chunk_ack_retransmit_after)
        .unwrap_or(FILE_CHUNK_ACK_RETRANSMIT_AFTER)
}

#[cfg(not(test))]
fn chunk_ack_retransmit_after() -> Duration {
    FILE_CHUNK_ACK_RETRANSMIT_AFTER
}

fn slot_acked_at_least(slot: &FileChunkAckSlot, sequence: u64) -> bool {
    let acked = slot.last_acked.load(Ordering::SeqCst);
    acked != u64::MAX && acked >= sequence
}

/// #2647: chunks the sender has sent successfully but that the receiver has
/// not acked yet, keyed by sequence, kept so they can be re-sent when the
/// receiver's ack does not arrive. Bounded by FILE_CHUNK_WINDOW because the
/// sender never runs further ahead than the window.
#[derive(Default)]
struct UnackedSentChunks {
    chunks: std::collections::BTreeMap<u64, x0x::files::FileMessage>,
}

impl UnackedSentChunks {
    fn record(&mut self, sequence: u64, msg: x0x::files::FileMessage) {
        self.chunks.insert(sequence, msg);
    }

    /// Forget every chunk the receiver's high-water ack now covers.
    fn drop_acked(&mut self, slot: &FileChunkAckSlot) {
        let acked = slot.last_acked.load(Ordering::SeqCst);
        if acked != u64::MAX {
            self.chunks = self.chunks.split_off(&acked.saturating_add(1));
        }
    }

    /// Re-send each still-unacked chunk once. A failed re-send is logged and
    /// ignored: the next stall interval tries again, and the overall ack
    /// deadline still bounds the wait.
    async fn retransmit(
        &mut self,
        state: &Arc<AppState>,
        transfer_id: &str,
        agent_id: &AgentId,
        slot: &FileChunkAckSlot,
        deadline: tokio::time::Instant,
    ) {
        self.drop_acked(slot);
        for (sequence, msg) in &self.chunks {
            if state.shutdown_started.is_cancelled() {
                return;
            }
            if slot_acked_at_least(slot, *sequence) {
                // Acks are a high-water mark, so this only happens when an
                // ack landed mid-round; skip this chunk and keep going.
                continue;
            }
            tracing::warn!(
                transfer_id,
                sequence,
                "no file chunk ack progress; re-sending unacked chunk"
            );
            // Bound the re-send by the overall ack deadline and shutdown so a
            // slow re-send cannot stretch the wait past the deadline.
            let result = tokio::select! {
                biased;
                _ = state.shutdown_started.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => return,
                result = send_file_chunk_message(state, agent_id, msg) => result,
            };
            if let Err(error) = result {
                tracing::warn!(
                    transfer_id,
                    sequence,
                    error = %error.into_message(),
                    "re-sending unacked file chunk failed"
                );
            }
        }
    }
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
            | x0x::dm::DmError::AckSemanticsUnavailable { .. }
            | x0x::dm::DmError::IdempotencyConflict { .. }
            | x0x::dm::DmError::RecipientRefusedPayload { .. }
    )
}

async fn deliver_file_message_with_config(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
    config: x0x::dm::DmSendConfig,
) -> std::result::Result<x0x::dm::DmReceipt, FileSendError> {
    #[cfg(test)]
    if let Some(res) = maybe_intercept_egress(agent_id, msg).await {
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

async fn send_file_message_classified(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> std::result::Result<x0x::dm::DmReceipt, FileSendError> {
    let config = file_transfer_control_send_config();
    let Some(op) = control_op(msg) else {
        return deliver_file_message_with_config(state, agent_id, msg, config).await;
    };
    let Some(transfer_id) = control_transfer_id(msg) else {
        return deliver_file_message_with_config(state, agent_id, msg, config).await;
    };
    // Wait only when a current verified advert sets bit 3. A v0.47.0 peer
    // does not advertise it. No verified advert uses that same path: the
    // transport receipt is success and the sender does not wait.
    if !peer_advertises_file_control_ack(state, agent_id) {
        return deliver_file_message_with_config(state, agent_id, msg, config).await;
    }
    let key = control_ack_key(op, transfer_id);
    let slot = register_control_waiter(state, agent_id, &key).await;
    if state.shutdown_started.is_cancelled() {
        release_control_waiter(state, &key, &slot).await;
        return Err(FileSendError::Permanent(shutdown_error()));
    }
    let sent = tokio::select! {
        biased;
        _ = state.shutdown_started.cancelled() => {
            release_control_waiter(state, &key, &slot).await;
            return Err(FileSendError::Permanent(shutdown_error()));
        }
        sent = deliver_file_message_with_config(state, agent_id, msg, config) => sent,
    };
    if let Err(error) = sent {
        release_control_waiter(state, &key, &slot).await;
        return Err(error);
    }
    let waited = tokio::select! {
        biased;
        _ = state.shutdown_started.cancelled() => {
            release_control_waiter(state, &key, &slot).await;
            return Err(FileSendError::Permanent(shutdown_error()));
        }
        waited = wait_for_control_ack(&slot) => waited,
    };
    release_control_waiter(state, &key, &slot).await;
    waited.map_err(FileSendError::Transient)?;
    sent
}

async fn send_file_message(
    state: &Arc<AppState>,
    agent_id: &AgentId,
    msg: &x0x::files::FileMessage,
) -> std::result::Result<x0x::dm::DmReceipt, String> {
    send_file_message_classified(state, agent_id, msg)
        .await
        .map_err(FileSendError::into_message)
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
            if let Err(e) = crate::fs_private::ensure_private_dir(&state.transfers_dir) {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to create transfer spool: {e}"),
                );
            }
            let spool_path = state.transfers_dir.join(format!("{transfer_id}.send"));
            if let Err(e) = crate::secret_file::write_secret_file(&spool_path, &data).await {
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
        file_exists: None,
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
            mark_transfer_failed(&state, &transfer_id, format!("Failed to send offer: {e}")).await;
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("send offer failed: {e}"),
            )
        }
    }
}

/// Query of `DELETE /files/transfers/:id`.
#[derive(Debug, Default, serde::Deserialize)]
pub(in crate::server) struct DeleteTransferQuery {
    #[serde(default)]
    delete_file: bool,
}

async fn populate_transfer_file_exists(transfer: &mut x0x::files::TransferState) {
    if transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.status == x0x::files::TransferStatus::Complete
    {
        if let Some(path) = transfer.output_path.as_deref() {
            let exists = tokio::fs::symlink_metadata(path)
                .await
                .is_ok_and(|meta| meta.file_type().is_file());
            transfer.file_exists = Some(exists);
            return;
        }
    }
    transfer.file_exists = None;
}

/// Validate that `output_path` is a regular file directly inside
/// `transfers_dir` (no symlink, no path traversal) and remove it.
///
/// Returns `Ok(true)` if removed, `Ok(false)` if already missing (`NotFound`),
/// or `Err((status, message))` on validation or filesystem failure.
async fn remove_received_transfer_file(
    transfers_dir: &FsPath,
    output_path: &str,
) -> std::result::Result<bool, (StatusCode, String)> {
    let out_path = FsPath::new(output_path);
    if out_path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "transfer output_path must not contain parent-directory traversal".to_string(),
        ));
    }

    let canon_dir = match tokio::fs::canonicalize(transfers_dir).await {
        Ok(dir) => Some(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to inspect transfers directory: {e}"),
            ));
        }
    };

    let single_child_name = |base: &FsPath| -> Option<std::ffi::OsString> {
        let rel = out_path.strip_prefix(base).ok()?;
        let mut comps = rel.components();
        let first = comps.next()?;
        if comps.next().is_some() {
            return None;
        }
        match first {
            std::path::Component::Normal(name) if !name.is_empty() => Some(name.to_os_string()),
            _ => None,
        }
    };

    let file_name = single_child_name(transfers_dir)
        .or_else(|| canon_dir.as_deref().and_then(single_child_name))
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "transfer output_path must be directly inside transfers_dir".to_string(),
            )
        })?;

    let Some(canon_dir) = canon_dir else {
        return Ok(false);
    };

    let target = canon_dir.join(&file_name);
    match tokio::fs::symlink_metadata(&target).await {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "transfer output_path is not a regular file".to_string(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to inspect received file: {e}"),
            ));
        }
    }

    match tokio::fs::remove_file(&target).await {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to remove received file: {e}"),
        )),
    }
}

/// GET /files/transfers — list all file transfers.
pub(in crate::server) async fn file_transfers_handler(
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    let mut list: Vec<x0x::files::TransferState> = {
        let transfers = state.file_transfers.read().await;
        transfers.values().cloned().collect()
    };
    for transfer in &mut list {
        populate_transfer_file_exists(transfer).await;
    }
    match list
        .iter()
        .map(transfer_state_api_json)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(views) => (
            StatusCode::OK,
            Json(serde_json::json!({"ok": true, "transfers": views})),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(
                serde_json::json!({"ok": false, "error": format!("failed to serialize transfers: {e}")}),
            ),
        ),
    }
}

/// GET /files/transfers/:id — get a single transfer's status.
pub(in crate::server) async fn file_transfer_status_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let maybe = {
        let transfers = state.file_transfers.read().await;
        transfers.get(&id).cloned()
    };
    match maybe {
        Some(mut t) => {
            populate_transfer_file_exists(&mut t).await;
            match transfer_state_api_json(&t) {
                Ok(view) => (
                    StatusCode::OK,
                    Json(serde_json::json!({"ok": true, "transfer": view})),
                ),
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(
                        serde_json::json!({"ok": false, "error": format!("failed to serialize transfer: {e}")}),
                    ),
                ),
            }
        }
        None => not_found("transfer not found"),
    }
}

/// DELETE /files/transfers/:id — delete a file transfer record (and optionally its received file).
pub(in crate::server) async fn file_transfer_delete_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<DeleteTransferQuery>,
) -> (StatusCode, Json<serde_json::Value>) {
    let (removed, file_deleted) = {
        let mut transfers = state.file_transfers.write().await;
        let Some(transfer) = transfers.get(&id) else {
            return not_found("transfer not found");
        };
        if transfer.status == x0x::files::TransferStatus::InProgress || transfer.chunk_admit_held {
            return api_error(
                StatusCode::CONFLICT,
                "cannot delete an in-progress transfer",
            );
        }

        let file_deleted = if query.delete_file
            && transfer.direction == x0x::files::TransferDirection::Receiving
            && transfer.status == x0x::files::TransferStatus::Complete
        {
            if let Some(output_path) = transfer.output_path.as_deref() {
                match remove_received_transfer_file(&state.transfers_dir, output_path).await {
                    Ok(deleted) => deleted,
                    Err((status, message)) => return api_error(status, message),
                }
            } else {
                false
            }
        } else {
            false
        };

        let Some(removed) = transfers.remove(&id) else {
            return not_found("transfer not found");
        };
        state.file_transfers.mark_deleted(&removed);
        let mut data = transfer_event_data(&removed);
        data["file_deleted"] = serde_json::json!(file_deleted);
        emit_broadcast(&state, FILE_DELETED_EVENT, data);
        (removed, file_deleted)
    };

    state.file_transfers.disarm_progress(&id);
    state.receive_hashers.write().await.remove(&id);
    state.pending_file_chunks.write().await.remove(&id);
    state.file_chunk_acks.write().await.remove(&id);
    // Keep any coalesced final-chunk ack for a completed receive so deleting
    // on `file:complete` cannot strand the sender waiting for that ack.
    if !(removed.direction == x0x::files::TransferDirection::Receiving
        && removed.status == x0x::files::TransferStatus::Complete)
    {
        lock_pending_chunk_acks(&state).remove(&id);
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "transfer_id": removed.transfer_id,
            "file_deleted": file_deleted,
        })),
    )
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
                let newly_accepted = t.status == x0x::files::TransferStatus::Pending;
                t.status = x0x::files::TransferStatus::InProgress;
                t.accept_dispatched = true;
                if newly_accepted {
                    emit_transfer_event(&state, FILE_ACCEPTED_EVENT, t);
                }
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
        || !is_supported_offer_chunk_size(req.chunk_size)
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
            file_exists: None,
            chunk_size: req.chunk_size,
            total_chunks: req.total_chunks,
            accept_dispatched: true,
            chunk_admit_held: false,
        };
        emit_transfer_event(&state, FILE_ACCEPTED_EVENT, &transfer);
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
    emit_broadcast(
        &state,
        FILE_DECLINED_EVENT,
        serde_json::json!({
            "transfer_id": req.transfer_id,
            "direction": x0x::files::TransferDirection::Receiving,
            "remote_agent_id": req.sender_hex,
            "filename": req.filename,
            "total_size": req.size,
            "received_at_unix_ms": req.received_at_unix_ms,
            "received_at_utc": x0x_api::timestamp::format_utc_rfc3339_ms(req.received_at_unix_ms),
        }),
    );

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
                emit_transfer_event(&state, FILE_REJECTED_EVENT, t);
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
                if !slot.accepts_ack(AckSlotKind::Chunk, sender) {
                    tracing::warn!(
                        transfer_id,
                        sender = %hex::encode(sender.as_bytes()),
                        "ignored file chunk ack for unexpected sender or control waiter"
                    );
                } else if !slot.accepts_chunk_sequence(sequence) {
                    tracing::warn!(
                        transfer_id,
                        sequence,
                        sender = %hex::encode(sender.as_bytes()),
                        "ignored out-of-range file chunk ack"
                    );
                } else {
                    slot.record_ack(sequence);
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

/// Senders always use `DEFAULT_CHUNK_SIZE`, which is sized so that an encoded
/// chunk fits in one DM envelope.
fn is_supported_offer_chunk_size(chunk_size: usize) -> bool {
    (1..=x0x::files::DEFAULT_CHUNK_SIZE).contains(&chunk_size)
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

    if !is_safe_offer_filename(&offer.filename) {
        tracing::warn!(
            "Rejected file offer from {sender_hex}: invalid filename {:?}",
            offer.filename
        );
        return;
    }

    if !is_supported_offer_chunk_size(offer.chunk_size) {
        tracing::warn!(
            "Rejected file offer from {sender_hex}: chunk size {} is not in 1..={}",
            offer.chunk_size,
            x0x::files::DEFAULT_CHUNK_SIZE
        );
        return;
    }

    if is_stranger_offer {
        let transfer_id = offer.transfer_id.to_ascii_lowercase();
        let outcome = {
            let transfers = state.file_transfers.read().await;
            if state.file_transfers.is_deleted(&transfer_id) {
                tracing::debug!(
                    transfer_id = %transfer_id,
                    sender = %sender_hex,
                    "dropped late stranger file offer for deleted transfer"
                );
                return;
            }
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
            (
                now_ms,
                state.file_requests.enqueue(req, std::time::Instant::now()),
            )
        };
        let (received_at_unix_ms, outcome) = outcome;
        match outcome {
            super::super::state::FileRequestEnqueueOutcome::Inserted => {
                dispatch_file_control_ack(state, sender, &transfer_id, CONTROL_OP_OFFER);
                let _ = state.broadcast_tx.send(SseEvent {
                    event_type: "file:request".to_string(),
                    data: serde_json::json!({
                        "transfer_id": transfer_id,
                        "filename": offer.filename,
                        "size": offer.size,
                        "sender": sender_hex,
                        "received_at_unix_ms": received_at_unix_ms,
                        "received_at_utc": x0x_api::timestamp::format_utc_rfc3339_ms(received_at_unix_ms),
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
        file_exists: None,
        chunk_size: offer.chunk_size,
        total_chunks: offer.total_chunks,
        accept_dispatched: false,
        chunk_admit_held: false,
    };

    {
        let mut transfers = state.file_transfers.write().await;
        if state.file_transfers.is_deleted(&offer.transfer_id) {
            tracing::debug!(
                transfer_id = %offer.transfer_id,
                sender = %sender_hex,
                "dropped late trusted file offer for deleted transfer"
            );
            return;
        }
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

    dispatch_file_control_ack(state, sender, &offer.transfer_id, CONTROL_OP_OFFER);

    // Emit SSE event so apps can be notified
    let _ = state.broadcast_tx.send(SseEvent {
        event_type: "file:offer".to_string(),
        data: serde_json::json!({
            "transfer_id": offer.transfer_id,
            "filename": offer.filename,
            "size": offer.size,
            "sender": sender_hex,
            "received_at_unix_ms": now_ms,
            "received_at_utc": x0x_api::timestamp::format_utc_rfc3339_ms(now_ms),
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
                emit_transfer_event(state, FILE_ACCEPTED_EVENT, t);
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
        mark_transfer_failed(state, transfer_id, "No source path available".to_string()).await;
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
        mark_transfer_failed(state, transfer_id, "daemon is shutting down".to_string()).await;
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
    let total_chunks = state
        .file_transfers
        .read()
        .await
        .get(transfer_id)
        .map_or(0, |t| t.total_chunks);
    let ack_slot = Arc::new(FileChunkAckSlot::for_chunk_transfer(
        *agent_id,
        total_chunks,
    ));
    state
        .file_chunk_acks
        .write()
        .await
        .insert(transfer_id.to_string(), Arc::clone(&ack_slot));

    let mut file = match tokio::fs::File::open(source_path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Cannot open file {source_path}: {e}");
            mark_transfer_failed(state, transfer_id, format!("Cannot open file: {e}")).await;
            state.file_chunk_acks.write().await.remove(transfer_id);
            return;
        }
    };

    let mut buf = vec![0u8; x0x::files::DEFAULT_CHUNK_SIZE];
    let mut sequence: u64 = 0;
    // #2647: keep sent-but-unacked chunks so a lost receiver ack can be
    // recovered by re-sending them while waiting.
    let mut unacked = UnackedSentChunks::default();

    loop {
        let n = match file.read(&mut buf).await {
            Ok(0) => break, // EOF
            Ok(n) => n,
            Err(e) => {
                tracing::error!("Read error on {source_path}: {e}");
                mark_transfer_failed(state, transfer_id, format!("Read error: {e}")).await;
                state.file_chunk_acks.write().await.remove(transfer_id);
                return;
            }
        };

        // Apply windowed back-pressure before sending: never have more than
        // FILE_CHUNK_WINDOW chunks ahead of the receiver's last ack.
        let mut retransmit = ChunkRetransmit {
            state,
            transfer_id,
            agent_id,
            unacked: &mut unacked,
        };
        if let Err(e) =
            wait_for_chunk_window_with_retransmit(&ack_slot, sequence, Some(&mut retransmit)).await
        {
            tracing::error!("Chunk window wait failed for {transfer_id}: {e}");
            mark_transfer_failed(state, transfer_id, e).await;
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
            mark_transfer_failed(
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
        schedule_file_progress(state, transfer_id);

        unacked.record(sequence, chunk_msg);
        // #2647: forget chunks the receiver has already acked, so the re-send
        // buffer stays bounded by the window even when acks arrive promptly
        // and no re-send ever happens.
        unacked.drop_acked(&ack_slot);
        sequence += 1;
    }

    // Drain the in-flight window: wait until the receiver has acked every
    // chunk we sent before declaring the transfer Complete. Without this,
    // the Complete message can arrive before the receiver has processed the
    // last few chunks, which is exactly what the receiver logged as
    // "file complete arrived before final chunk; deferring finalize".
    if sequence > 0 {
        let last_seq = sequence - 1;
        let mut retransmit = ChunkRetransmit {
            state,
            transfer_id,
            agent_id,
            unacked: &mut unacked,
        };
        if let Err(e) =
            wait_for_final_acks_with_retransmit(&ack_slot, last_seq, Some(&mut retransmit)).await
        {
            tracing::error!("Final chunk ack wait failed for {transfer_id}: {e}");
            mark_transfer_failed(state, transfer_id, e).await;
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
        send_file_message_classified(state, agent_id, &complete_msg)
    })
    .await
    {
        tracing::error!("Send complete message failed: {e}");
        mark_transfer_failed(state, transfer_id, format!("Send complete failed: {e}")).await;
        state.file_chunk_acks.write().await.remove(transfer_id);
        return;
    }

    // Mark as complete on sender side
    let completed_outbound = {
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            let newly_completed = !t.status.is_terminal();
            if newly_completed {
                t.status = x0x::files::TransferStatus::Complete;
                t.completed_at_unix_ms = Some(file_transfer_now().1);
                let mut data = transfer_event_data(t);
                data["sha256"] = serde_json::json!(t.sha256);
                emit_broadcast(state, FILE_COMPLETE_EVENT, data);
            }
            newly_completed.then(|| (t.remote_agent_id.clone(), t.filename.clone(), t.total_size))
        } else {
            None
        }
    };
    state.file_chunk_acks.write().await.remove(transfer_id);
    if let Some((remote_agent_id, raw_filename, total_size)) = completed_outbound {
        crate::server::harness_supervisor::notify_completed_file_transfer(
            state,
            x0x::files::TransferDirection::Sending,
            transfer_id,
            &remote_agent_id,
            &raw_filename,
            total_size,
        )
        .await;
    }
    tracing::info!("File transfer complete (sender): {transfer_id}");
}

/// Block until the receiver has acked every chunk up to and including
/// `last_seq`. Used after the sender's final chunk so we don't send the
/// Complete envelope before the receiver has seen the chunks.
pub(in crate::server) async fn wait_for_final_acks(
    slot: &FileChunkAckSlot,
    last_seq: u64,
) -> std::result::Result<(), String> {
    wait_for_chunk_ack(slot, Some(last_seq), "final chunk", None).await
}

async fn wait_for_final_acks_with_retransmit(
    slot: &FileChunkAckSlot,
    last_seq: u64,
    retransmit: Option<&mut ChunkRetransmit<'_>>,
) -> std::result::Result<(), String> {
    wait_for_chunk_ack(slot, Some(last_seq), "final chunk", retransmit).await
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
                emit_transfer_event(state, FILE_REJECTED_EVENT, t);
                true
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

struct ChunkAdmission {
    expected_sequence: u64,
    max_raw_bytes: usize,
}

enum ChunkAdmissionDecision {
    Admit(ChunkAdmission),
    /// The chunk was already applied. Re-ack it so a sender that lost the
    /// first ack and retried can advance its window.
    ReAck,
    Drop,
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
) -> ChunkAdmissionDecision {
    if transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.remote_agent_id == sender_hex
        && transfer.status == x0x::files::TransferStatus::Complete
        && chunk_sequence < transfer.total_chunks
    {
        return ChunkAdmissionDecision::ReAck;
    }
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
                return ChunkAdmissionDecision::Drop;
            }
            Err(_) => {
                tracing::warn!(
                    "Ignoring chunk for transfer {transfer_id} (dir={:?} status={:?})",
                    transfer.direction,
                    transfer.status
                );
                return ChunkAdmissionDecision::Drop;
            }
        }
    };
    if transfer.chunk_size > 0 && transfer.total_size > 0 && chunk_sequence < expected_sequence {
        tracing::debug!(
            transfer_id,
            sequence = chunk_sequence,
            expected_sequence,
            "re-acking duplicate/stale file chunk"
        );
        return ChunkAdmissionDecision::ReAck;
    }
    match validate_chunk_bounds(
        transfer,
        transfer_id,
        expected_sequence,
        chunk_sequence,
        chunk_data_len,
    ) {
        Some(admission) => ChunkAdmissionDecision::Admit(admission),
        None => ChunkAdmissionDecision::Drop,
    }
}

/// Promote a lost-ack receive and decide whether this chunk is admissible
/// under one write lock. The admit flag stays set until the byte count moves.
async fn begin_chunk_admission(
    state: &Arc<AppState>,
    sender_hex: &str,
    transfer_id: &str,
    chunk_sequence: u64,
    chunk_data_len: usize,
) -> ChunkAdmissionDecision {
    {
        let transfers = state.file_transfers.read().await;
        let Some(transfer) = transfers.get(transfer_id) else {
            if state.file_transfers.should_reack_deleted_chunk(
                transfer_id,
                sender_hex,
                chunk_sequence,
            ) {
                return ChunkAdmissionDecision::ReAck;
            }
            tracing::warn!("Ignoring chunk for unknown transfer {transfer_id}");
            return ChunkAdmissionDecision::Drop;
        };
        match check_chunk_admission_read(
            transfer,
            sender_hex,
            transfer_id,
            chunk_sequence,
            chunk_data_len,
        ) {
            ChunkAdmissionDecision::Admit(_) => {}
            other => return other,
        }
    }

    let mut transfers = state.file_transfers.write().await;
    let Some(transfer) = transfers.get_mut(transfer_id) else {
        if state
            .file_transfers
            .should_reack_deleted_chunk(transfer_id, sender_hex, chunk_sequence)
        {
            return ChunkAdmissionDecision::ReAck;
        }
        tracing::warn!("Ignoring chunk for unknown transfer {transfer_id}");
        return ChunkAdmissionDecision::Drop;
    };
    let admission = match check_chunk_admission_read(
        transfer,
        sender_hex,
        transfer_id,
        chunk_sequence,
        chunk_data_len,
    ) {
        ChunkAdmissionDecision::Admit(admission) => admission,
        other => return other,
    };
    if transfer.accept_dispatched
        && transfer.status == x0x::files::TransferStatus::Pending
        && transfer.direction == x0x::files::TransferDirection::Receiving
        && transfer.remote_agent_id == sender_hex
    {
        transfer.status = x0x::files::TransferStatus::InProgress;
        emit_transfer_event(state, FILE_ACCEPTED_EVENT, transfer);
    }
    transfer.chunk_admit_held = true;
    ChunkAdmissionDecision::Admit(admission)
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
    let admission = match begin_chunk_admission(
        state,
        &sender_hex,
        &chunk.transfer_id,
        chunk.sequence,
        chunk.data.len(),
    )
    .await
    {
        ChunkAdmissionDecision::Admit(admission) => admission,
        ChunkAdmissionDecision::ReAck => {
            dispatch_chunk_ack(state, sender, &chunk.transfer_id, chunk.sequence);
            return;
        }
        ChunkAdmissionDecision::Drop => return,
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
                fail_transfer(state, t, format!("Chunk decode error: {e}"));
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
            dispatch_chunk_ack(state, sender, &chunk.transfer_id, chunk.sequence);
        }
        return;
    }

    let chunk_seq = chunk.sequence;
    if let Err(e) = apply_ready_file_chunks(state, &chunk.transfer_id, chunk.sequence, data).await {
        tracing::error!("File chunk apply failed for {}: {e}", chunk.transfer_id);
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(&chunk.transfer_id) {
            fail_transfer(state, t, e);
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
    let mut file = crate::fs_private::open_private_append_async(&part_path)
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

        schedule_file_progress(state, transfer_id);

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
            mark_transfer_failed(state, transfer_id, e).await;
            return;
        }
    };

    let computed_hash = {
        let mut hashers = state.receive_hashers.write().await;
        match hashers.remove(transfer_id) {
            Some(hasher) => hex::encode(hasher.finalize()),
            None => {
                tracing::error!("No hasher found for transfer {transfer_id}");
                mark_transfer_failed(state, transfer_id, "No hash state found".to_string()).await;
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
        mark_transfer_failed(
            state,
            transfer_id,
            format!(
                "SHA-256 mismatch: expected {} got {}",
                expected_sha256, computed_hash
            ),
        )
        .await;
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
        mark_transfer_failed(state, transfer_id, format!("Failed to finalize file: {e}")).await;
        return;
    }
    crate::fs_private::ensure_private_file(&final_path);

    let completed_inbound = {
        let mut transfers = state.file_transfers.write().await;
        if let Some(t) = transfers.get_mut(transfer_id) {
            let newly_completed = t.status != x0x::files::TransferStatus::Complete;
            t.status = x0x::files::TransferStatus::Complete;
            t.output_path = Some(final_path.to_string_lossy().to_string());
            t.completed_at_unix_ms = Some(file_transfer_now().1);
            let mut data = transfer_event_data(t);
            data["filename"] = serde_json::json!(filename);
            data["sha256"] = serde_json::json!(computed_hash);
            data["path"] = serde_json::json!(final_path.to_string_lossy());
            emit_broadcast(state, FILE_COMPLETE_EVENT, data);
            newly_completed.then(|| (t.remote_agent_id.clone(), t.filename.clone(), t.total_size))
        } else {
            None
        }
    };
    state.pending_file_chunks.write().await.remove(transfer_id);

    if let Some((remote_agent_id, raw_filename, total_size)) = completed_inbound {
        crate::server::harness_supervisor::notify_completed_file_transfer(
            state,
            x0x::files::TransferDirection::Receiving,
            transfer_id,
            &remote_agent_id,
            &raw_filename,
            total_size,
        )
        .await;
    }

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

    /// Control acks go out on detached tasks; wait for the offer ack so it
    /// cannot land under a hook a later step installs.
    async fn wait_for_offer_ack(sent: &SentFileMessages, transfer_id: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if sent.lock().unwrap().iter().any(|(_, msg)| {
                matches!(
                    msg,
                    x0x::files::FileMessage::ControlAck { transfer_id: id, op }
                        if id == transfer_id && op == CONTROL_OP_OFFER
                )
            }) {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for the offer ack for {transfer_id}");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn wait_for_sent_len(sent: &SentFileMessages, expected_len: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while sent.lock().unwrap().len() < expected_len {
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for {expected_len} sent file messages");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
                file_exists: None,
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
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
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
            fail_egress: false,
            sent_messages: None,
            egress_gate: Some(Arc::clone(&gate)),
            egress_entered: Arc::clone(&entered),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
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
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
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
            fail_egress: false,
            sent_messages: None,
            egress_gate: None,
            egress_entered: hook_flag(),
            pause_chunk_for: None,
            chunk_entered: hook_flag(),
            chunk_release: hook_flag(),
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
                file_exists: None,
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
                    file_exists: None,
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
                    file_exists: None,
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
            ..FileRouteTestHook::default()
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
        wait_for_offer_ack(&sent, &req_id).await;

        let ev = sse_rx.try_recv().expect("SSE event emitted");
        assert_eq!(ev.event_type, "file:request");
        assert_eq!(ev.data["transfer_id"], req_id);
        let req_ev_ms = ev.data["received_at_unix_ms"]
            .as_u64()
            .expect("file:request received_at_unix_ms");
        let req_ev_utc = ev.data["received_at_utc"]
            .as_str()
            .expect("file:request received_at_utc");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(req_ev_utc),
            Some(req_ev_ms),
            "file:request received_at_utc must match received_at_unix_ms: {}",
            ev.data
        );

        let (_, reqs_body) = json_body(
            file_requests_handler(State(Arc::clone(&state)))
                .await
                .into_response(),
        )
        .await;
        assert_eq!(reqs_body["count"], 1);
        assert_eq!(reqs_body["requests"][0]["transfer_id"], req_id);
        assert_eq!(reqs_body["requests"][0]["remote_agent_id"], stranger_hex);
        assert_eq!(reqs_body["requests"][0]["received_at_unix_ms"], req_ev_ms);
        assert_eq!(reqs_body["requests"][0]["received_at_utc"], req_ev_utc);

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
                ..FileRouteTestHook::default()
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
        assert!(state
            .file_requests
            .list(std::time::Instant::now())
            .is_empty());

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
        wait_for_offer_ack(&sent, &decline_id).await;
        drain_file_events(&mut sse_rx);
        let (dec_status, dec_body) = json_body(
            file_request_decline_handler(State(Arc::clone(&state)), Path(decline_id.clone())).await,
        )
        .await;
        assert_eq!(dec_status, StatusCode::OK);
        assert_eq!(dec_body["notified_sender"], true);
        let declined = drain_file_events(&mut sse_rx);
        assert_eq!(event_names(&declined), ["file:declined"]);
        assert_eq!(declined[0].1["transfer_id"], decline_id);
        assert_eq!(declined[0].1["remote_agent_id"], stranger_hex);
        let declined_ms = declined[0].1["received_at_unix_ms"]
            .as_u64()
            .expect("file:declined received_at_unix_ms");
        let declined_utc = declined[0].1["received_at_utc"]
            .as_str()
            .expect("file:declined received_at_utc");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(declined_utc),
            Some(declined_ms),
            "file:declined received_at_utc must match received_at_unix_ms: {}",
            declined[0].1
        );
        assert!(state
            .file_requests
            .list(std::time::Instant::now())
            .is_empty());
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
        wait_for_offer_ack(&sent, &fail_decline_id).await;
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
                ..FileRouteTestHook::default()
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
            assert!(state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty());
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
        wait_for_offer_ack(&sent, &blocked_id).await;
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
        wait_for_offer_ack(&sent, &blocked_dec_id).await;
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
        wait_for_offer_ack(&sent, &rev_acc_id).await;
        wait_for_offer_ack(&sent, &rev_dec_id).await;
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
        assert!(state
            .file_requests
            .list(std::time::Instant::now())
            .is_empty());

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
            ..FileRouteTestHook::default()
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
        assert!(state
            .file_requests
            .list(std::time::Instant::now())
            .is_empty());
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

    fn drain_file_events(
        events: &mut tokio::sync::broadcast::Receiver<SseEvent>,
    ) -> Vec<(String, serde_json::Value)> {
        let mut out = Vec::new();
        while let Ok(event) = events.try_recv() {
            if event.event_type.starts_with("file:") {
                out.push((event.event_type, event.data));
            }
        }
        out
    }

    fn event_names(events: &[(String, serde_json::Value)]) -> Vec<&str> {
        events.iter().map(|(name, _)| name.as_str()).collect()
    }

    async fn insert_transfer(
        state: &AppState,
        direction: x0x::files::TransferDirection,
        status: x0x::files::TransferStatus,
        peer: &AgentId,
    ) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let mut transfer = test_receiving_transfer(&id, peer, "file.bin", 64, "00".to_string());
        transfer.direction = direction;
        transfer.status = status;
        transfer.accept_dispatched = false;
        state
            .file_transfers
            .write()
            .await
            .insert(id.clone(), transfer);
        id
    }

    #[tokio::test]
    async fn accept_reject_and_failure_send_one_lifecycle_event_each() {
        use x0x::files::{TransferDirection, TransferStatus};
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            ..FileRouteTestHook::default()
        });
        let (state, _dir) = route_state().await;
        let peer = AgentId([0x44; 32]);
        let mut events = state.broadcast_tx.subscribe();

        let id = insert_transfer(
            &state,
            TransferDirection::Receiving,
            TransferStatus::Pending,
            &peer,
        )
        .await;
        for _ in 0..2 {
            let _ = file_accept_handler(State(Arc::clone(&state)), Path(id.clone())).await;
        }
        let got = drain_file_events(&mut events);
        assert_eq!(event_names(&got), ["file:accepted"], "{got:?}");
        assert_eq!(got[0].1["transfer_id"], id.as_str());
        assert_eq!(got[0].1["direction"], "Receiving");
        assert_eq!(got[0].1["status"], "InProgress");
        assert_eq!(got[0].1["total_size"], 64);

        let id = insert_transfer(
            &state,
            TransferDirection::Receiving,
            TransferStatus::Pending,
            &peer,
        )
        .await;
        let _ = file_reject_handler(
            State(Arc::clone(&state)),
            Path(id),
            Some(Json(serde_json::json!({ "reason": "not now" }))),
        )
        .await;
        let got = drain_file_events(&mut events);
        assert_eq!(event_names(&got), ["file:rejected"], "{got:?}");
        assert_eq!(got[0].1["error"], "not now");

        // The sender side: the peer rejects one offer and accepts another
        // whose source file is gone.
        let id = insert_transfer(
            &state,
            TransferDirection::Sending,
            TransferStatus::Pending,
            &peer,
        )
        .await;
        for _ in 0..2 {
            handle_file_reject(&state, &peer, &id, "no thanks").await;
        }
        let got = drain_file_events(&mut events);
        assert_eq!(event_names(&got), ["file:rejected"], "{got:?}");
        assert_eq!(got[0].1["direction"], "Sending");

        let id = insert_transfer(
            &state,
            TransferDirection::Sending,
            TransferStatus::Pending,
            &peer,
        )
        .await;
        handle_file_accept(&state, &peer, &id).await;
        let got = drain_file_events(&mut events);
        assert_eq!(
            event_names(&got),
            ["file:accepted", "file:failed"],
            "{got:?}"
        );
        assert_eq!(got[1].1["status"], "Failed");
        assert!(got[1].1["error"].is_string());
    }

    #[tokio::test]
    async fn file_progress_is_coalesced_and_never_follows_a_terminal_state() {
        use x0x::files::{TransferDirection, TransferStatus};
        let (state, _dir) = route_state().await;
        let peer = AgentId([0x45; 32]);
        let mut events = state.broadcast_tx.subscribe();
        let id = insert_transfer(
            &state,
            TransferDirection::Sending,
            TransferStatus::InProgress,
            &peer,
        )
        .await;

        for sent in 1..=20u64 {
            if let Some(t) = state.file_transfers.write().await.get_mut(&id) {
                t.bytes_transferred = sent;
            }
            schedule_file_progress(&state, &id);
        }
        tokio::time::sleep(FILE_PROGRESS_WINDOW * 2).await;
        let got = drain_file_events(&mut events);
        assert_eq!(event_names(&got), ["file:progress"], "{got:?}");
        assert_eq!(got[0].1["bytes_transferred"], 20);

        schedule_file_progress(&state, &id);
        if let Some(t) = state.file_transfers.write().await.get_mut(&id) {
            fail_transfer(&state, t, "gone".to_string());
            fail_transfer(&state, t, "gone again".to_string());
        }
        tokio::time::sleep(FILE_PROGRESS_WINDOW * 2).await;
        let got = drain_file_events(&mut events);
        assert_eq!(event_names(&got), ["file:failed"], "{got:?}");

        let mut transfers = state.file_transfers.write().await;
        let t = transfers.get_mut(&id).expect("transfer");
        t.status = x0x::files::TransferStatus::Rejected;
        fail_transfer(&state, t, "stream ended after the reject".to_string());
        assert_eq!(t.status, x0x::files::TransferStatus::Rejected);
        assert!(drain_file_events(&mut events).is_empty());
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
            ..FileRouteTestHook::default()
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
                file_exists: None,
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
        wait_for_sent_len(&sent, 1).await;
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
                        file_exists: None,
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
            ..FileRouteTestHook::default()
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
            ..FileRouteTestHook::default()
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
            ..FileRouteTestHook::default()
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
            ..FileRouteTestHook::default()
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
                file_exists: None,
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
                file_exists: None,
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
            ..FileRouteTestHook::default()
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

        wait_for_offer_ack(&sent, &stranger_id).await;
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
        let offer_ms = trusted_ev.data["received_at_unix_ms"]
            .as_u64()
            .expect("file:offer received_at_unix_ms");
        let offer_utc = trusted_ev.data["received_at_utc"]
            .as_str()
            .expect("file:offer received_at_utc");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(offer_utc),
            Some(offer_ms),
            "file:offer received_at_utc must match received_at_unix_ms: {}",
            trusted_ev.data
        );
        {
            let transfers = state.file_transfers.read().await;
            let entry = transfers.get(&trusted_id).expect("trusted transfer stored");
            assert_eq!(
                entry.started_at_unix_ms, offer_ms,
                "file:offer timestamp must equal stored TransferState.started_at_unix_ms"
            );
        }
        let (_, status_body) = json_body(
            file_transfer_status_handler(State(Arc::clone(&state)), Path(trusted_id.clone()))
                .await
                .into_response(),
        )
        .await;
        assert_eq!(status_body["transfer"]["started_at_unix_ms"], offer_ms);
        assert_eq!(status_body["transfer"]["started_at_utc"], offer_utc);
        let (_, list_body) = json_body(
            file_transfers_handler(State(Arc::clone(&state)))
                .await
                .into_response(),
        )
        .await;
        assert_eq!(list_body["transfers"][0]["started_at_unix_ms"], offer_ms);
        assert_eq!(list_body["transfers"][0]["started_at_utc"], offer_utc);
        wait_for_sent_len(&sent, 1).await;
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
                file_exists: None,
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

    #[tokio::test]
    async fn file_offer_validates_filename_and_chunk_size_for_every_sender() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            sent_messages: Some(Arc::clone(&sent)),
            ..FileRouteTestHook::default()
        });
        let mut sse_rx = state.broadcast_tx.subscribe();
        let peer = x0x::identity::AgentId([0x43; 32]);
        let max_chunk = x0x::files::DEFAULT_CHUNK_SIZE;
        let max_name = "a".repeat(255);
        let long_name = "a".repeat(256);

        let rejected = [
            ("", max_chunk),
            ("  ", max_chunk),
            (".", max_chunk),
            ("..", max_chunk),
            ("../../etc/passwd", max_chunk),
            ("dir/file.txt", max_chunk),
            ("dir\\file.txt", max_chunk),
            ("nul\0.txt", max_chunk),
            ("line\nbreak.txt", max_chunk),
            (long_name.as_str(), max_chunk),
            ("ok.bin", 0),
            ("ok.bin", max_chunk + 1),
            ("ok.bin", usize::MAX),
        ];
        let accepted = [
            ("ok.bin", 1),
            ("ok.bin", max_chunk),
            (max_name.as_str(), max_chunk),
        ];

        for (decision, is_stranger, event_type) in [
            (x0x::trust::TrustDecision::Accept, false, "file:offer"),
            (x0x::trust::TrustDecision::Unknown, true, "file:request"),
        ] {
            let cases = rejected
                .iter()
                .map(|case| (case, false))
                .chain(accepted.iter().map(|case| (case, true)));
            for (&(filename, chunk_size), expect_accepted) in cases {
                let label = format!("{filename:?} chunk_size={chunk_size} {event_type}");
                let transfer_id = uuid::Uuid::new_v4().to_string();
                handle_file_message(
                    &state,
                    &peer,
                    None,
                    x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                        transfer_id: transfer_id.clone(),
                        filename: filename.to_string(),
                        size: 16,
                        sha256: "aa".to_string(),
                        chunk_size,
                        total_chunks: x0x::files::total_chunks_for_size(16, chunk_size),
                    }),
                    Some(decision),
                    is_stranger,
                )
                .await;

                let transfer_stored = state.file_transfers.read().await.contains_key(&transfer_id);
                let request_queued = state
                    .file_requests
                    .list(std::time::Instant::now())
                    .iter()
                    .any(|req| req.transfer_id == transfer_id);
                assert_eq!(transfer_stored, expect_accepted && !is_stranger, "{label}");
                assert_eq!(request_queued, expect_accepted && is_stranger, "{label}");
                if expect_accepted {
                    let event = sse_rx.try_recv().expect("offer SSE event");
                    assert_eq!(event.event_type, event_type, "{label}");
                    wait_for_offer_ack(&sent, &transfer_id).await;
                    sent.lock().unwrap().clear();
                } else {
                    assert!(sse_rx.try_recv().is_err(), "{label}");
                    assert!(sent.lock().unwrap().is_empty(), "{label}");
                }
            }
        }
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
            file_exists: None,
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
                file_exists: None,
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
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: transfer_id.clone(),
                sequence: 0,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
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
                file_exists: None,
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
                file_exists: None,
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

    fn count_sent_chunks(
        log: &Arc<std::sync::Mutex<Vec<x0x::files::FileMessage>>>,
        sequence: u64,
    ) -> usize {
        log.lock()
            .expect("egress log")
            .iter()
            .filter(|m| matches!(m, x0x::files::FileMessage::Chunk(c) if c.sequence == sequence))
            .count()
    }

    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !cond() {
            if tokio::time::Instant::now() >= deadline {
                panic!("timed out waiting for {what}");
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn insert_sending_transfer(
        state: &Arc<AppState>,
        transfer_id: &str,
        peer: &x0x::identity::AgentId,
        source_path: &str,
        payload: &[u8],
        sha256: &str,
    ) {
        state.file_transfers.write().await.insert(
            transfer_id.to_string(),
            x0x::files::TransferState {
                transfer_id: transfer_id.to_string(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "lost-ack.bin".to_string(),
                total_size: payload.len() as u64,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: sha256.to_string(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: Some(source_path.to_string()),
                output_path: None,
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: x0x::files::total_chunks_for_size(
                    payload.len() as u64,
                    x0x::files::DEFAULT_CHUNK_SIZE,
                ),
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
    }

    async fn deliver_chunk_ack(
        state: &Arc<AppState>,
        peer: &x0x::identity::AgentId,
        transfer_id: &str,
        sequence: u64,
    ) {
        handle_file_message(
            state,
            peer,
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: transfer_id.to_string(),
                sequence,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
    }

    async fn transfer_status(
        state: &Arc<AppState>,
        transfer_id: &str,
    ) -> (x0x::files::TransferStatus, Option<String>) {
        let transfers = state.file_transfers.read().await;
        let t = transfers.get(transfer_id).expect("transfer");
        (t.status, t.error.clone())
    }

    /// #2647: the chunk was delivered but its ack was lost. The sender must
    /// re-send the unacked chunk so the receiver's duplicate re-ack can finish
    /// the transfer, instead of failing at the ack timeout.
    #[tokio::test]
    async fn issue2647_lost_final_chunk_ack_is_recovered_by_resending_chunk() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, dir) = route_state().await;
        let peer = x0x::identity::AgentId([51; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let payload = b"lost final ack";
        let sha256 = hex::encode(Sha256::digest(payload));
        let source_path = dir.path().join("lost-final-ack.bin");
        tokio::fs::write(&source_path, payload)
            .await
            .expect("write source");
        let source_path_str = source_path.to_string_lossy().into_owned();
        insert_sending_transfer(
            &state,
            &transfer_id,
            &peer,
            &source_path_str,
            payload,
            &sha256,
        )
        .await;

        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            chunk_ack_timeout: Some(Duration::from_millis(1500)),
            chunk_ack_retransmit_after: Some(Duration::from_millis(50)),
            ..FileRouteTestHook::default()
        });

        let task_state = Arc::clone(&state);
        let task_tid = transfer_id.clone();
        let task_sha = sha256.clone();
        let stream_task = tokio::spawn(async move {
            stream_file_chunks(&task_state, &task_tid, &source_path_str, &task_sha, &peer).await;
        });

        // The first ack for chunk 0 is "lost": never deliver it. Wait for the
        // sender to re-send chunk 0.
        wait_until("chunk 0 to be re-sent after its ack went missing", || {
            count_sent_chunks(&sent_log, 0) >= 2
        })
        .await;
        // The receiver re-acks the duplicate.
        deliver_chunk_ack(&state, &peer, &transfer_id, 0).await;

        tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("stream task must finish")
            .expect("stream task join");
        let (status, error) = transfer_status(&state, &transfer_id).await;
        assert_eq!(status, x0x::files::TransferStatus::Complete, "{error:?}");
    }

    /// #2647: same lost-ack recovery while the sender is blocked on the
    /// in-flight window rather than on the final ack.
    #[tokio::test]
    async fn issue2647_lost_window_ack_is_recovered_by_resending_unacked_chunks() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, dir) = route_state().await;
        let peer = x0x::identity::AgentId([52; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let chunk = x0x::files::DEFAULT_CHUNK_SIZE;
        let payload = vec![b'w'; chunk * (FILE_CHUNK_WINDOW as usize + 1)];
        let sha256 = hex::encode(Sha256::digest(&payload));
        let source_path = dir.path().join("lost-window-ack.bin");
        tokio::fs::write(&source_path, &payload)
            .await
            .expect("write source");
        let source_path_str = source_path.to_string_lossy().into_owned();
        insert_sending_transfer(
            &state,
            &transfer_id,
            &peer,
            &source_path_str,
            &payload,
            &sha256,
        )
        .await;

        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            chunk_ack_timeout: Some(Duration::from_millis(1500)),
            chunk_ack_retransmit_after: Some(Duration::from_millis(50)),
            ..FileRouteTestHook::default()
        });

        let task_state = Arc::clone(&state);
        let task_tid = transfer_id.clone();
        let task_sha = sha256.clone();
        let stream_task = tokio::spawn(async move {
            stream_file_chunks(&task_state, &task_tid, &source_path_str, &task_sha, &peer).await;
        });

        // No acks at all: chunks 0..WINDOW-1 go out, then the sender blocks
        // before chunk WINDOW. It must re-send the unacked window.
        wait_until("the unacked window to be re-sent", || {
            (0..FILE_CHUNK_WINDOW).all(|seq| count_sent_chunks(&sent_log, seq) >= 2)
        })
        .await;
        assert_eq!(
            count_sent_chunks(&sent_log, FILE_CHUNK_WINDOW),
            0,
            "window must still hold the next chunk back"
        );
        deliver_chunk_ack(&state, &peer, &transfer_id, FILE_CHUNK_WINDOW - 1).await;
        wait_until("chunk WINDOW after the window ack", || {
            count_sent_chunks(&sent_log, FILE_CHUNK_WINDOW) >= 1
        })
        .await;
        deliver_chunk_ack(&state, &peer, &transfer_id, FILE_CHUNK_WINDOW).await;

        tokio::time::timeout(Duration::from_secs(5), stream_task)
            .await
            .expect("stream task must finish")
            .expect("stream task join");
        let (status, error) = transfer_status(&state, &transfer_id).await;
        assert_eq!(status, x0x::files::TransferStatus::Complete, "{error:?}");
    }

    /// #2647: re-sending must stay bounded. If no ack ever arrives the sender
    /// still fails at the ack timeout.
    #[tokio::test]
    async fn issue2647_resend_still_fails_when_no_ack_ever_arrives() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, dir) = route_state().await;
        let peer = x0x::identity::AgentId([53; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let payload = b"never acked";
        let sha256 = hex::encode(Sha256::digest(payload));
        let source_path = dir.path().join("never-acked.bin");
        tokio::fs::write(&source_path, payload)
            .await
            .expect("write source");
        let source_path_str = source_path.to_string_lossy().into_owned();
        insert_sending_transfer(
            &state,
            &transfer_id,
            &peer,
            &source_path_str,
            payload,
            &sha256,
        )
        .await;

        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            chunk_ack_timeout: Some(Duration::from_millis(400)),
            chunk_ack_retransmit_after: Some(Duration::from_millis(50)),
            ..FileRouteTestHook::default()
        });

        tokio::time::timeout(
            Duration::from_secs(5),
            stream_file_chunks(&state, &transfer_id, &source_path_str, &sha256, &peer),
        )
        .await
        .expect("ack timeout must end the stream");
        let (status, error) = transfer_status(&state, &transfer_id).await;
        assert_eq!(status, x0x::files::TransferStatus::Failed);
        assert!(
            error
                .as_deref()
                .unwrap_or("")
                .contains("timeout waiting for final chunk ack"),
            "{error:?}"
        );
    }

    /// #2647: the re-send buffer must not grow with the file when acks keep
    /// up; acked chunks are forgotten as the sender records new ones.
    #[test]
    fn issue2647_resend_buffer_drops_acked_chunks() {
        let slot = FileChunkAckSlot::for_chunk_transfer(x0x::identity::AgentId([54; 32]), 64);
        let mut unacked = UnackedSentChunks::default();
        for sequence in 0..64u64 {
            unacked.record(
                sequence,
                x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: "buffer".to_string(),
                    sequence,
                    data: String::new(),
                }),
            );
            slot.record_ack(sequence);
            unacked.drop_acked(&slot);
            assert!(
                unacked.chunks.is_empty(),
                "acked chunk {sequence} must be dropped, {} kept",
                unacked.chunks.len()
            );
        }
        // Nothing acked yet: everything still unacked is kept for re-send.
        let fresh = FileChunkAckSlot::new();
        let mut pending = UnackedSentChunks::default();
        for sequence in 0..FILE_CHUNK_WINDOW {
            pending.record(
                sequence,
                x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: "buffer".to_string(),
                    sequence,
                    data: String::new(),
                }),
            );
        }
        pending.drop_acked(&fresh);
        assert_eq!(pending.chunks.len(), FILE_CHUNK_WINDOW as usize);
        fresh.record_ack(3);
        pending.drop_acked(&fresh);
        assert_eq!(
            pending.chunks.keys().copied().collect::<Vec<_>>(),
            (4..FILE_CHUNK_WINDOW).collect::<Vec<_>>()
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
                None,
                x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: transfer_id.clone(),
                    sequence: 0,
                    data: BASE64.encode(&chunk0),
                }),
                Some(x0x::trust::TrustDecision::Accept),
                false,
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
                None,
                x0x::files::FileMessage::Chunk(x0x::files::FileChunk {
                    transfer_id: transfer_id.clone(),
                    sequence: 1,
                    data: BASE64.encode(&chunk1),
                }),
                Some(x0x::trust::TrustDecision::Accept),
                false,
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
                None,
                x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                    transfer_id: offer_id.clone(),
                    filename: "second.bin".to_string(),
                    size: 10,
                    sha256: "abc".to_string(),
                    chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                    total_chunks: 1,
                }),
                Some(x0x::trust::TrustDecision::Accept),
                false,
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
                file_exists: None,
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
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: offer_tid.clone(),
                filename: "control.bin".to_string(),
                size: 4,
                sha256: "abc".to_string(),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Accept),
            false,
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
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: target_tid.clone(),
                sequence: 2,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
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
            limit: x0x::dm::DmPayloadLimit::LocalGossip,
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

    #[tokio::test]
    async fn out_of_order_chunk_ack_does_not_regress_sender_window() {
        let (state, _dir) = route_state().await;
        let receiver = x0x::identity::AgentId([41; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let slot = Arc::new(FileChunkAckSlot::new());
        state
            .file_chunk_acks
            .write()
            .await
            .insert(transfer_id.clone(), Arc::clone(&slot));

        let n = 4u64;
        for seq in [n + 1, n] {
            handle_file_message(
                &state,
                &receiver,
                None,
                x0x::files::FileMessage::ChunkAck {
                    transfer_id: transfer_id.clone(),
                    sequence: seq,
                },
                Some(x0x::trust::TrustDecision::Accept),
                false,
            )
            .await;
        }

        assert_eq!(slot.last_acked.load(Ordering::SeqCst), n + 1);
        tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_chunk_window(&slot, n + 1 + FILE_CHUNK_WINDOW),
        )
        .await
        .expect("sender window must not regress after late lower ChunkAck")
        .expect("window wait succeeds immediately");
    }

    #[tokio::test]
    async fn complete_transfer_refuses_reack_at_or_above_total_chunks() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let sender = x0x::identity::AgentId([42; 32]);
        let sender_hex = hex::encode(sender.as_bytes());
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let total_size = x0x::files::DEFAULT_CHUNK_SIZE as u64 + 4;
        let mut transfer = test_receiving_transfer(
            &transfer_id,
            &sender,
            "done.bin",
            total_size,
            "abc".to_string(),
        );
        transfer.status = x0x::files::TransferStatus::Complete;
        transfer.bytes_transferred = total_size;
        assert_eq!(transfer.total_chunks, 2);

        assert!(matches!(
            check_chunk_admission_read(&transfer, &sender_hex, &transfer_id, 1, 8),
            ChunkAdmissionDecision::ReAck
        ));
        assert!(matches!(
            check_chunk_admission_read(&transfer, &sender_hex, &transfer_id, 2, 8),
            ChunkAdmissionDecision::Drop
        ));
        assert!(matches!(
            check_chunk_admission_read(&transfer, &sender_hex, &transfer_id, 3, 8),
            ChunkAdmissionDecision::Drop
        ));

        state
            .file_transfers
            .write()
            .await
            .insert(transfer_id.clone(), transfer);
        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            ..FileRouteTestHook::default()
        });

        for seq in [1u64, 2u64, 3u64] {
            handle_file_chunk(
                &state,
                &sender,
                x0x::files::FileChunk {
                    transfer_id: transfer_id.clone(),
                    sequence: seq,
                    data: BASE64.encode(b"late"),
                },
            )
            .await;
            if seq == 1 {
                wait_for_egress_count(&sent_log, 1).await;
                let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                while state.file_ack_permits.available_permits() < FILE_ACK_MAX_IN_FLIGHT {
                    assert!(
                        tokio::time::Instant::now() < drain_deadline,
                        "chunk ack permit did not drain after seq=1 re-ack"
                    );
                    tokio::task::yield_now().await;
                }
            }
        }
        assert_eq!(
            state.file_ack_permits.available_permits(),
            FILE_ACK_MAX_IN_FLIGHT,
            "seq >= total_chunks must not spawn a chunk ack task"
        );
        assert!(
            lock_pending_chunk_acks(&state).is_empty(),
            "seq >= total_chunks must not enqueue a pending chunk ack"
        );
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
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
        assert_eq!(
            acks,
            vec![1],
            "complete transfer must re-ack seq < total_chunks and refuse seq >= total_chunks"
        );
    }

    #[tokio::test]
    async fn chunk_ack_max_sentinel_does_not_reset_window() {
        let fresh = FileChunkAckSlot::new();
        fresh.record_ack(u64::MAX);
        assert_eq!(fresh.last_acked.load(Ordering::SeqCst), u64::MAX);

        let (state, _dir) = route_state().await;
        let receiver = x0x::identity::AgentId([43; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let slot = Arc::new(FileChunkAckSlot::for_chunk_transfer(receiver, 8));
        state
            .file_chunk_acks
            .write()
            .await
            .insert(transfer_id.clone(), Arc::clone(&slot));

        for seq in [5u64, u64::MAX] {
            handle_file_message(
                &state,
                &receiver,
                None,
                x0x::files::FileMessage::ChunkAck {
                    transfer_id: transfer_id.clone(),
                    sequence: seq,
                },
                Some(x0x::trust::TrustDecision::Accept),
                false,
            )
            .await;
        }

        assert_eq!(slot.last_acked.load(Ordering::SeqCst), 5);
        tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_chunk_window(&slot, 5 + FILE_CHUNK_WINDOW),
        )
        .await
        .expect("u64::MAX ChunkAck must not reset sender window")
        .expect("window wait succeeds immediately");
    }

    #[tokio::test]
    async fn chunk_ack_rejects_mismatched_sender_and_out_of_range_sequence() {
        let (state, _dir) = route_state().await;
        let recipient = x0x::identity::AgentId([44; 32]);
        let attacker = x0x::identity::AgentId([45; 32]);
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let slot = Arc::new(FileChunkAckSlot::for_chunk_transfer(recipient, 3));
        state
            .file_chunk_acks
            .write()
            .await
            .insert(transfer_id.clone(), Arc::clone(&slot));

        for (sender, seq) in [
            (attacker, 0u64),
            (recipient, 3u64),
            (recipient, 4u64),
            (recipient, u64::MAX),
        ] {
            handle_file_message(
                &state,
                &sender,
                None,
                x0x::files::FileMessage::ChunkAck {
                    transfer_id: transfer_id.clone(),
                    sequence: seq,
                },
                Some(x0x::trust::TrustDecision::Accept),
                false,
            )
            .await;
            assert_eq!(
                slot.last_acked.load(Ordering::SeqCst),
                u64::MAX,
                "invalid ChunkAck (seq={seq}) must not advance last_acked"
            );
        }

        handle_file_message(
            &state,
            &recipient,
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id,
                sequence: 2,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert_eq!(slot.last_acked.load(Ordering::SeqCst), 2);
    }

    #[derive(Default)]
    struct RecordingFileNotifier {
        calls: std::sync::Mutex<Vec<(String, String)>>,
    }

    impl RecordingFileNotifier {
        fn snapshot(&self) -> Vec<(String, String)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl crate::server::harness_supervisor::WakeNotifier for RecordingFileNotifier {
        fn notify_wake(&self, title: &str, body: &str) {
            self.calls
                .lock()
                .unwrap()
                .push((title.to_string(), body.to_string()));
        }
    }

    #[tokio::test]
    async fn completed_file_transfers_notify_both_directions_once_sanitize_filenames_and_respect_gating(
    ) {
        let _hook_lock = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let _guard = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            ..FileRouteTestHook::default()
        });

        let (sender_state, sender_dir) = route_state().await;
        let (receiver_state, _receiver_dir) = route_state().await;
        tokio::fs::create_dir_all(&receiver_state.transfers_dir)
            .await
            .expect("receiver transfers dir");
        let sender_id = sender_state.agent.agent_id();
        let receiver_id = receiver_state.agent.agent_id();
        let sender_hex = hex::encode(sender_id.as_bytes());
        let receiver_hex = hex::encode(receiver_id.as_bytes());

        {
            let mut contacts = sender_state.contacts.write().await;
            contacts.add(x0x::contacts::Contact {
                agent_id: receiver_id,
                trust_level: x0x::contacts::TrustLevel::Trusted,
                label: Some("Klaus".to_string()),
                added_at: 1_000,
                last_seen: Some(1_000),
                identity_type: x0x::contacts::IdentityType::Anonymous,
                machines: Vec::new(),
                dm_capabilities: None,
            });
        }
        {
            let mut contacts = receiver_state.contacts.write().await;
            contacts.add(x0x::contacts::Contact {
                agent_id: sender_id,
                trust_level: x0x::contacts::TrustLevel::Trusted,
                label: Some("Winston".to_string()),
                added_at: 1_000,
                last_seen: Some(1_000),
                identity_type: x0x::contacts::IdentityType::Anonymous,
                machines: Vec::new(),
                dm_capabilities: None,
            });
        }

        let sender_notifier = Arc::new(RecordingFileNotifier::default());
        {
            let mut reg = sender_state.harness_registry.lock().await;
            reg.set_wake_notifier_for_test(Arc::clone(&sender_notifier)
                as Arc<dyn crate::server::harness_supervisor::WakeNotifier>);
        }
        let receiver_notifier = Arc::new(RecordingFileNotifier::default());
        {
            let mut reg = receiver_state.harness_registry.lock().await;
            reg.set_wake_notifier_for_test(Arc::clone(&receiver_notifier)
                as Arc<dyn crate::server::harness_supervisor::WakeNotifier>);
        }

        let payload = vec![b'x'; 2048];
        let mut hasher = Sha256::new();
        hasher.update(&payload);
        let sha256 = hex::encode(hasher.finalize());
        let raw_filename = "../dirty\n\x1b[31m\u{202E}archive.tar.gz";

        let source_path = sender_dir.path().join("archive.tar.gz");
        std::fs::write(&source_path, &payload).unwrap();
        let source_path_str = source_path.to_string_lossy().to_string();

        let tid = uuid::Uuid::new_v4().to_string();
        sender_state.file_transfers.write().await.insert(
            tid.clone(),
            x0x::files::TransferState {
                transfer_id: tid.clone(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: receiver_hex.clone(),
                filename: raw_filename.to_string(),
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
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        receiver_state.file_transfers.write().await.insert(
            tid.clone(),
            test_receiving_transfer(
                &tid,
                &sender_id,
                raw_filename,
                payload.len() as u64,
                sha256.clone(),
            ),
        );

        let mut sender_events = sender_state.broadcast_tx.subscribe();
        let mut receiver_events = receiver_state.broadcast_tx.subscribe();
        let task_sender = Arc::clone(&sender_state);
        let task_tid = tid.clone();
        let task_sha = sha256.clone();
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
        while sender_state
            .file_transfers
            .read()
            .await
            .get(&tid)
            .map(|t| t.bytes_transferred)
            .unwrap_or(0)
            < payload.len() as u64
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "sender did not stream chunk"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Receiver gets chunk -> completes and fires inbound notification once.
        handle_file_chunk(
            &receiver_state,
            &sender_id,
            x0x::files::FileChunk {
                transfer_id: tid.clone(),
                sequence: 0,
                data: BASE64.encode(&payload),
            },
        )
        .await;
        assert_eq!(
            receiver_notifier.snapshot(),
            vec![(
                "x0x".to_string(),
                "Winston sent you dirty archive.tar.gz (2.0 KiB)".to_string(),
            )]
        );

        // Duplicate chunk (re-ack), Complete frame, duplicate Complete frame, and direct re-call
        // must not fire a second inbound notification.
        handle_file_chunk(
            &receiver_state,
            &sender_id,
            x0x::files::FileChunk {
                transfer_id: tid.clone(),
                sequence: 0,
                data: BASE64.encode(&payload),
            },
        )
        .await;
        handle_file_complete(
            &receiver_state,
            &sender_id,
            x0x::files::FileComplete {
                transfer_id: tid.clone(),
                sha256: sha256.clone(),
            },
        )
        .await;
        handle_file_complete(
            &receiver_state,
            &sender_id,
            x0x::files::FileComplete {
                transfer_id: tid.clone(),
                sha256: sha256.clone(),
            },
        )
        .await;
        crate::server::harness_supervisor::notify_completed_file_transfer(
            &receiver_state,
            x0x::files::TransferDirection::Receiving,
            &tid,
            &sender_hex,
            raw_filename,
            payload.len() as u64,
        )
        .await;
        assert_eq!(receiver_notifier.snapshot().len(), 1);

        // Sender receives chunk ack -> finishes stream_file_chunks and fires outbound notification once.
        handle_file_message(
            &sender_state,
            &receiver_id,
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: tid.clone(),
                sequence: 0,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(2), stream_task)
            .await
            .expect("sender stream task timeout")
            .expect("sender stream task join");

        assert_eq!(
            sender_notifier.snapshot(),
            vec![(
                "x0x".to_string(),
                "Klaus received dirty archive.tar.gz".to_string(),
            )]
        );
        for (events, direction) in [
            (&mut sender_events, "Sending"),
            (&mut receiver_events, "Receiving"),
        ] {
            let got = drain_file_events(events);
            assert_eq!(event_names(&got), ["file:complete"], "{got:?}");
            let data = &got[0].1;
            assert_eq!(data["direction"], direction);
            assert_eq!(data["sha256"], sha256);
            assert_eq!(data["bytes_transferred"], 2048);
            assert_eq!(data["path"].is_string(), direction == "Receiving");
        }

        // Duplicate ChunkAck, duplicate Accept, and direct re-call must not fire a second outbound notification.
        handle_file_message(
            &sender_state,
            &receiver_id,
            None,
            x0x::files::FileMessage::ChunkAck {
                transfer_id: tid.clone(),
                sequence: 0,
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        handle_file_message(
            &sender_state,
            &receiver_id,
            None,
            x0x::files::FileMessage::Accept {
                transfer_id: tid.clone(),
            },
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        crate::server::harness_supervisor::notify_completed_file_transfer(
            &sender_state,
            x0x::files::TransferDirection::Sending,
            &tid,
            &receiver_hex,
            raw_filename,
            payload.len() as u64,
        )
        .await;
        assert_eq!(sender_notifier.snapshot().len(), 1);

        // Gating disabled via X0X_WAKE_NOTIFICATIONS=0 suppresses file completion notifications.
        {
            let mut reg = receiver_state.harness_registry.lock().await;
            reg.set_wake_notification_env_for_test(
                crate::server::harness_supervisor::WakeNotificationTestEnv {
                    wake_env: Some("0".to_string()),
                    ..Default::default()
                },
            );
        }
        crate::server::harness_supervisor::notify_completed_file_transfer(
            &receiver_state,
            x0x::files::TransferDirection::Receiving,
            "gated-off-tid",
            &sender_hex,
            "quiet.txt",
            64,
        )
        .await;
        assert_eq!(receiver_notifier.snapshot().len(), 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transfer_dir_spool_part_and_final_files_have_private_modes() {
        use std::os::unix::fs::PermissionsExt;

        let mode = |path: &FsPath| {
            std::fs::symlink_metadata(path)
                .expect("path metadata")
                .permissions()
                .mode()
                & 0o777
        };

        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let peer = x0x::identity::AgentId([21; 32]);
        advertise_registry(&state, peer, v047_registry_bits());
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            ..FileRouteTestHook::default()
        });

        let spool_payload = b"spool-payload";
        let spool_sha = hex::encode(Sha256::digest(spool_payload));
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            file_send_handler(
                State(Arc::clone(&state)),
                Json(serde_json::json!({
                    "agent_id": hex::encode(peer.as_bytes()),
                    "filename": "upload.bin",
                    "size": spool_payload.len(),
                    "sha256": spool_sha,
                    "data_b64": BASE64.encode(spool_payload),
                })),
            ),
        )
        .await
        .expect("file_send_handler completes")
        .into_response();
        assert_eq!(response.status(), StatusCode::OK);

        let send_transfer = state
            .file_transfers
            .read()
            .await
            .values()
            .find(|t| t.filename == "upload.bin")
            .cloned()
            .expect("send transfer");
        let spool_path = state
            .transfers_dir
            .join(format!("{}.send", send_transfer.transfer_id));
        assert_eq!(
            send_transfer.source_path.as_deref(),
            Some(spool_path.to_string_lossy().as_ref())
        );
        assert_eq!(mode(&state.transfers_dir), 0o700);
        assert_eq!(mode(&spool_path), 0o600);
        assert_eq!(
            std::fs::read(&spool_path).expect("read spool"),
            spool_payload
        );

        let recv_id = uuid::Uuid::new_v4().to_string();
        let chunk0 = b"hello";
        let chunk1 = b"world";
        let full_payload = b"helloworld";
        let recv_sha = hex::encode(Sha256::digest(full_payload));
        state.file_transfers.write().await.insert(
            recv_id.clone(),
            x0x::files::TransferState {
                transfer_id: recv_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "received.bin".to_string(),
                total_size: full_payload.len() as u64,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: recv_sha,
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                file_exists: None,
                chunk_size: chunk0.len(),
                total_chunks: 2,
                accept_dispatched: true,
                chunk_admit_held: false,
            },
        );

        apply_ready_file_chunks(&state, &recv_id, 0, chunk0.to_vec())
            .await
            .expect("apply chunk 0");
        let part_path = state.transfers_dir.join(format!("{recv_id}.part"));
        assert_eq!(mode(&part_path), 0o600);

        apply_ready_file_chunks(&state, &recv_id, 1, chunk1.to_vec())
            .await
            .expect("apply chunk 1");
        let recv_transfer = state
            .file_transfers
            .read()
            .await
            .get(&recv_id)
            .cloned()
            .expect("completed receive transfer");
        assert_eq!(recv_transfer.status, x0x::files::TransferStatus::Complete);
        let final_path = PathBuf::from(recv_transfer.output_path.expect("output_path"));
        assert!(!part_path.exists());
        assert_eq!(mode(&final_path), 0o600);
        assert_eq!(
            std::fs::read(&final_path).expect("read final"),
            full_payload
        );

        // Pre-existing 0644 .part file is also tightened on finalize.
        let legacy_id = uuid::Uuid::new_v4().to_string();
        let legacy_payload = b"legacy-part-payload";
        let legacy_sha = hex::encode(Sha256::digest(legacy_payload));
        let legacy_part = state.transfers_dir.join(format!("{legacy_id}.part"));
        std::fs::write(&legacy_part, legacy_payload).expect("write legacy part");
        std::fs::set_permissions(&legacy_part, std::fs::Permissions::from_mode(0o644))
            .expect("set 0644");
        assert_eq!(mode(&legacy_part), 0o644);

        state.file_transfers.write().await.insert(
            legacy_id.clone(),
            x0x::files::TransferState {
                transfer_id: legacy_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "legacy.bin".to_string(),
                total_size: legacy_payload.len() as u64,
                bytes_transferred: legacy_payload.len() as u64,
                status: x0x::files::TransferStatus::InProgress,
                sha256: legacy_sha.clone(),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: true,
                chunk_admit_held: false,
            },
        );
        {
            let mut hasher = Sha256::new();
            hasher.update(legacy_payload);
            state
                .receive_hashers
                .write()
                .await
                .insert(legacy_id.clone(), hasher);
        }

        finalize_received_transfer(&state, &legacy_id, &legacy_sha).await;
        let legacy_transfer = state
            .file_transfers
            .read()
            .await
            .get(&legacy_id)
            .cloned()
            .expect("legacy transfer");
        assert_eq!(legacy_transfer.status, x0x::files::TransferStatus::Complete);
        let legacy_final = PathBuf::from(legacy_transfer.output_path.expect("legacy output_path"));
        assert!(!legacy_part.exists());
        assert_eq!(mode(&legacy_final), 0o600);
        assert_eq!(
            std::fs::read(&legacy_final).expect("read legacy final"),
            legacy_payload
        );
    }

    async fn authed_router_json(
        app: &axum::Router,
        token: &str,
        method: axum::http::Method,
        uri: &str,
    ) -> (StatusCode, serde_json::Value) {
        use tower::ServiceExt;
        let req = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(axum::http::header::AUTHORIZATION, format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .expect("build request");
        let resp = app.clone().oneshot(req).await.expect("oneshot response");
        json_body(resp).await
    }

    async fn seed_completed_received_transfer(
        state: &Arc<AppState>,
        peer: x0x::identity::AgentId,
        filename: &str,
        payload: &[u8],
    ) -> (String, PathBuf) {
        tokio::fs::create_dir_all(&state.transfers_dir)
            .await
            .expect("create transfers_dir");
        let transfer_id = uuid::Uuid::new_v4().to_string();
        let sha = hex::encode(Sha256::digest(payload));
        state.file_transfers.write().await.insert(
            transfer_id.clone(),
            x0x::files::TransferState {
                transfer_id: transfer_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: filename.to_string(),
                total_size: payload.len() as u64,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::InProgress,
                sha256: sha,
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: true,
                chunk_admit_held: false,
            },
        );
        apply_ready_file_chunks(state, &transfer_id, 0, payload.to_vec())
            .await
            .expect("apply chunk");
        let final_path = state
            .file_transfers
            .read()
            .await
            .get(&transfer_id)
            .and_then(|t| t.output_path.clone())
            .map(PathBuf::from)
            .expect("completed output_path");
        (transfer_id, final_path)
    }

    #[tokio::test]
    async fn issue2967_moved_received_file_reports_missing_and_deletes_record_leaving_moved_copy() {
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let peer = x0x::identity::AgentId([0x67; 32]);
        let payload = b"moved-received-file-bytes";

        let (id, final_path) =
            seed_completed_received_transfer(&state, peer, "moved-sample.txt", payload).await;
        assert!(final_path.is_file());

        let (status, list_before) =
            authed_router_json(&app, &token, axum::http::Method::GET, "/files/transfers").await;
        assert_eq!(status, StatusCode::OK);
        let item = &list_before["transfers"][0];
        assert_eq!(item["transfer_id"], id);
        assert_eq!(item["status"], "Complete");
        assert_eq!(item["file_exists"], true);

        let (status, single_before) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(single_before["transfer"]["status"], "Complete");
        assert_eq!(single_before["transfer"]["file_exists"], true);

        let moved_dir = tempfile::tempdir().expect("moved_dir");
        let moved_path = moved_dir.path().join("moved-copy.txt");
        tokio::fs::rename(&final_path, &moved_path)
            .await
            .expect("move received file");
        assert!(!final_path.exists());
        assert!(moved_path.is_file());

        let (status, list_after) =
            authed_router_json(&app, &token, axum::http::Method::GET, "/files/transfers").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list_after["transfers"][0]["status"], "Complete");
        assert_eq!(list_after["transfers"][0]["file_exists"], false);

        let (status, single_after) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(single_after["transfer"]["status"], "Complete");
        assert_eq!(single_after["transfer"]["file_exists"], false);

        let mut sse_rx = state.broadcast_tx.subscribe();
        let (status, del_body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(del_body["ok"], true);
        assert_eq!(del_body["transfer_id"], id);
        assert_eq!(del_body["file_deleted"], false);

        assert_eq!(
            std::fs::read(&moved_path).expect("read moved copy"),
            payload
        );
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let ev = sse_rx.try_recv().expect("file:deleted event");
        assert_eq!(ev.event_type, "file:deleted");
        assert_eq!(ev.data["transfer_id"], id);
        assert_eq!(ev.data["file_deleted"], false);
    }

    #[tokio::test]
    async fn issue2967_externally_deleted_received_file_reports_missing_and_deletes_record() {
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let peer = x0x::identity::AgentId([0x68; 32]);
        let payload = b"externally-deleted-file-bytes";

        let (id, final_path) =
            seed_completed_received_transfer(&state, peer, "deleted-sample.txt", payload).await;
        assert!(final_path.is_file());

        let (status, list_before) =
            authed_router_json(&app, &token, axum::http::Method::GET, "/files/transfers").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list_before["transfers"][0]["status"], "Complete");
        assert_eq!(list_before["transfers"][0]["file_exists"], true);

        let (status, single_before) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(single_before["transfer"]["status"], "Complete");
        assert_eq!(single_before["transfer"]["file_exists"], true);

        tokio::fs::remove_file(&final_path)
            .await
            .expect("remove received file outside x0x");
        assert!(!final_path.exists());

        let (status, list_after) =
            authed_router_json(&app, &token, axum::http::Method::GET, "/files/transfers").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list_after["transfers"][0]["status"], "Complete");
        assert_eq!(list_after["transfers"][0]["file_exists"], false);

        let (status, single_after) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(single_after["transfer"]["status"], "Complete");
        assert_eq!(single_after["transfer"]["file_exists"], false);

        let mut sse_rx = state.broadcast_tx.subscribe();
        let (status, del_body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(del_body["ok"], true);
        assert_eq!(del_body["transfer_id"], id);
        assert_eq!(del_body["file_deleted"], false);

        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let ev = sse_rx.try_recv().expect("file:deleted event");
        assert_eq!(ev.event_type, "file:deleted");
        assert_eq!(ev.data["transfer_id"], id);
        assert_eq!(ev.data["file_deleted"], false);
    }

    #[tokio::test]
    async fn issue2967_delete_transfer_and_file_exists_behaviour() {
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let peer = x0x::identity::AgentId([0x69; 32]);

        let (keep_id, keep_path) =
            seed_completed_received_transfer(&state, peer, "keep.txt", b"keep-on-disk").await;
        let mut sse_rx = state.broadcast_tx.subscribe();
        let (status, body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{keep_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["transfer_id"], keep_id);
        assert_eq!(body["file_deleted"], false);
        assert!(keep_path.is_file(), "default delete must keep file on disk");
        let ev = sse_rx.try_recv().expect("file:deleted event");
        assert_eq!(ev.event_type, "file:deleted");
        assert_eq!(ev.data["transfer_id"], keep_id);
        assert_eq!(ev.data["file_deleted"], false);

        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{keep_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        let (rm_id, rm_path) =
            seed_completed_received_transfer(&state, peer, "remove.txt", b"remove-both").await;
        let mut sse_rx = state.broadcast_tx.subscribe();
        let (status, body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{rm_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["transfer_id"], rm_id);
        assert_eq!(body["file_deleted"], true);
        assert!(!rm_path.exists(), "delete_file=true must remove file");
        let ev = sse_rx.try_recv().expect("file:deleted event");
        assert_eq!(ev.event_type, "file:deleted");
        assert_eq!(ev.data["transfer_id"], rm_id);
        assert_eq!(ev.data["file_deleted"], true);

        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{rm_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        handle_file_message(
            &state,
            &peer,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: rm_id.clone(),
                filename: "remove.txt".to_string(),
                size: 11,
                sha256: "aa".repeat(32),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            Some(x0x::trust::TrustDecision::Accept),
            false,
        )
        .await;
        assert!(
            !state.file_transfers.read().await.contains_key(&rm_id),
            "late offer must not resurrect deleted transfer"
        );
        let offer_bytes =
            serde_json::to_vec(&x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: rm_id.clone(),
                filename: "remove.txt".to_string(),
                size: 11,
                sha256: "aa".repeat(32),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }))
            .expect("serialize offer");
        assert!(
            !x0x::files::correlate_file_continuation(
                &state.file_transfers.correlation_index(),
                &peer,
                &offer_bytes,
                std::time::Instant::now(),
            ),
            "offer frames must never correlate"
        );

        let active_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            active_id.clone(),
            x0x::files::TransferState {
                transfer_id: active_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "inprogress.bin".to_string(),
                total_size: 100,
                bytes_transferred: 10,
                status: x0x::files::TransferStatus::InProgress,
                sha256: "bb".repeat(32),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: true,
                chunk_admit_held: false,
            },
        );
        let (status, active_body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{active_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(active_body["transfer"].get("file_exists").is_none());

        let mut sse_rx = state.broadcast_tx.subscribe();
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{active_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{active_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(state.file_transfers.read().await.contains_key(&active_id));
        assert!(sse_rx.try_recv().is_err(), "409 must not emit file:deleted");

        let src_dir = tempfile::tempdir().expect("src_dir");
        let src_path = src_dir.path().join("sent.txt");
        std::fs::write(&src_path, b"sender-source").expect("write source");
        let send_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            send_id.clone(),
            x0x::files::TransferState {
                transfer_id: send_id.clone(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "sent.txt".to_string(),
                total_size: 13,
                bytes_transferred: 13,
                status: x0x::files::TransferStatus::Complete,
                sha256: "cc".repeat(32),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: Some(1),
                source_path: Some(src_path.to_string_lossy().into_owned()),
                output_path: None,
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        let (status, send_get) = authed_router_json(
            &app,
            &token,
            axum::http::Method::GET,
            &format!("/files/transfers/{send_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(send_get["transfer"].get("file_exists").is_none());
        let (status, send_del) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{send_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(send_del["file_deleted"], false);
        assert!(src_path.is_file(), "sender source file must remain intact");
        assert!(
            !state
                .file_transfers
                .correlation_index()
                .read()
                .expect("index read")
                .contains_key(&send_id.to_ascii_lowercase()),
            "deleted sending transfer must be dropped from correlation index"
        );

        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{}", uuid::Uuid::new_v4()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn issue2967_delete_file_refuses_symlinks_and_out_of_dir_paths() {
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let peer = x0x::identity::AgentId([0x6a; 32]);
        tokio::fs::create_dir_all(&state.transfers_dir)
            .await
            .expect("create transfers_dir");

        let insert_with_output = |id: &str, path: String| x0x::files::TransferState {
            transfer_id: id.to_string(),
            direction: x0x::files::TransferDirection::Receiving,
            remote_agent_id: hex::encode(peer.as_bytes()),
            filename: "guard.txt".to_string(),
            total_size: 5,
            bytes_transferred: 5,
            status: x0x::files::TransferStatus::Complete,
            sha256: "dd".repeat(32),
            error: None,
            started_at: 0,
            started_at_unix_ms: 0,
            completed_at_unix_ms: Some(1),
            source_path: None,
            output_path: Some(path),
            file_exists: None,
            chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
            accept_dispatched: true,
            chunk_admit_held: false,
        };

        let outside_dir = tempfile::tempdir().expect("outside_dir");
        let outside_file = outside_dir.path().join("outside.txt");
        std::fs::write(&outside_file, b"do-not-delete").expect("write outside");
        let out_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            out_id.clone(),
            insert_with_output(&out_id, outside_file.to_string_lossy().into_owned()),
        );
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{out_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(outside_file.is_file(), "outside file must not be deleted");
        assert!(
            state.file_transfers.read().await.contains_key(&out_id),
            "record must be kept on rejected delete"
        );

        let sibling_file = state
            .transfers_dir
            .parent()
            .expect("transfers_dir parent")
            .join("sibling.txt");
        std::fs::write(&sibling_file, b"sibling-keep").expect("write sibling");
        let trav_path = state.transfers_dir.join("../sibling.txt");
        let trav_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            trav_id.clone(),
            insert_with_output(&trav_id, trav_path.to_string_lossy().into_owned()),
        );
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{trav_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            sibling_file.is_file(),
            "traversal target must not be deleted"
        );
        assert!(state.file_transfers.read().await.contains_key(&trav_id));

        let nested_dir = state.transfers_dir.join("nested");
        std::fs::create_dir_all(&nested_dir).expect("create nested");
        let nested_file = nested_dir.join("child.txt");
        std::fs::write(&nested_file, b"nested-keep").expect("write nested");
        let nested_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            nested_id.clone(),
            insert_with_output(&nested_id, nested_file.to_string_lossy().into_owned()),
        );
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{nested_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(nested_file.is_file(), "nested file must not be deleted");
        assert!(state.file_transfers.read().await.contains_key(&nested_id));

        #[cfg(unix)]
        {
            let link_path = state.transfers_dir.join("evil_link.txt");
            std::os::unix::fs::symlink(&outside_file, &link_path).expect("create symlink");
            let sym_id = uuid::Uuid::new_v4().to_string();
            state.file_transfers.write().await.insert(
                sym_id.clone(),
                insert_with_output(&sym_id, link_path.to_string_lossy().into_owned()),
            );

            let (status, get_sym) = authed_router_json(
                &app,
                &token,
                axum::http::Method::GET,
                &format!("/files/transfers/{sym_id}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                get_sym["transfer"]["file_exists"], false,
                "symlink must not count as a regular file"
            );

            let (status, _) = authed_router_json(
                &app,
                &token,
                axum::http::Method::DELETE,
                &format!("/files/transfers/{sym_id}?delete_file=true"),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(
                std::fs::symlink_metadata(&link_path)
                    .expect("symlink metadata")
                    .file_type()
                    .is_symlink(),
                "symlink itself must not be deleted"
            );
            assert!(outside_file.is_file(), "symlink target must not be deleted");
            assert!(state.file_transfers.read().await.contains_key(&sym_id));

            let (status, body) = authed_router_json(
                &app,
                &token,
                axum::http::Method::DELETE,
                &format!("/files/transfers/{sym_id}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body["file_deleted"], false);
            assert!(std::fs::symlink_metadata(&link_path).is_ok());
            assert!(outside_file.is_file());
        }
    }

    #[tokio::test]
    async fn issue2967_delete_completed_receive_preserves_pending_ack_and_reacks_original_sender_only(
    ) {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let sender = x0x::identity::AgentId([0x6b; 32]);
        let other_peer = x0x::identity::AgentId([0x6c; 32]);
        let payload = b"completed-receive-reack-bytes";

        let (id, _) = seed_completed_received_transfer(&state, sender, "reack.txt", payload).await;

        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            ..FileRouteTestHook::default()
        });

        let held_permits = Arc::clone(&state.file_ack_permits)
            .try_acquire_many_owned(FILE_ACK_MAX_IN_FLIGHT as u32)
            .expect("saturate ack permits");
        dispatch_chunk_ack(&state, &sender, &id, 0);
        assert_eq!(lock_pending_chunk_acks(&state).get_sequence(&id), Some(0));

        let (status, body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(
            lock_pending_chunk_acks(&state).get_sequence(&id),
            Some(0),
            "deleting a Complete receive must preserve its queued final-chunk ack"
        );

        let acks_for_id = || -> Vec<u64> {
            sent_log
                .lock()
                .expect("egress log")
                .iter()
                .filter_map(|m| match m {
                    x0x::files::FileMessage::ChunkAck {
                        transfer_id: tid,
                        sequence,
                    } if tid == &id => Some(*sequence),
                    _ => None,
                })
                .collect()
        };

        drop(held_permits);
        dispatch_chunk_ack(&state, &other_peer, &uuid::Uuid::new_v4().to_string(), 0);
        wait_until("preserved pending final-chunk ack drains", || {
            acks_for_id().len() == 1
        })
        .await;
        assert!(lock_pending_chunk_acks(&state).is_empty());

        let retransmit = x0x::files::FileChunk {
            transfer_id: id.clone(),
            sequence: 0,
            data: BASE64.encode(payload),
        };
        handle_file_chunk(&state, &sender, retransmit.clone()).await;
        wait_until("tombstone re-ack for original sender", || {
            acks_for_id().len() == 2
        })
        .await;

        handle_file_chunk(&state, &other_peer, retransmit).await;
        handle_file_chunk(
            &state,
            &sender,
            x0x::files::FileChunk {
                transfer_id: id.clone(),
                sequence: 1,
                data: BASE64.encode(payload),
            },
        )
        .await;
        handle_file_chunk(
            &state,
            &sender,
            x0x::files::FileChunk {
                transfer_id: id.clone(),
                sequence: u64::MAX,
                data: BASE64.encode(payload),
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert_eq!(acks_for_id(), vec![0, 0]);
    }

    #[tokio::test]
    async fn issue2967_stranger_offer_tombstone_and_eviction() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            ..FileRouteTestHook::default()
        });
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let stranger = x0x::identity::AgentId([0x6d; 32]);

        let (deleted_id, _) =
            seed_completed_received_transfer(&state, stranger, "stranger.txt", b"stranger-data")
                .await;
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{deleted_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let mut sse_rx = state.broadcast_tx.subscribe();
        let now = std::time::Instant::now();
        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: deleted_id.clone(),
                filename: "stranger.txt".to_string(),
                size: 13,
                sha256: "ee".repeat(32),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            None,
            true,
        )
        .await;
        assert!(
            state.file_requests.list(now).is_empty(),
            "late stranger offer for deleted transfer must not enter file_requests"
        );
        assert!(!state.file_transfers.read().await.contains_key(&deleted_id));
        assert!(
            sse_rx.try_recv().is_err(),
            "dropped stranger offer must not emit file:request"
        );

        let fresh_id = uuid::Uuid::new_v4().to_string();
        handle_file_message(
            &state,
            &stranger,
            None,
            x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: fresh_id.clone(),
                filename: "fresh.txt".to_string(),
                size: 13,
                sha256: "ee".repeat(32),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }),
            None,
            true,
        )
        .await;
        let queued = state.file_requests.list(now);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].transfer_id, fresh_id);

        let base_transfer = |tid: &str| x0x::files::TransferState {
            transfer_id: tid.to_string(),
            direction: x0x::files::TransferDirection::Receiving,
            remote_agent_id: hex::encode(stranger.as_bytes()),
            filename: "evict.txt".to_string(),
            total_size: 4,
            bytes_transferred: 4,
            status: x0x::files::TransferStatus::Complete,
            sha256: "ff".repeat(32),
            error: None,
            started_at: 0,
            started_at_unix_ms: 0,
            completed_at_unix_ms: Some(1),
            source_path: None,
            output_path: None,
            file_exists: None,
            chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
            accept_dispatched: true,
            chunk_admit_held: false,
        };
        assert!(state.file_transfers.is_deleted(&deleted_id));
        for i in 0..crate::server::state::MAX_DELETED_TRANSFER_TOMBSTONES {
            let tid = format!("evict-{i:05}");
            state.file_transfers.mark_deleted(&base_transfer(&tid));
        }
        assert!(
            !state.file_transfers.is_deleted(&deleted_id),
            "oldest tombstone must evict past MAX_DELETED_TRANSFER_TOMBSTONES"
        );
        assert!(state.file_transfers.is_deleted(&format!(
            "evict-{:05}",
            crate::server::state::MAX_DELETED_TRANSFER_TOMBSTONES - 1
        )));
    }

    #[tokio::test]
    async fn issue2967_chunk_admit_held_conflicts_and_pending_transfers_delete() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let peer = x0x::identity::AgentId([0x6e; 32]);

        let recv_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            recv_id.clone(),
            x0x::files::TransferState {
                transfer_id: recv_id.clone(),
                direction: x0x::files::TransferDirection::Receiving,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "pending-recv.bin".to_string(),
                total_size: 16,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::Pending,
                sha256: "11".repeat(32),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: true,
                chunk_admit_held: true,
            },
        );

        let mut sse_rx = state.broadcast_tx.subscribe();
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{recv_id}"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, _) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{recv_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert!(state.file_transfers.read().await.contains_key(&recv_id));
        assert!(sse_rx.try_recv().is_err());

        state
            .file_transfers
            .write()
            .await
            .get_mut(&recv_id)
            .expect("pending receive")
            .chunk_admit_held = false;
        lock_pending_chunk_acks(&state).record(recv_id.clone(), peer, 0);

        let (status, body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{recv_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["transfer_id"], recv_id);
        assert_eq!(body["file_deleted"], false);
        assert!(!state.file_transfers.read().await.contains_key(&recv_id));
        assert!(
            !state
                .file_transfers
                .correlation_index()
                .read()
                .expect("index read")
                .contains_key(&recv_id.to_ascii_lowercase()),
            "deleted pending receive must be dropped from correlation index"
        );
        assert_eq!(lock_pending_chunk_acks(&state).get_sequence(&recv_id), None);
        let ev = sse_rx.try_recv().expect("file:deleted event");
        assert_eq!(ev.event_type, "file:deleted");
        assert_eq!(ev.data["transfer_id"], recv_id);
        assert_eq!(ev.data["file_deleted"], false);

        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            ..FileRouteTestHook::default()
        });
        handle_file_chunk(
            &state,
            &peer,
            x0x::files::FileChunk {
                transfer_id: recv_id.clone(),
                sequence: 0,
                data: BASE64.encode(b"0123456789abcdef"),
            },
        )
        .await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            sent_log.lock().expect("egress log").is_empty(),
            "deleted Pending transfer must not re-ack chunks"
        );

        let send_id = uuid::Uuid::new_v4().to_string();
        state.file_transfers.write().await.insert(
            send_id.clone(),
            x0x::files::TransferState {
                transfer_id: send_id.clone(),
                direction: x0x::files::TransferDirection::Sending,
                remote_agent_id: hex::encode(peer.as_bytes()),
                filename: "pending-send.bin".to_string(),
                total_size: 16,
                bytes_transferred: 0,
                status: x0x::files::TransferStatus::Pending,
                sha256: "22".repeat(32),
                error: None,
                started_at: 0,
                started_at_unix_ms: 0,
                completed_at_unix_ms: None,
                source_path: None,
                output_path: None,
                file_exists: None,
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
                accept_dispatched: false,
                chunk_admit_held: false,
            },
        );
        let (status, body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{send_id}?delete_file=true"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["transfer_id"], send_id);
        assert_eq!(body["file_deleted"], false);
        assert!(!state.file_transfers.read().await.contains_key(&send_id));
        assert!(
            !state
                .file_transfers
                .correlation_index()
                .read()
                .expect("index read")
                .contains_key(&send_id.to_ascii_lowercase()),
            "deleted pending send must be dropped from correlation index"
        );
        let ev = sse_rx.try_recv().expect("file:deleted event");
        assert_eq!(ev.event_type, "file:deleted");
        assert_eq!(ev.data["transfer_id"], send_id);
        assert_eq!(ev.data["file_deleted"], false);
    }

    #[tokio::test]
    async fn issue2967_deleted_completed_receive_preserves_correlation_grace_for_original_sender() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let sent_log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            egress_sent: Some(Arc::clone(&sent_log)),
            ..FileRouteTestHook::default()
        });
        let (state, _dir) = route_state().await;
        let app = crate::server::build_api_router(&state);
        let token = state.api_token.clone();
        let sender = x0x::identity::AgentId([0x6f; 32]);
        let other_peer = x0x::identity::AgentId([0x70; 32]);
        let payload = b"stranger-accepted-completed-receive";

        let (id, _) =
            seed_completed_received_transfer(&state, sender, "stranger-done.txt", payload).await;

        let (status, body) = authed_router_json(
            &app,
            &token,
            axum::http::Method::DELETE,
            &format!("/files/transfers/{id}"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert!(!state.file_transfers.read().await.contains_key(&id));

        let index = state.file_transfers.correlation_index();
        let chunk = x0x::files::FileChunk {
            transfer_id: id.clone(),
            sequence: 0,
            data: BASE64.encode(payload),
        };
        let complete = x0x::files::FileComplete {
            transfer_id: id.clone(),
            sha256: "aa".repeat(32),
        };
        let chunk_payload =
            serde_json::to_vec(&x0x::files::FileMessage::Chunk(chunk.clone())).expect("chunk json");
        let complete_payload =
            serde_json::to_vec(&x0x::files::FileMessage::Complete(complete.clone()))
                .expect("complete json");
        let offer_payload =
            serde_json::to_vec(&x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                transfer_id: id.clone(),
                filename: "stranger-done.txt".to_string(),
                size: payload.len() as u64,
                sha256: "aa".repeat(32),
                chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                total_chunks: 1,
            }))
            .expect("offer json");

        let now = std::time::Instant::now();
        assert!(
            x0x::files::correlate_file_continuation(&index, &sender, &chunk_payload, now),
            "retransmitted final chunk from original sender must correlate within grace after delete"
        );
        assert!(
            x0x::files::correlate_file_continuation(&index, &sender, &complete_payload, now),
            "Complete frame from original sender must correlate within grace after delete"
        );
        assert!(
            !x0x::files::correlate_file_continuation(&index, &sender, &offer_payload, now),
            "Offer frame must never correlate"
        );
        assert!(
            !x0x::files::correlate_file_continuation(&index, &other_peer, &chunk_payload, now),
            "chunk from a different sender must be rejected"
        );
        assert!(
            !x0x::files::correlate_file_continuation(&index, &other_peer, &complete_payload, now),
            "Complete frame from a different sender must be rejected"
        );

        let past_grace = now + x0x::files::FILE_CONTINUATION_GRACE + Duration::from_secs(1);
        assert!(
            !x0x::files::correlate_file_continuation(&index, &sender, &chunk_payload, past_grace),
            "chunk correlation must expire after FILE_CONTINUATION_GRACE"
        );
        assert!(
            !x0x::files::correlate_file_continuation(
                &index,
                &sender,
                &complete_payload,
                past_grace
            ),
            "Complete correlation must expire after FILE_CONTINUATION_GRACE"
        );

        handle_file_complete(&state, &sender, complete).await;
        handle_file_chunk(&state, &sender, chunk).await;
        assert!(
            !state.file_transfers.read().await.contains_key(&id),
            "Complete and Chunk frames after delete must not resurrect the transfer record"
        );
        wait_until("retransmitted chunk re-acked after delete", || {
            sent_log.lock().expect("egress log").iter().any(|m| {
                matches!(
                    m,
                    x0x::files::FileMessage::ChunkAck {
                        transfer_id: tid,
                        sequence: 0,
                    } if tid == &id
                )
            })
        })
        .await;

        {
            let _unrelated_write = state.file_transfers.write().await;
        }
        assert!(
            x0x::files::correlate_file_continuation(&index, &sender, &chunk_payload, now),
            "unrelated table writes within grace must retain deleted completed-receive correlation"
        );

        let id_lower = id.to_ascii_lowercase();
        if let Some(entry) = index.write().expect("index write").get_mut(&id_lower) {
            entry.terminal_since =
                now.checked_sub(x0x::files::FILE_CONTINUATION_GRACE + Duration::from_secs(1));
        }
        assert!(
            !x0x::files::correlate_file_continuation(&index, &sender, &chunk_payload, now),
            "expired correlation entry must stop matching immediately"
        );
        {
            let _prune_write = state.file_transfers.write().await;
        }
        assert!(
            !index.read().expect("index read").contains_key(&id_lower),
            "expired deleted correlation entry must be pruned on subsequent table write"
        );
    }

    #[tokio::test]
    async fn issue2967_stranger_offer_racing_with_delete_does_not_enqueue() {
        let _hook_tests = FILE_ROUTE_HOOK_TEST_LOCK.lock().await;
        let _hook = install_file_route_hook(FileRouteTestHook {
            stub_egress: true,
            ..FileRouteTestHook::default()
        });
        let (state, _dir) = route_state().await;
        let stranger = x0x::identity::AgentId([0x71; 32]);
        let (id, _) =
            seed_completed_received_transfer(&state, stranger, "race.txt", b"race-payload").await;
        let mut sse_rx = state.broadcast_tx.subscribe();

        let mut write_guard = state.file_transfers.write().await;
        let offer_state = Arc::clone(&state);
        let offer_id = id.clone();
        let offer_task = tokio::spawn(async move {
            handle_file_message(
                &offer_state,
                &stranger,
                None,
                x0x::files::FileMessage::Offer(x0x::files::FileOffer {
                    transfer_id: offer_id,
                    filename: "race.txt".to_string(),
                    size: 12,
                    sha256: "ee".repeat(32),
                    chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
                    total_chunks: 1,
                }),
                None,
                true,
            )
            .await;
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !offer_task.is_finished(),
            "stranger offer must wait on file_transfers lock while delete is in progress"
        );

        let removed = write_guard.remove(&id).expect("seeded transfer");
        state.file_transfers.mark_deleted(&removed);
        drop(write_guard);

        offer_task.await.expect("offer task");

        assert!(
            state
                .file_requests
                .list(std::time::Instant::now())
                .is_empty(),
            "stranger offer racing with delete must not enqueue into file_requests"
        );
        assert!(!state.file_transfers.read().await.contains_key(&id));
        assert!(
            sse_rx.try_recv().is_err(),
            "racing stranger offer must not emit file:request"
        );
    }

    #[test]
    fn xx318_file_transfer_api_views_and_events_carry_utc_while_struct_stays_unchanged() {
        const STARTED_MS: u64 = 1_798_645_440_123;
        const COMPLETED_MS: u64 = 1_798_645_441_456;

        let mut transfer = x0x::files::TransferState {
            transfer_id: "00000000-0000-4000-8000-000000000318".to_string(),
            direction: x0x::files::TransferDirection::Receiving,
            remote_agent_id: "aa".repeat(32),
            filename: "report.pdf".to_string(),
            total_size: 4096,
            bytes_transferred: 0,
            status: x0x::files::TransferStatus::Pending,
            sha256: "bb".repeat(32),
            error: None,
            started_at: STARTED_MS / 1_000,
            started_at_unix_ms: STARTED_MS,
            completed_at_unix_ms: None,
            source_path: None,
            output_path: None,
            file_exists: None,
            chunk_size: x0x::files::DEFAULT_CHUNK_SIZE,
            total_chunks: 1,
            accept_dispatched: false,
            chunk_admit_held: false,
        };

        // Persisted/wire struct serialization itself must remain unchanged.
        let raw_struct = serde_json::to_value(&transfer).expect("raw transfer json");
        assert!(raw_struct.get("started_at_utc").is_none());
        assert!(raw_struct.get("completed_at_utc").is_none());

        // API view adds started_at_utc and omits completed_at_utc while pending.
        let pending_api = transfer_state_api_json(&transfer).expect("pending api json");
        assert_eq!(pending_api["started_at"], STARTED_MS / 1_000);
        assert_eq!(pending_api["started_at_unix_ms"], STARTED_MS);
        assert_eq!(pending_api["started_at_utc"], "2026-12-30T15:44:00.123Z");
        assert!(pending_api.get("completed_at_utc").is_none());
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(
                pending_api["started_at_utc"].as_str().unwrap()
            ),
            Some(STARTED_MS)
        );

        let pending_ev = transfer_event_data(&transfer);
        assert_eq!(pending_ev["started_at_unix_ms"], STARTED_MS);
        assert_eq!(pending_ev["started_at_utc"], "2026-12-30T15:44:00.123Z");
        assert!(pending_ev.get("completed_at_unix_ms").is_none());
        assert!(pending_ev.get("completed_at_utc").is_none());

        // Completed transfer adds completed_at_utc in both API view and event payload.
        transfer.status = x0x::files::TransferStatus::Complete;
        transfer.bytes_transferred = 4096;
        transfer.completed_at_unix_ms = Some(COMPLETED_MS);

        let complete_api = transfer_state_api_json(&transfer).expect("complete api json");
        assert_eq!(complete_api["completed_at_unix_ms"], COMPLETED_MS);
        assert_eq!(complete_api["completed_at_utc"], "2026-12-30T15:44:01.456Z");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(
                complete_api["completed_at_utc"].as_str().unwrap()
            ),
            Some(COMPLETED_MS)
        );

        let complete_ev = transfer_event_data(&transfer);
        assert_eq!(complete_ev["completed_at_unix_ms"], COMPLETED_MS);
        assert_eq!(complete_ev["completed_at_utc"], "2026-12-30T15:44:01.456Z");

        // Out-of-range timestamps (> year 9999) omit *_utc in both HTTP view and event data.
        let mut oor_transfer = transfer.clone();
        oor_transfer.started_at_unix_ms = x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1;
        oor_transfer.completed_at_unix_ms = Some(x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 2);

        let oor_api = transfer_state_api_json(&oor_transfer).expect("oor api json");
        assert_eq!(
            oor_api["started_at_unix_ms"],
            x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1
        );
        assert!(oor_api.get("started_at_utc").is_none());
        assert_eq!(
            oor_api["completed_at_unix_ms"],
            x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 2
        );
        assert!(oor_api.get("completed_at_utc").is_none());

        let oor_ev = transfer_event_data(&oor_transfer);
        assert_eq!(
            oor_ev["started_at_unix_ms"],
            x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 1
        );
        assert!(
            oor_ev.get("started_at_utc").is_none(),
            "out-of-range started_at_unix_ms must omit started_at_utc in event data: {oor_ev}"
        );
        assert_eq!(
            oor_ev["completed_at_unix_ms"],
            x0x_api::timestamp::MAX_RFC3339_UNIX_MS + 2
        );
        assert!(
            oor_ev.get("completed_at_utc").is_none(),
            "out-of-range completed_at_unix_ms must omit completed_at_utc in event data: {oor_ev}"
        );

        // FileOfferRequestSummary carries received_at_utc matching received_at_unix_ms.
        let req_summary = crate::server::state::FileOfferRequestSummary {
            transfer_id: transfer.transfer_id.clone(),
            remote_agent_id: transfer.remote_agent_id.clone(),
            sender: transfer.remote_agent_id.clone(),
            filename: transfer.filename.clone(),
            total_size: transfer.total_size,
            size: transfer.total_size,
            sha256: transfer.sha256.clone(),
            chunk_size: transfer.chunk_size,
            total_chunks: transfer.total_chunks,
            received_at_unix_ms: STARTED_MS,
            received_at_utc: x0x_api::timestamp::format_utc_rfc3339_ms(STARTED_MS),
            expires_at_unix_ms: STARTED_MS + 1_200_000,
        };
        let req_json = serde_json::to_value(&req_summary).expect("file request summary json");
        assert_eq!(req_json["received_at_unix_ms"], STARTED_MS);
        assert_eq!(req_json["received_at_utc"], "2026-12-30T15:44:00.123Z");
        assert_eq!(
            x0x_api::timestamp::parse_utc_rfc3339_ms(req_json["received_at_utc"].as_str().unwrap()),
            Some(STARTED_MS)
        );
    }
}
