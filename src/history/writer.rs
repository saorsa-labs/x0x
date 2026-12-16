//! Bounded, shed-on-full history writer (ADR-0023 §5).
//!
//! Producers `try_send` into a bounded channel; a **dedicated OS thread**
//! (rusqlite is synchronous — no async executor involvement) drains it in
//! batches of ≤`BATCH_MAX` records or `BATCH_WINDOW`, whichever comes
//! first. On a full channel the record is dropped and counted
//! (`dropped_full`) — the receive pump and DM/group hot paths never block
//! on disk.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use super::record::{DmDeliveryState, HistoryRecord, OutboundDmInsert, OutboundDmWrite};
use super::store::{InsertOutcome, Store};
use crate::error::{HistoryError, HistoryResult};

enum WriteCommand {
    BestEffort(HistoryRecord),
    Commit {
        record: HistoryRecord,
        reply: tokio::sync::oneshot::Sender<HistoryResult<InsertOutcome>>,
    },
    OutboundDm {
        record: HistoryRecord,
        request_id: [u8; 16],
        write: OutboundDmWrite,
        reply: Option<tokio::sync::oneshot::Sender<HistoryResult<OutboundDmInsert>>>,
    },
    DmDelivery {
        request_id: [u8; 16],
        only: Option<[u8; 32]>,
        state: DmDeliveryState,
    },
    RemoveOutboundDm([u8; 32]),
}

/// Channel capacity (records) between producers and the writer thread.
pub const WRITER_QUEUE_CAPACITY: usize = 4096;

/// Maximum records per write transaction.
const BATCH_MAX: usize = 64;

/// Maximum time the writer waits to fill a batch.
const BATCH_WINDOW: Duration = Duration::from_millis(50);

/// Grace period for draining queued records at shutdown.
///
/// The clock starts when shutdown is submitted, including time spent queued
/// on the Tokio blocking pool. It does not start again when a worker runs.
pub(super) const SHUTDOWN_DRAIN_GRACE: Duration = Duration::from_secs(5);

/// How long past [`SHUTDOWN_DRAIN_GRACE`] the submitter waits so a worker
/// already inside [`Writer::shutdown_until`] can retain its thread before
/// the wait gives up. This is timer slop, not a second grace: the closure
/// still uses the original deadline.
pub(super) const SHUTDOWN_SUBMIT_SLACK: Duration = Duration::from_millis(200);

/// Shared, lock-free counters surfaced by `/diagnostics/history`.
#[derive(Debug, Default)]
pub struct HistoryCounters {
    /// Records committed to SQLite.
    pub written_total: AtomicU64,
    /// Records dropped because the channel was full.
    pub dropped_full: AtomicU64,
    /// Duplicate/stale records collapsed by `msg_id`/replaceable dedupe.
    pub dedup_hits: AtomicU64,
    /// Records abandoned at shutdown after the drain grace expired.
    pub abandoned_at_shutdown: AtomicU64,
    /// Rows evicted by the retention reaper.
    pub reaper_evicted_total: AtomicU64,
    /// ADR-0068 D1: rows evicted from INSIDE a fork-quarantine-pinned scope
    /// because that scope exceeded its own ceiling. Cumulative. A non-zero
    /// value tells the operator a pinned group is at its ceiling and shedding
    /// its oldest rows — no other scope ever pays for that overshoot.
    pub quarantine_pinned_evictions: AtomicU64,
    /// ADR-0068 D1: scopes pinned by the most recent retention pass (`G` in
    /// the ADR's `max_bytes * (1 + G/16)` disk bound). A GAUGE overwritten
    /// each pass, not a total.
    pub quarantine_pinned_scopes: AtomicU64,
    /// Write-transaction failures (batch lost, logged).
    pub write_errors: AtomicU64,
    /// ADR 0116 §3: ordinary DM records the local `dm_recording =
    /// "ephemeral"` policy kept out of history. Cumulative; no label.
    pub policy_suppressed_dm_total: AtomicU64,
    /// ADR 0116 §3: topic records a winning `recording = "ephemeral"` topic
    /// rule kept out of history. Cumulative; never labelled with a topic.
    pub policy_suppressed_topic_total: AtomicU64,
    /// ADR 0116 §3 / ADR 0030: generic durable DM receipts withheld because
    /// the local policy suppresses their commit. The local reason is
    /// recorded here only; nothing is sent to the peer. Cumulative.
    pub policy_durable_receipt_withheld_total: AtomicU64,
}

/// Producer-side handle: cheap to clone, never blocks on the channel.
///
/// Under the W3-H shim, inserts run on the caller. There is no writer
/// thread and no oneshot to wait for, so a paused runtime does not
/// auto-advance while a commit is in flight (#1245).
#[derive(Clone)]
pub struct WriterHandle {
    tx: mpsc::SyncSender<WriteCommand>,
    counters: Arc<HistoryCounters>,
    /// Set when [`Writer::shutdown`] returns while the thread is still in
    /// SQLite. Clones of this handle, including the agent's history handle,
    /// observe the same flag.
    shutdown_incomplete: Arc<std::sync::atomic::AtomicBool>,
    /// Present only for a W3-H inline writer. Inserts do not use `tx`.
    inline_store: Option<Arc<Store>>,
    /// Broadcast channel signalled strictly after an inbound rider-wake DM
    /// row commits to SQLite so `/rider/events` never wakes ahead of the write.
    rider_dm_wake: Arc<std::sync::OnceLock<tokio::sync::broadcast::Sender<()>>>,
}

impl std::fmt::Debug for WriterHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriterHandle")
            .field("inline", &self.inline_store.is_some())
            .finish_non_exhaustive()
    }
}

fn is_inbound_rider_wake_dm(record: &HistoryRecord) -> bool {
    matches!(record.scope, super::record::Scope::Dm(_))
        && record.direction == super::record::Direction::Inbound
        && crate::dm::is_rider_wake_dm_payload(&record.payload)
}

fn notify_rider_dm_wake(slot: &std::sync::OnceLock<tokio::sync::broadcast::Sender<()>>) {
    if let Some(tx) = slot.get() {
        let _ = tx.send(());
    }
}

impl WriterHandle {
    /// Register the daemon's `/rider/events` broadcast sender so inbound
    /// rider-wake DMs notify readers strictly after SQLite commit.
    pub(crate) fn set_rider_dm_wake_tx(&self, tx: tokio::sync::broadcast::Sender<()>) {
        let _ = self.rider_dm_wake.set(tx);
    }

    /// True once [`Self::set_rider_dm_wake_tx`] has wired a wake sender.
    pub(crate) fn has_rider_dm_wake_tx(&self) -> bool {
        self.rider_dm_wake.get().is_some()
    }

    /// Enqueue a record; drops (and counts) when the queue is full or the
    /// writer has shut down. Never blocks.
    pub fn record(&self, record: HistoryRecord) {
        if let Some(store) = &self.inline_store {
            let wake = is_inbound_rider_wake_dm(&record);
            let result = store.insert(&record);
            note_insert(&self.counters, &result);
            if wake
                && matches!(
                    result,
                    Ok(InsertOutcome::Inserted | InsertOutcome::Replaced)
                )
            {
                notify_rider_dm_wake(&self.rider_dm_wake);
            }
            return;
        }
        match self.tx.try_send(WriteCommand::BestEffort(record)) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) | Err(mpsc::TrySendError::Disconnected(_)) => {
                self.counters.dropped_full.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Enqueue a record and wait until its SQLite transaction has committed.
    ///
    /// Unlike [`Self::record`], this never sheds silently: a full or closed
    /// writer queue is returned to the caller so an application-level ACK
    /// cannot get ahead of durable history.
    pub async fn record_committed(&self, record: HistoryRecord) -> HistoryResult<InsertOutcome> {
        if let Some(store) = &self.inline_store {
            let wake = is_inbound_rider_wake_dm(&record);
            let result = store.insert(&record);
            note_insert(&self.counters, &result);
            if wake
                && matches!(
                    result,
                    Ok(InsertOutcome::Inserted | InsertOutcome::Replaced)
                )
            {
                notify_rider_dm_wake(&self.rider_dm_wake);
            }
            return result;
        }
        let (reply, receipt) = tokio::sync::oneshot::channel();
        match self.tx.try_send(WriteCommand::Commit { record, reply }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => return Err(HistoryError::WriterBackpressured),
            Err(mpsc::TrySendError::Disconnected(_)) => return Err(HistoryError::WriterClosed),
        }
        match receipt.await {
            Ok(result) => result,
            Err(_) => Err(HistoryError::WriterClosed),
        }
    }

    /// Enqueue a locally-sent DM row with its send under `request_id`
    /// (#2454). Sheds on a full queue like [`Self::record`].
    pub(crate) fn record_outbound_dm(
        &self,
        record: HistoryRecord,
        request_id: [u8; 16],
        write: OutboundDmWrite,
    ) {
        if let Some(store) = &self.inline_store {
            let result = store.insert_outbound_dm(&record, request_id, write);
            note_outbound_dm(&self.counters, &result);
            return;
        }
        self.enqueue(WriteCommand::OutboundDm {
            record,
            request_id,
            write,
            reply: None,
        });
    }

    /// [`Self::record_outbound_dm`], waiting until the row has committed
    /// (#2454). A full or closed queue is an error, as in
    /// [`Self::record_committed`].
    pub(crate) async fn record_outbound_dm_committed(
        &self,
        record: HistoryRecord,
        request_id: [u8; 16],
        write: OutboundDmWrite,
    ) -> HistoryResult<OutboundDmInsert> {
        if let Some(store) = &self.inline_store {
            let result = store.insert_outbound_dm(&record, request_id, write);
            note_outbound_dm(&self.counters, &result);
            return result;
        }
        let (reply, receipt) = tokio::sync::oneshot::channel();
        let command = WriteCommand::OutboundDm {
            record,
            request_id,
            write,
            reply: Some(reply),
        };
        match self.tx.try_send(command) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => return Err(HistoryError::WriterBackpressured),
            Err(mpsc::TrySendError::Disconnected(_)) => return Err(HistoryError::WriterClosed),
        }
        receipt.await.unwrap_or(Err(HistoryError::WriterClosed))
    }

    /// Enqueue a delivery-state change for the DM rows sent under
    /// `request_id`, or only for row `only` (#2454). Queue order keeps it
    /// after the row it updates.
    pub(crate) fn mirror_dm_delivery(
        &self,
        request_id: [u8; 16],
        only: Option<[u8; 32]>,
        state: DmDeliveryState,
    ) {
        if let Some(store) = &self.inline_store {
            apply_dm_delivery(store, &self.counters, request_id, only, state);
            return;
        }
        self.enqueue(WriteCommand::DmDelivery {
            request_id,
            only,
            state,
        });
    }

    /// Enqueue the removal of the locally-sent DM row `msg_id` (#2454).
    pub(crate) fn remove_outbound_dm(&self, msg_id: [u8; 32]) {
        if let Some(store) = &self.inline_store {
            apply_remove_outbound_dm(store, &self.counters, msg_id);
            return;
        }
        self.enqueue(WriteCommand::RemoveOutboundDm(msg_id));
    }

    fn enqueue(&self, command: WriteCommand) {
        if self.tx.try_send(command).is_err() {
            self.counters.dropped_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Shared counters.
    #[must_use]
    pub fn counters(&self) -> Arc<HistoryCounters> {
        Arc::clone(&self.counters)
    }

    /// Whether shutdown left this writer running past the drain grace.
    ///
    /// The thread is still in custody and still holds the store. A caller
    /// that sees `true` must not report a finished shutdown.
    #[must_use]
    pub fn shutdown_incomplete(&self) -> bool {
        self.shutdown_incomplete.load(Ordering::SeqCst)
    }

    pub(super) fn mark_shutdown_incomplete(&self) {
        self.shutdown_incomplete.store(true, Ordering::SeqCst);
    }
}

/// The writer thread plus its shutdown control.
pub struct Writer {
    handle: WriterHandle,
    thread: Option<std::thread::JoinHandle<()>>,
    shutdown_tx: mpsc::Sender<()>,
    /// Set when the writer thread returns, including after a panic.
    finished: Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer").finish_non_exhaustive()
    }
}

impl Writer {
    /// Spawn the writer thread over `store`.
    ///
    /// Part of the low-level offline API (issue #1317), with [`Store`]: a
    /// writer spawned here does not apply the recording policy (ADR 0116
    /// §2). A running agent or daemon records through
    /// [`super::HistoryHandle`], which does.
    #[must_use]
    pub fn spawn(store: Arc<Store>) -> Self {
        if crate::w3h_inline::shim_active() {
            return Self::spawn_inline(store);
        }
        let (tx, rx) = mpsc::sync_channel::<WriteCommand>(WRITER_QUEUE_CAPACITY);
        let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>();
        let counters = Arc::new(HistoryCounters::default());
        let thread_counters = Arc::clone(&counters);
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_finished = Arc::clone(&finished);
        let shutdown_incomplete = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let rider_dm_wake = Arc::new(std::sync::OnceLock::new());
        let thread_rider_dm_wake = Arc::clone(&rider_dm_wake);
        let thread = std::thread::Builder::new()
            .name("x0x-history-writer".into())
            .spawn(move || {
                let _done = WriterFinished(thread_finished);
                writer_loop(
                    &store,
                    &rx,
                    &shutdown_rx,
                    &thread_counters,
                    &thread_rider_dm_wake,
                );
            })
            .ok();
        if thread.is_none() {
            // Thread spawn failure: every record will count as dropped via
            // the disconnected channel; loud but non-fatal (ADR-0023 §5).
            tracing::error!("[history] failed to spawn writer thread — history disabled");
        }
        Self {
            handle: WriterHandle {
                tx,
                counters,
                shutdown_incomplete,
                inline_store: None,
                rider_dm_wake,
            },
            thread,
            shutdown_tx,
            finished,
        }
    }

    /// Insert on the caller. No OS thread and no batch window (#1245).
    #[must_use]
    pub(crate) fn spawn_inline(store: Arc<Store>) -> Self {
        let (tx, _rx) = mpsc::sync_channel::<WriteCommand>(1);
        let (shutdown_tx, _shutdown_rx) = mpsc::channel::<()>();
        Self {
            handle: WriterHandle {
                tx,
                counters: Arc::new(HistoryCounters::default()),
                shutdown_incomplete: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                inline_store: Some(store),
                rider_dm_wake: Arc::new(std::sync::OnceLock::new()),
            },
            thread: None,
            shutdown_tx,
            finished: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    /// Producer handle.
    #[must_use]
    pub fn handle(&self) -> WriterHandle {
        self.handle.clone()
    }

    /// Drain-then-stop. Bounded by `SHUTDOWN_DRAIN_GRACE` from this call;
    /// queued records beyond the grace are abandoned and counted — never
    /// `abort()`.
    ///
    /// The join uses that same grace. A thread blocked in SQLite past that
    /// grace is left running: the `JoinHandle` stays owned and the in-flight
    /// write is not cancelled. This call still returns. `false` means the
    /// writer is incomplete and [`WriterHandle::shutdown_incomplete`] is set,
    /// so the caller must not report a finished shutdown.
    #[must_use]
    pub fn shutdown(self) -> bool {
        self.shutdown_until(std::time::Instant::now() + SHUTDOWN_DRAIN_GRACE)
    }

    /// [`Self::shutdown`] against a deadline chosen by the caller.
    ///
    /// `HistoryService::shutdown` captures the deadline when it submits the
    /// blocking job, so time spent queued on the pool counts. A worker that
    /// starts after `deadline` retains the thread and returns without waiting
    /// another grace.
    #[must_use]
    pub(super) fn shutdown_until(mut self, deadline: std::time::Instant) -> bool {
        // Signal the loop; it drains what it can within the grace window.
        let _ = self.shutdown_tx.send(());
        if self.thread.is_none() {
            return true;
        }
        // Leave the thread in `self` until join or retain. A panic or a
        // dropped queued job then hits `Drop`, which retains without waiting.
        loop {
            if self.finished.load(Ordering::SeqCst) {
                if let Some(thread) = self.thread.take() {
                    let _ = thread.join();
                }
                return true;
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                self.handle.mark_shutdown_incomplete();
                if let Some(thread) = self.thread.take() {
                    retain_unfinished_writer(thread);
                }
                return false;
            }
            std::thread::sleep((deadline - now).min(Duration::from_millis(20)));
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // A queued `spawn_blocking` shutdown can be dropped by later pool
        // cleanup before it runs. Retain the thread here and do not join it:
        // joining would wait out whatever is still inside SQLite.
        let Some(thread) = self.thread.take() else {
            return;
        };
        let _ = self.shutdown_tx.send(());
        self.handle.mark_shutdown_incomplete();
        if thread.is_finished() {
            let _ = thread.join();
        } else {
            retain_unfinished_writer(thread);
        }
    }
}

/// Marks the writer thread finished on every return path, including panic.
struct WriterFinished(Arc<std::sync::atomic::AtomicBool>);

impl Drop for WriterFinished {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn unfinished_writers() -> &'static std::sync::Mutex<Vec<std::thread::JoinHandle<()>>> {
    static WRITERS: std::sync::Mutex<Vec<std::thread::JoinHandle<()>>> =
        std::sync::Mutex::new(Vec::new());
    &WRITERS
}

/// Keep a writer that did not exit within the drain grace. Finished handles
/// already in the registry are joined here. The stuck thread is not detached
/// and its write is not aborted.
fn retain_unfinished_writer(thread: std::thread::JoinHandle<()>) {
    let finished = {
        let mut guard = unfinished_writers()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pending = std::mem::take(&mut *guard);
        let (finished, mut pending): (Vec<_>, Vec<_>) = pending
            .into_iter()
            .partition(std::thread::JoinHandle::is_finished);
        pending.push(thread);
        *guard = pending;
        finished
    };
    for thread in finished {
        let _ = thread.join();
    }
}

/// Join writer threads that have finished since a bounded shutdown retained
/// them. Returns how many are still running.
#[cfg(test)]
pub fn reap_finished_writer_threads() -> usize {
    let mut guard = unfinished_writers()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let pending = std::mem::take(&mut *guard);
    let (finished, pending): (Vec<_>, Vec<_>) = pending
        .into_iter()
        .partition(std::thread::JoinHandle::is_finished);
    *guard = pending;
    let running = guard.len();
    drop(guard);
    for thread in finished {
        let _ = thread.join();
    }
    running
}

fn writer_loop(
    store: &Store,
    rx: &mpsc::Receiver<WriteCommand>,
    shutdown_rx: &mpsc::Receiver<()>,
    counters: &HistoryCounters,
    rider_dm_wake: &std::sync::OnceLock<tokio::sync::broadcast::Sender<()>>,
) {
    let mut batch: Vec<HistoryRecord> = Vec::with_capacity(BATCH_MAX);
    loop {
        let shutting_down = shutdown_rx.try_recv().is_ok();

        // Fill a batch: block briefly for the first record, then drain
        // whatever is immediately available up to BATCH_MAX.
        match rx.recv_timeout(BATCH_WINDOW) {
            Ok(command) => {
                process_command(store, command, &mut batch, counters, rider_dm_wake);
                let mut commands_processed = 1;
                while commands_processed < BATCH_MAX {
                    match rx.try_recv() {
                        Ok(command) => {
                            process_command(store, command, &mut batch, counters, rider_dm_wake);
                            commands_processed += 1;
                        }
                        Err(_) => break,
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                flush(store, &mut batch, counters, rider_dm_wake);
                return;
            }
        }

        flush(store, &mut batch, counters, rider_dm_wake);

        if shutting_down {
            drain_at_shutdown(store, rx, counters, rider_dm_wake);
            return;
        }
    }
}

fn drain_at_shutdown(
    store: &Store,
    rx: &mpsc::Receiver<WriteCommand>,
    counters: &HistoryCounters,
    rider_dm_wake: &std::sync::OnceLock<tokio::sync::broadcast::Sender<()>>,
) {
    let deadline = std::time::Instant::now() + SHUTDOWN_DRAIN_GRACE;
    let mut batch: Vec<HistoryRecord> = Vec::with_capacity(BATCH_MAX);
    loop {
        if std::time::Instant::now() >= deadline {
            // Count what we are abandoning, then stop.
            let mut abandoned = 0u64;
            while let Ok(command) = rx.try_recv() {
                abandon_command(command);
                abandoned += 1;
            }
            if abandoned > 0 {
                counters
                    .abandoned_at_shutdown
                    .fetch_add(abandoned, Ordering::Relaxed);
                tracing::warn!(
                    abandoned,
                    "[history] shutdown drain grace expired; records abandoned"
                );
            }
            return;
        }
        match rx.try_recv() {
            Ok(command) => {
                process_command(store, command, &mut batch, counters, rider_dm_wake);
            }
            Err(_) => {
                flush(store, &mut batch, counters, rider_dm_wake);
                return;
            }
        }
    }
}

fn note_insert(counters: &HistoryCounters, result: &HistoryResult<InsertOutcome>) {
    match result {
        Ok(InsertOutcome::Inserted | InsertOutcome::Replaced) => {
            counters.written_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(InsertOutcome::Duplicate | InsertOutcome::StaleRejected) => {
            counters.dedup_hits.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            counters.write_errors.fetch_add(1, Ordering::Relaxed);
            tracing::error!(%error, "[history] write failed");
        }
    }
}

fn process_command(
    store: &Store,
    command: WriteCommand,
    batch: &mut Vec<HistoryRecord>,
    counters: &HistoryCounters,
    rider_dm_wake: &std::sync::OnceLock<tokio::sync::broadcast::Sender<()>>,
) {
    match command {
        WriteCommand::BestEffort(record) => {
            batch.push(record);
            if batch.len() >= BATCH_MAX {
                flush(store, batch, counters, rider_dm_wake);
            }
        }
        WriteCommand::Commit { record, reply } => {
            // Preserve producer order: everything queued before this receipt
            // is committed before the receipt-bearing record.
            flush(store, batch, counters, rider_dm_wake);
            let wake = is_inbound_rider_wake_dm(&record);
            let result = store.insert(&record);
            note_insert(counters, &result);
            if wake
                && matches!(
                    result,
                    Ok(InsertOutcome::Inserted | InsertOutcome::Replaced)
                )
            {
                notify_rider_dm_wake(rider_dm_wake);
            }
            let _ = reply.send(result);
        }
        WriteCommand::OutboundDm {
            record,
            request_id,
            write,
            reply,
        } => {
            flush(store, batch, counters, rider_dm_wake);
            let result = store.insert_outbound_dm(&record, request_id, write);
            note_outbound_dm(counters, &result);
            if let Some(reply) = reply {
                let _ = reply.send(result);
            }
        }
        WriteCommand::DmDelivery {
            request_id,
            only,
            state,
        } => {
            flush(store, batch, counters, rider_dm_wake);
            apply_dm_delivery(store, counters, request_id, only, state);
        }
        WriteCommand::RemoveOutboundDm(msg_id) => {
            flush(store, batch, counters, rider_dm_wake);
            apply_remove_outbound_dm(store, counters, msg_id);
        }
    }
}

fn note_outbound_dm(counters: &HistoryCounters, result: &HistoryResult<OutboundDmInsert>) {
    match result {
        Ok(OutboundDmInsert::Created) => {
            counters.written_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(OutboundDmInsert::Existing | OutboundDmInsert::Conflict) => {
            counters.dedup_hits.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            counters.write_errors.fetch_add(1, Ordering::Relaxed);
            tracing::error!(%error, "[history] outbound DM write failed");
        }
    }
}

fn apply_dm_delivery(
    store: &Store,
    counters: &HistoryCounters,
    request_id: [u8; 16],
    only: Option<[u8; 32]>,
    state: DmDeliveryState,
) {
    if let Err(error) = store.advance_dm_delivery(request_id, only, state) {
        counters.write_errors.fetch_add(1, Ordering::Relaxed);
        tracing::error!(%error, "[history] delivery-state update failed");
    }
}

fn apply_remove_outbound_dm(store: &Store, counters: &HistoryCounters, msg_id: [u8; 32]) {
    if let Err(error) = store.remove_outbound_dm(msg_id) {
        counters.write_errors.fetch_add(1, Ordering::Relaxed);
        tracing::error!(%error, "[history] outbound DM row removal failed");
    }
}

fn abandon_command(command: WriteCommand) {
    match command {
        WriteCommand::Commit { reply, .. } => {
            let _ = reply.send(Err(HistoryError::WriterClosed));
        }
        WriteCommand::OutboundDm {
            reply: Some(reply), ..
        } => {
            let _ = reply.send(Err(HistoryError::WriterClosed));
        }
        _ => {}
    }
}

fn flush(
    store: &Store,
    batch: &mut Vec<HistoryRecord>,
    counters: &HistoryCounters,
    rider_dm_wake: &std::sync::OnceLock<tokio::sync::broadcast::Sender<()>>,
) {
    if batch.is_empty() {
        return;
    }
    let has_rider_dm = batch.iter().any(is_inbound_rider_wake_dm);
    match store.insert_batch(batch) {
        Ok((written, dups)) => {
            counters.written_total.fetch_add(written, Ordering::Relaxed);
            counters.dedup_hits.fetch_add(dups, Ordering::Relaxed);
            if has_rider_dm && written > 0 {
                notify_rider_dm_wake(rider_dm_wake);
            }
        }
        Err(e) => {
            counters
                .write_errors
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
            tracing::error!(error = %e, lost = batch.len(), "[history] batch write failed");
        }
    }
    batch.clear();
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::{reap_finished_writer_threads, Writer, SHUTDOWN_DRAIN_GRACE};
    use crate::history::record::{Direction, HistoryRecord, Provenance};
    use crate::history::store::{
        arm_query_lock_park, prepare_query_lock_park, HistoryQuery, InsertOutcome, QueryLockHold,
        Store,
    };
    use crate::history::Scope;

    struct Release(Arc<QueryLockHold>);

    impl Drop for Release {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    fn waiting_record() -> HistoryRecord {
        HistoryRecord {
            msg_id: [9u8; 32],
            scope: Scope::Topic("x0x.test.1288.writer-wait".to_string()),
            author_agent: None,
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: 1,
            seen_at_ms: 1,
            direction: Direction::Inbound,
            content_type: "text/plain".to_string(),
            payload: b"writer-wait".to_vec(),
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: Provenance::LocalSend,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        }
    }

    #[test]
    fn w3h_inline_writer_commits_on_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let writer = Writer::spawn_inline(Arc::clone(&store));
        assert!(writer.thread.is_none());
        let outcome = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(writer.handle().record_committed(waiting_record()))
            .unwrap();
        assert!(matches!(outcome, InsertOutcome::Inserted));
        assert_eq!(
            writer
                .handle()
                .counters()
                .written_total
                .load(Ordering::Relaxed),
            1
        );
    }

    /// A query holds the connection mutex and the writer is blocked in
    /// `insert`. `Writer::shutdown` returns within the drain grace, and the
    /// admitted write commits after the query releases the lock.
    #[test]
    fn issue1288_writer_shutdown_bounded_while_query_holds_lock() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let hold = arm_query_lock_park(&store);
        let release = Release(Arc::clone(&hold));
        let query_store = Arc::clone(&store);
        let query = std::thread::spawn(move || {
            prepare_query_lock_park();
            let _ = query_store.query(&HistoryQuery {
                limit: 1,
                ..HistoryQuery::default()
            });
        });
        let park_deadline = Instant::now() + Duration::from_secs(2);
        while hold.parked() < 1 {
            assert!(
                Instant::now() < park_deadline,
                "the query did not park inside the connection lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let writer = Writer::spawn(Arc::clone(&store));
        let probe = writer.handle();
        let counters = writer.handle().counters();
        let entered = hold.writer_entered();
        writer.handle().record(waiting_record());
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while hold.writer_entered() <= entered {
            assert!(
                Instant::now() < wait_deadline,
                "the writer did not reach the connection lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let written = counters.written_total.load(Ordering::Relaxed);

        let (done_tx, done_rx) = mpsc::channel();
        let started = Instant::now();
        let shutdown = std::thread::spawn(move || {
            let completed = writer.shutdown();
            let _ = done_tx.send((started.elapsed(), completed));
        });
        let outcome = done_rx.recv_timeout(SHUTDOWN_DRAIN_GRACE + Duration::from_secs(3));
        if outcome.is_err() {
            drop(release);
            let _ = query.join();
            let _ = shutdown.join();
            panic!("writer shutdown did not return while the query held the connection");
        }
        let (elapsed, completed) = outcome.unwrap();
        assert!(
            !completed,
            "a writer still blocked in SQLite must not report a completed shutdown"
        );
        assert!(
            probe.shutdown_incomplete(),
            "the unfinished writer must stay visible to the caller"
        );
        assert!(
            elapsed + Duration::from_secs(1) >= SHUTDOWN_DRAIN_GRACE,
            "shutdown returned before the join bound ({elapsed:?})"
        );
        assert!(
            elapsed < SHUTDOWN_DRAIN_GRACE + Duration::from_secs(2),
            "shutdown exceeded the drain grace ({elapsed:?})"
        );
        assert_eq!(
            counters.written_total.load(Ordering::Relaxed),
            written,
            "the admitted write must still be waiting"
        );
        assert!(!hold.is_released());

        drop(release);
        let cleanup = Instant::now() + Duration::from_secs(2);
        while !query.is_finished() || reap_finished_writer_threads() > 0 {
            assert!(
                Instant::now() < cleanup,
                "the writer did not finish after the query released the lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            counters.written_total.load(Ordering::Relaxed) > written,
            "the admitted write must commit after the lock is released"
        );
        let _ = query.join();
        let _ = shutdown.join();
    }

    /// A worker that starts after the shutdown deadline retains the thread
    /// and returns. It does not open a second grace while the read is held.
    #[test]
    fn issue1288_writer_shutdown_past_deadline_retains_without_another_grace() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let hold = arm_query_lock_park(&store);
        let release = Release(Arc::clone(&hold));
        let query_store = Arc::clone(&store);
        let query = std::thread::spawn(move || {
            prepare_query_lock_park();
            let _ = query_store.query(&HistoryQuery {
                limit: 1,
                ..HistoryQuery::default()
            });
        });
        let park_deadline = Instant::now() + Duration::from_secs(2);
        while hold.parked() < 1 {
            assert!(
                Instant::now() < park_deadline,
                "the query did not park inside the connection lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let writer = Writer::spawn(Arc::clone(&store));
        let probe = writer.handle();
        let counters = writer.handle().counters();
        let entered = hold.writer_entered();
        writer.handle().record(waiting_record());
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while hold.writer_entered() <= entered {
            assert!(
                Instant::now() < wait_deadline,
                "the writer did not reach the connection lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let written = counters.written_total.load(Ordering::Relaxed);

        let started = Instant::now();
        let completed = writer.shutdown_until(Instant::now());
        let elapsed = started.elapsed();
        assert!(
            !completed,
            "a writer still blocked after the deadline must not report completion"
        );
        assert!(
            probe.shutdown_incomplete(),
            "the unfinished writer must stay visible to the caller"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "a missed deadline must not wait another grace ({elapsed:?})"
        );
        assert_eq!(
            counters.written_total.load(Ordering::Relaxed),
            written,
            "the admitted write must still be waiting"
        );
        assert!(!hold.is_released());
        assert!(
            reap_finished_writer_threads() >= 1,
            "the writer thread must still be in custody"
        );

        drop(release);
        let cleanup = Instant::now() + Duration::from_secs(2);
        while !query.is_finished() || reap_finished_writer_threads() > 0 {
            assert!(
                Instant::now() < cleanup,
                "the writer did not finish after the query released the lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            counters.written_total.load(Ordering::Relaxed) > written,
            "the admitted write must commit after the lock is released"
        );
        let _ = query.join();
    }

    struct PoolGate(Option<mpsc::Sender<()>>);

    impl Drop for PoolGate {
        fn drop(&mut self) {
            if let Some(gate) = self.0.take() {
                let _ = gate.send(());
            }
        }
    }

    /// One blocking thread is stuck, and a read still holds the store past
    /// the drain grace. Shutdown returns an incomplete result inside that
    /// grace. Freeing the pool afterwards must not wait another grace.
    #[test]
    fn issue1288_saturated_blocking_pool_returns_incomplete_writer_shutdown() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let service = crate::history::HistoryService::start(
                &crate::history::HistoryConfig {
                    enabled: true,
                    db_path: Some(dir.path().join("history.db")),
                    ..crate::history::HistoryConfig::default()
                },
                dir.path(),
            )
            .unwrap();
            let handle = service.handle();
            let hold = arm_query_lock_park(handle.store());
            let release = Release(Arc::clone(&hold));
            let query_store = Arc::clone(handle.store());
            let query = std::thread::spawn(move || {
                prepare_query_lock_park();
                let _ = query_store.query(&HistoryQuery {
                    limit: 1,
                    ..HistoryQuery::default()
                });
            });
            let park_deadline = Instant::now() + Duration::from_secs(2);
            while hold.parked() < 1 {
                assert!(
                    Instant::now() < park_deadline,
                    "the read did not park inside the connection lock"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let (started_tx, started_rx) = mpsc::channel();
            let (gate_tx, gate_rx) = mpsc::channel();
            let pool_gate = PoolGate(Some(gate_tx));
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                let _ = gate_rx.recv();
            });
            started_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("the blocking worker did not start");

            let counters = handle.counters();
            let entered = hold.writer_entered();
            handle.record(waiting_record());
            let wait_deadline = Instant::now() + Duration::from_secs(2);
            while hold.writer_entered() <= entered {
                assert!(
                    Instant::now() < wait_deadline,
                    "the writer did not reach the connection lock"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let written = counters.written_total.load(Ordering::Relaxed);

            let started = Instant::now();
            let outcome = tokio::time::timeout(
                SHUTDOWN_DRAIN_GRACE + Duration::from_secs(3),
                service.shutdown(),
            )
            .await;
            let elapsed = started.elapsed();
            assert!(
                outcome.is_ok(),
                "shutdown waited for a blocking worker ({elapsed:?})"
            );
            assert!(
                elapsed + Duration::from_secs(1) >= SHUTDOWN_DRAIN_GRACE,
                "shutdown returned before the grace that covers queueing ({elapsed:?})"
            );
            assert!(
                elapsed < SHUTDOWN_DRAIN_GRACE + Duration::from_secs(2),
                "shutdown exceeded the grace that covers queueing ({elapsed:?})"
            );
            assert!(
                handle.writer_shutdown_incomplete(),
                "a queued writer shutdown must be an incomplete result"
            );
            assert!(
                hold.parked() >= 1 && !hold.is_released(),
                "the read must still be held past the budget"
            );
            assert!(
                !blocker.is_finished(),
                "the blocking pool must stay saturated past the budget"
            );
            assert_eq!(
                counters.written_total.load(Ordering::Relaxed),
                written,
                "the admitted write must still be waiting"
            );

            // The queued shutdown runs once the pool frees. The read still
            // holds the writer in SQLite, so a second grace would be visible.
            let running_before = reap_finished_writer_threads();
            let cleanup_started = Instant::now();
            drop(pool_gate);
            let cleanup_deadline = Instant::now() + Duration::from_secs(2);
            while reap_finished_writer_threads() <= running_before {
                assert!(
                    Instant::now() < cleanup_deadline,
                    "pool cleanup waited another grace after the budget ({:?})",
                    cleanup_started.elapsed()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                hold.parked() >= 1 && !hold.is_released(),
                "the read must stay held while the queued shutdown is cleaned up"
            );

            drop(release);
            let finished = Instant::now() + Duration::from_secs(2);
            while !query.is_finished()
                || !blocker.is_finished()
                || reap_finished_writer_threads() > 0
                || counters.written_total.load(Ordering::Relaxed) <= written
            {
                assert!(
                    Instant::now() < finished,
                    "the admitted write did not finish after the read released the lock"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let _ = query.join();
            drop(blocker);
        });
    }

    /// `Agent::try_shutdown` must not report success while a history write
    /// is still held. A second call, after the service has been taken, must
    /// fail the same way. No sockets and no daemon.
    #[tokio::test]
    async fn issue1288_try_shutdown_errors_while_history_write_is_held() {
        let dir = tempfile::tempdir().unwrap();
        let agent = crate::Agent::builder()
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key_path(dir.path().join("agent.key"))
            .with_contact_store_path(dir.path().join("contacts.json"))
            .with_history(crate::history::HistoryConfig {
                enabled: true,
                db_path: Some(dir.path().join("history.db")),
                ..crate::history::HistoryConfig::default()
            })
            .build()
            .await
            .unwrap();
        let history = agent.history().expect("history handle").clone();
        let hold = arm_query_lock_park(history.store());
        let release = Release(Arc::clone(&hold));
        let query_store = Arc::clone(history.store());
        let query = std::thread::spawn(move || {
            prepare_query_lock_park();
            let _ = query_store.query(&HistoryQuery {
                limit: 1,
                ..HistoryQuery::default()
            });
        });
        let park_deadline = Instant::now() + Duration::from_secs(2);
        while hold.parked() < 1 {
            assert!(
                Instant::now() < park_deadline,
                "the read did not park inside the connection lock"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let counters = history.counters();
        let entered = hold.writer_entered();
        history.record(waiting_record());
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while hold.writer_entered() <= entered {
            assert!(
                Instant::now() < wait_deadline,
                "the writer did not reach the connection lock"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let written = counters.written_total.load(Ordering::Relaxed);

        let started = Instant::now();
        let first = tokio::time::timeout(
            SHUTDOWN_DRAIN_GRACE + Duration::from_secs(3),
            agent.try_shutdown(),
        )
        .await;
        let elapsed = started.elapsed();
        let first = first.expect("try_shutdown did not return while the write was held");
        let message = first
            .as_ref()
            .err()
            .map(|error| format!("{error:#}"))
            .unwrap_or_default();
        assert!(
            first.is_err(),
            "an unfinished history writer must not be a successful shutdown: {first:?}"
        );
        assert!(
            message.contains("history writer"),
            "the incomplete writer must be the shutdown error, got {message}"
        );
        assert!(
            elapsed + Duration::from_secs(1) >= SHUTDOWN_DRAIN_GRACE,
            "shutdown returned before the writer grace ({elapsed:?})"
        );
        assert!(
            elapsed < SHUTDOWN_DRAIN_GRACE + Duration::from_secs(2),
            "shutdown exceeded the writer grace ({elapsed:?})"
        );
        assert!(
            history.writer_shutdown_incomplete(),
            "the unfinished writer must stay visible after shutdown returns"
        );
        assert_eq!(
            counters.written_total.load(Ordering::Relaxed),
            written,
            "the admitted write must still be waiting"
        );
        assert!(
            hold.parked() >= 1 && !hold.is_released(),
            "the read must still be held"
        );

        let again_at = Instant::now();
        let again = agent.try_shutdown().await;
        let again_message = again
            .as_ref()
            .err()
            .map(|error| format!("{error:#}"))
            .unwrap_or_default();
        assert!(
            again.is_err(),
            "a repeated shutdown must not report success while the write is held: {again:?}"
        );
        assert!(
            again_message.contains("history writer"),
            "the repeated shutdown must still name the writer, got {again_message}"
        );
        assert!(
            again_at.elapsed() < Duration::from_secs(2),
            "a repeated shutdown waited another grace ({:?})",
            again_at.elapsed()
        );

        drop(release);
        let cleanup = Instant::now() + Duration::from_secs(2);
        while !query.is_finished()
            || reap_finished_writer_threads() > 0
            || counters.written_total.load(Ordering::Relaxed) <= written
        {
            assert!(
                Instant::now() < cleanup,
                "the admitted write did not finish after the read released the lock"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = query.join();
    }

    #[tokio::test]
    async fn inbound_rider_dm_wakes_only_after_commit_and_ignores_duplicates_and_outbound() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(&dir.path().join("history.db")).unwrap());
        let writer = Writer::spawn(Arc::clone(&store));
        let handle = writer.handle();
        let (wake_tx, mut wake_rx) = tokio::sync::broadcast::channel(16);
        handle.set_rider_dm_wake_tx(wake_tx);
        assert!(handle.has_rider_dm_wake_tx());

        let rider_payload = |body: &str| {
            serde_json::to_vec(&serde_json::json!({
                "version": crate::dm::RIDER_DM_ENVELOPE_VERSION,
                "content_type": crate::dm::RIDER_DM_CONTENT_TYPE,
                "target_sub_agent_id": "aa".repeat(32),
                "body": body,
                "rider_provenance": { "sub_agent_id": "bb".repeat(32) }
            }))
            .unwrap()
        };

        let make_dm = |direction: Direction, payload: Vec<u8>| HistoryRecord {
            msg_id: HistoryRecord::compute_msg_id(None, &payload),
            scope: Scope::Dm("cc".repeat(32)),
            author_agent: Some("cc".repeat(32)),
            author_machine: None,
            author_pubkey: None,
            sent_at_ms: 100,
            seen_at_ms: 100,
            direction,
            content_type: "application/octet-stream".to_string(),
            payload,
            signed_artifact: None,
            signature: None,
            sig_context: None,
            provenance: Provenance::VerifiedEnvelope,
            replace_key: None,
            thread_root: None,
            thread_parent: None,
            ingress_sender_agent: None,
            logical_request_id: None,
        };

        // 1. Outbound rider DM and plain inbound DM do not fire wakes.
        let outbound = make_dm(Direction::Outbound, rider_payload("hello outbound"));
        assert!(matches!(
            handle.record_committed(outbound).await.unwrap(),
            InsertOutcome::Inserted
        ));
        let plain = make_dm(Direction::Inbound, b"ordinary dm".to_vec());
        assert!(matches!(
            handle.record_committed(plain).await.unwrap(),
            InsertOutcome::Inserted
        ));
        assert!(
            wake_rx.try_recv().is_err(),
            "outbound and plain DMs must not trigger rider_dm_wake"
        );

        // 2. Inbound RiderDmEnvelope via record_committed wakes only after commit.
        let inbound_committed = make_dm(Direction::Inbound, rider_payload("hello rider"));
        let committed_id = inbound_committed.msg_id;
        assert!(matches!(
            handle
                .record_committed(inbound_committed.clone())
                .await
                .unwrap(),
            InsertOutcome::Inserted
        ));
        assert!(
            wake_rx.try_recv().is_ok(),
            "committed inbound RiderDmEnvelope must signal wake"
        );
        let rows = store
            .query(&HistoryQuery {
                scope: Some(Scope::Dm("cc".repeat(32))),
                ..HistoryQuery::default()
            })
            .unwrap();
        assert!(rows.iter().any(|r| r.record.msg_id == committed_id));

        // 3. Duplicate record_committed must not re-wake.
        assert!(matches!(
            handle.record_committed(inbound_committed).await.unwrap(),
            InsertOutcome::Duplicate
        ));
        assert!(
            wake_rx.try_recv().is_err(),
            "duplicate inbound RiderDmEnvelope must not wake again"
        );

        // 4. Inbound RiderDmEnvelope via best-effort batch flush wakes after commit.
        let inbound_batched = make_dm(Direction::Inbound, rider_payload("hello rider batched"));
        let batched_id = inbound_batched.msg_id;
        handle.record(inbound_batched);
        tokio::time::timeout(Duration::from_secs(2), wake_rx.recv())
            .await
            .expect("batched inbound RiderDmEnvelope must wake")
            .expect("wake channel open");
        let rows = store
            .query(&HistoryQuery {
                scope: Some(Scope::Dm("cc".repeat(32))),
                ..HistoryQuery::default()
            })
            .unwrap();
        assert!(
            rows.iter().any(|r| r.record.msg_id == batched_id),
            "row must be committed in Store when wake arrives"
        );

        assert!(writer.shutdown());
    }
}
