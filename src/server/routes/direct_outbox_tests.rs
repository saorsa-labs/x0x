#![cfg(test)]
//! #1109 slice S1 unit tests for the durable direct-send outbox worker.
//! Inert: local files and a scripted transport, no network (the
//! real-receiver test drives the in-process durable inbox pipeline).

use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const NOW: u64 = 1_800_000_000_000;

fn at(wall_ms: u64, mono_ms: u64) -> DirectSendNow {
    DirectSendNow { wall_ms, mono_ms }
}

fn agent(byte: u8) -> AgentId {
    AgentId([byte; 32])
}

fn request_id_for(logical_id: &str, recipient: AgentId) -> [u8; 16] {
    crate::dm::DmLogicalId::parse(logical_id)
        .expect("valid logical id")
        .request_id(agent(1), recipient)
}

fn obligation(logical_id: &str, recipient: AgentId, deliver_until_ms: u64) -> DirectSendObligation {
    DirectSendObligation {
        recipient: hex::encode(recipient.as_bytes()),
        logical_id: logical_id.to_string(),
        request_id: hex::encode(request_id_for(logical_id, recipient)),
        payload: b"hello".to_vec(),
        deliver_until_ms,
        first_seen_ms: NOW,
        retry_count: 0,
        next_retry_at_ms: 0,
        last_error: None,
        options: DirectSendOptions::default(),
    }
}

fn no_record() -> LedgerReceipt {
    LedgerReceipt {
        status: DmReceiptStatus::Unknown,
        digest: None,
        machine: None,
    }
}

/// The machine every test attempt to a peer is pinned to (#2007).
fn peer_machine() -> MachineId {
    MachineId([0xa2; 32])
}

/// A ledger that names the machine an attempt was pinned to, as the DM
/// receipt ledger does after a durable send gave up (#2007).
fn pinned(_: &[u8; 16]) -> LedgerReceipt {
    LedgerReceipt {
        status: DmReceiptStatus::Pending,
        digest: None,
        machine: Some(peer_machine()),
    }
}

fn unknown(_: &[u8; 16]) -> LedgerReceipt {
    no_record()
}

fn digest_of(bytes: &[u8]) -> [u8; 32] {
    blake3::hash(bytes).into()
}

/// A transport that returns scripted results (then `Ok`) and counts calls.
#[derive(Default)]
struct ScriptedTransport {
    results: std::sync::Mutex<VecDeque<Result<(), DmError>>>,
    calls: AtomicUsize,
    blocked: AtomicBool,
    offline: AtomicBool,
    machine_agents: std::sync::Mutex<HashMap<MachineId, Vec<AgentId>>>,
    sent_requests: std::sync::Mutex<Vec<[u8; 16]>>,
    always_fail_request: std::sync::Mutex<Option<[u8; 16]>>,
    configs: std::sync::Mutex<Vec<(DmSendConfig, Duration)>>,
    approval_accepted: AtomicBool,
}

impl ScriptedTransport {
    fn with(results: Vec<Result<(), DmError>>) -> Self {
        Self {
            results: std::sync::Mutex::new(results.into()),
            ..Self::default()
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn sent_requests(&self) -> Vec<[u8; 16]> {
        self.sent_requests
            .lock()
            .expect("sent_requests lock")
            .clone()
    }
}

impl DirectSendTransport for ScriptedTransport {
    fn approval_accepted(&self, _request_id: &[u8; 16]) -> bool {
        self.approval_accepted.load(Ordering::SeqCst)
    }

    fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        let blocked = self.blocked.load(Ordering::SeqCst);
        Box::pin(async move { blocked })
    }

    fn likely_offline(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        let offline = self.offline.load(Ordering::SeqCst);
        Box::pin(async move { offline })
    }

    fn agents_on_machine(
        &self,
        machine: MachineId,
        held: &HashSet<AgentId>,
        limit: usize,
    ) -> TransportFuture<'_, Vec<AgentId>> {
        let agents = self
            .machine_agents
            .lock()
            .expect("machine_agents lock")
            .get(&machine)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|agent| held.contains(agent))
            .take(limit)
            .collect();
        Box::pin(async move { agents })
    }

    fn send(
        &self,
        _recipient: AgentId,
        _payload: Vec<u8>,
        config: DmSendConfig,
        budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(id) = config.logical_request_id {
            self.sent_requests
                .lock()
                .expect("sent_requests lock")
                .push(id);
        }
        self.configs
            .lock()
            .expect("configs lock")
            .push((config.clone(), budget));
        let always_fail = *self
            .always_fail_request
            .lock()
            .expect("always_fail_request lock");
        let next = if always_fail.is_some() && config.logical_request_id == always_fail {
            Err(timeout())
        } else {
            self.results
                .lock()
                .expect("results lock")
                .pop_front()
                .unwrap_or(Ok(()))
        };
        Box::pin(async move { next })
    }
}

fn outbox_in(dir: &tempfile::TempDir) -> DirectSendOutbox {
    DirectSendOutbox::new(dir.path().join(DIRECT_SEND_OUTBOX_FILE))
}

async fn status(
    outbox: &DirectSendOutbox,
    recipient: AgentId,
    rid: &[u8; 16],
) -> DirectSendReceipt {
    outbox.receipt(&recipient, rid, no_record()).await
}

/// WHY: a late ACK of an earlier attempt for the same bytes already proves
/// delivery, so the worker must clear the obligation without a resend.
#[tokio::test]
async fn issue1109_late_ack_settles_delivered_with_zero_sends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-1", peer);
    assert_eq!(
        outbox
            .enqueue(obligation("order-1", peer, NOW + 60_000), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    let transport = ScriptedTransport::default();
    let late = |id: &[u8; 16]| LedgerReceipt {
        status: if *id == rid {
            DmReceiptStatus::DeliveredLate
        } else {
            DmReceiptStatus::Unknown
        },
        digest: Some(digest_of(b"hello")),
        machine: None,
    };
    outbox.step(at(NOW, 0), &late, &transport).await;
    assert_eq!(transport.calls(), 0, "a late ACK must not cause a resend");
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");
}

/// WHY: a receipt for other bytes under the same logical id proves nothing
/// about these bytes: the worker must not settle them as delivered.
#[tokio::test]
async fn issue1109_receipt_for_other_bytes_does_not_settle() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    outbox
        .enqueue(obligation("order-1b", peer, NOW + 60_000), no_record())
        .await;
    let transport = ScriptedTransport::with(vec![Err(DmError::IdempotencyConflict(
        "bound to other bytes".to_string(),
    ))]);
    let other = |_: &[u8; 16]| LedgerReceipt {
        status: DmReceiptStatus::Delivered,
        digest: Some(digest_of(b"other bytes")),
        machine: None,
    };
    outbox.step(at(NOW, 0), &other, &transport).await;
    assert_eq!(transport.calls(), 1, "the bytes are sent, not settled");
    let rid = request_id_for("order-1b", peer);
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some("idempotency_conflict"));
}

/// WHY: queuing other bytes under a key whose earlier bytes were delivered
/// must be refused, not stored and later reported delivered.
#[tokio::test]
async fn issue1109_enqueue_refuses_other_bytes_than_a_delivered_receipt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let delivered_a = LedgerReceipt {
        status: DmReceiptStatus::Delivered,
        digest: Some(digest_of(b"payload A")),
        machine: None,
    };
    let mut b = obligation("order-1c", peer, NOW + 60_000);
    b.payload = b"payload B".to_vec();
    assert_eq!(
        outbox.enqueue(b, delivered_a).await,
        EnqueueOutcome::Conflict
    );
    assert!(outbox.snapshot().await.is_empty());

    // The worker's own delivery record binds the bytes the same way.
    let mut a = obligation("order-1c", peer, NOW + 60_000);
    a.payload = b"payload A".to_vec();
    assert_eq!(
        outbox.enqueue(a.clone(), no_record()).await,
        EnqueueOutcome::Queued
    );
    outbox
        .step(at(NOW, 0), &unknown, &ScriptedTransport::default())
        .await;
    let mut b = a.clone();
    b.payload = b"payload B".to_vec();
    assert_eq!(
        outbox.enqueue(b, no_record()).await,
        EnqueueOutcome::Conflict
    );
    // The same bytes again are accepted (the recipient re-ACKs them).
    assert_eq!(outbox.enqueue(a, no_record()).await, EnqueueOutcome::Queued);
}

/// WHY: a cold recipient (no v2 advert yet) must be held and retried, not
/// refused, and delivered exactly once when it becomes reachable.
#[tokio::test]
async fn issue1109_cold_recipient_is_held_then_delivered_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-2", peer);
    outbox
        .enqueue(obligation("order-2", peer, NOW + 60_000), no_record())
        .await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");
    let transport = ScriptedTransport::with(vec![Err(DmError::AckSemanticsUnavailable(
        "no v2 advert".to_string(),
    ))]);

    outbox.step(at(NOW, 100), &unknown, &transport).await;
    assert_eq!(transport.calls(), 1);
    let held = outbox.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].retry_count, 1);
    let next_due = held[0].next_retry_at_ms;
    assert!(
        (100 + 1_600..=100 + 2_400).contains(&next_due),
        "{next_due}"
    );
    assert_eq!(
        held[0].last_error.as_deref(),
        Some("recipient_ack_semantics_unavailable")
    );
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");

    // Not due yet: no send.
    outbox
        .step(at(NOW + 1_000, 1_100), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 1);

    outbox
        .step(at(NOW + next_due, next_due), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 2);
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");
    outbox
        .step(at(NOW + 10_000, 10_100), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        2,
        "a delivered obligation is never sent again"
    );

    let configs = transport.configs.lock().expect("configs lock");
    for (config, budget) in configs.iter() {
        assert!(config.require_durable_app_ack);
        assert_eq!(config.logical_request_id, Some(rid));
        assert!(*budget <= DIRECT_SEND_ATTEMPT_BUDGET);
    }
}

/// WHY: #2378 one worker attempt sets both `timeout_per_attempt` and the
/// outer worker budget to 15 s (up from 10 s), giving a ~3 s publish and
/// ACK wait 15 s total before the worker deadline fires.
#[test]
fn issue2378_worker_attempt_budget_is_15s() {
    assert_eq!(DIRECT_SEND_ATTEMPT_BUDGET, Duration::from_secs(15));
}

/// WHY: a deadline that has passed ends the obligation as `expired`
/// without one more send.
#[tokio::test]
async fn issue1109_past_deadline_drops_as_expired_without_a_send() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-3", peer);
    outbox
        .enqueue(obligation("order-3", peer, NOW + 500), no_record())
        .await;
    let transport = ScriptedTransport::default();
    outbox.step(at(NOW + 500, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 0);
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");
}

/// WHY: the deadline makes an obligation due even when its next retry is
/// later, so `queued` never outlives the deadline by a retry interval.
#[tokio::test]
async fn issue1109_deadline_is_due_before_a_later_retry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    outbox
        .enqueue(obligation("order-3b", peer, NOW + 1_000), no_record())
        .await;
    let transport = ScriptedTransport::with(vec![Err(DmError::PeerLikelyOffline {
        phi: 9.0,
        last_seen_ms_ago: None,
    })]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    // The next retry is at mono 2_000; the deadline comes first.
    outbox
        .step(at(NOW + 1_000, 1_000), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 1);
    assert!(outbox.snapshot().await.is_empty());
}

/// WHY: the time left caps the attempt budget, so no attempt runs past
/// the caller's deadline.
#[tokio::test]
async fn issue1109_attempt_budget_never_exceeds_the_time_left() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    outbox
        .enqueue(obligation("order-3c", agent(2), NOW + 3_000), no_record())
        .await;
    let transport = ScriptedTransport::default();
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    let configs = transport.configs.lock().expect("configs lock");
    assert_eq!(configs.len(), 1);
    assert_eq!(configs[0].1, Duration::from_millis(3_000));
    assert_eq!(
        configs[0].0.timeout_per_attempt,
        Duration::from_millis(3_000)
    );
    assert_eq!(configs[0].0.max_retries, 0);
}

/// WHY: an error a retry cannot repair ends the obligation as `failed`
/// with the route's error code, instead of retrying until the deadline.
#[tokio::test]
async fn issue1109_terminal_error_drops_as_failed_with_its_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-4", peer);
    outbox
        .enqueue(obligation("order-4", peer, NOW + 60_000), no_record())
        .await;
    let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
        reason: "blocked".to_string(),
    })]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 1);
    assert!(outbox.snapshot().await.is_empty());
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some("recipient_rejected"));
}

/// WHY: a contact blocked after accept must not get the message: the
/// worker checks before each attempt and ends the obligation as failed.
#[tokio::test]
async fn issue1109_blocked_recipient_fails_before_an_attempt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-4b", peer);
    outbox
        .enqueue(obligation("order-4b", peer, NOW + 60_000), no_record())
        .await;
    let transport = ScriptedTransport::default();
    transport.blocked.store(true, Ordering::SeqCst);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 0, "a blocked contact is never sent to");
    assert!(outbox.snapshot().await.is_empty());
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some(RECIPIENT_BLOCKED));
}

/// WHY: blocking a contact removes all of its queued sends at once, and
/// leaves other recipients' sends alone.
#[tokio::test]
async fn issue1109_drop_recipient_removes_only_that_contacts_sends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (blocked, other) = (agent(2), agent(3));
    for id in ["b-1", "b-2"] {
        outbox
            .enqueue(obligation(id, blocked, NOW + 60_000), no_record())
            .await;
    }
    outbox
        .enqueue(obligation("o-1", other, NOW + 60_000), no_record())
        .await;
    assert_eq!(outbox.drop_recipient(&blocked, RECIPIENT_BLOCKED).await, 2);
    let held = outbox.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].recipient, hex::encode(other.as_bytes()));
    let receipt = status(&outbox, blocked, &request_id_for("b-1", blocked)).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some(RECIPIENT_BLOCKED));
}

/// WHY: a cancel removes the held send and its receipt reads `cancelled`;
/// a second cancel finds nothing.
#[tokio::test]
async fn issue1109_cancel_removes_the_held_send() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-c", peer);
    outbox
        .enqueue(obligation("order-c", peer, NOW + 60_000), no_record())
        .await;
    assert_eq!(outbox.cancel(&peer, &rid).await, CancelOutcome::Cancelled);
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "cancelled");
    assert_eq!(outbox.cancel(&peer, &rid).await, CancelOutcome::NotHeld);
    let transport = ScriptedTransport::default();
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 0);
}

/// WHY: a retryable error keeps the obligation and walks the 2, 5, 15,
/// 45, 120, 300, 900, 1800 s schedule with ±20% jitter (the last repeats).
#[tokio::test]
async fn issue1109_retryable_error_keeps_and_reschedules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    outbox
        .enqueue(obligation("order-5", peer, NOW + 20_000_000), no_record())
        .await;
    let timeouts = (0..11)
        .map(|_| {
            Err(DmError::Timeout {
                retries: 0,
                elapsed: Duration::from_secs(1),
                reason: crate::dm::TimeoutReason::AckTimeout,
                stages: None,
            })
        })
        .collect();
    let transport = ScriptedTransport::with(timeouts);
    let mut mono = 0;
    for base_ms in [
        2_000u64, 5_000, 15_000, 45_000, 120_000, 300_000, 900_000, 1_800_000, 1_800_000, 1_800_000,
    ] {
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        let held = outbox.snapshot().await;
        assert_eq!(held.len(), 1, "a retryable error keeps the obligation");
        assert_eq!(held[0].last_error.as_deref(), Some("timeout"));
        let delta = held[0].next_retry_at_ms - mono;
        let min = base_ms * 80 / 100;
        let max = base_ms * 120 / 100;
        assert!(
            (min..=max).contains(&delta),
            "delay {delta} outside [{min}, {max}] for base {base_ms}"
        );
        mono = held[0].next_retry_at_ms;
    }
    assert_eq!(transport.calls(), 10);
}

/// WHY: a backward wall-clock step must not stall retries: the schedule
/// runs on the monotonic clock, the wall clock only decides the deadline.
#[tokio::test]
async fn issue1109_backward_wall_clock_step_does_not_stall_retries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    outbox
        .enqueue(obligation("order-5b", agent(2), NOW + 60_000), no_record())
        .await;
    let transport = ScriptedTransport::with(vec![Err(DmError::PeerLikelyOffline {
        phi: 9.0,
        last_seen_ms_ago: None,
    })]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    let next_due = outbox.snapshot().await[0].next_retry_at_ms;
    // The wall clock jumps back an hour; the monotonic clock moves to the retry.
    outbox
        .step(at(NOW - 3_600_000, next_due), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 2, "the retry ran on schedule");
    assert!(outbox.snapshot().await.is_empty());
}

/// WHY: an accepted obligation must survive a daemon restart, read
/// `queued` after the sidecar is loaded, and be spread within the restart
/// window (the old schedule belongs to the previous process's clock).
#[tokio::test]
async fn issue1109_obligations_survive_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid = request_id_for("order-6", peer);
    let written = obligation("order-6", peer, NOW + 60_000);
    {
        let before = outbox_in(&dir);
        assert_eq!(
            before.enqueue(written.clone(), no_record()).await,
            EnqueueOutcome::Queued
        );
        let transport = ScriptedTransport::with(vec![Err(DmError::PeerLikelyOffline {
            phi: 9.0,
            last_seen_ms_ago: None,
        })]);
        before.step(at(NOW, 50_000), &unknown, &transport).await;
    }
    let after = outbox_in(&dir);
    assert!(after.snapshot().await.is_empty());
    after.load(NOW).await.expect("sidecar loads");
    let held = after.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].payload, written.payload);
    assert!(held[0].next_retry_at_ms <= DIRECT_SEND_RESTART_SPREAD_MS);
    assert_eq!(status(&after, peer, &rid).await.status, "queued");
    let transport = ScriptedTransport::default();
    after
        .step(at(NOW + 1, held[0].next_retry_at_ms), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 1);
}

/// WHY: the sidecar holds payloads unsealed, so it must be owner-only.
#[cfg(unix)]
#[tokio::test]
async fn issue1109_sidecar_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    outbox
        .enqueue(obligation("order-6b", agent(2), NOW + 60_000), no_record())
        .await;
    let mode = std::fs::metadata(dir.path().join(DIRECT_SEND_OUTBOX_FILE))
        .expect("sidecar written")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// WHY: a repeat of a held send stores nothing new, and the same key with
/// other bytes is a conflict, not a second obligation.
#[tokio::test]
async fn issue1109_enqueue_is_idempotent_and_refuses_other_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let first = obligation("order-7", peer, NOW + 60_000);
    assert_eq!(
        outbox.enqueue(first.clone(), no_record()).await,
        EnqueueOutcome::Queued
    );
    let mut repeat = first.clone();
    repeat.deliver_until_ms = NOW + 90_000;
    assert_eq!(
        outbox.enqueue(repeat, no_record()).await,
        EnqueueOutcome::AlreadyQueued {
            deliver_until_ms: NOW + 60_000
        }
    );
    let mut other = first;
    other.payload = b"other".to_vec();
    assert_eq!(
        outbox.enqueue(other, no_record()).await,
        EnqueueOutcome::Conflict
    );
    assert_eq!(outbox.snapshot().await.len(), 1);
}

/// WHY: a full recipient is refused, so an accepted obligation is never
/// evicted by a newer one.
#[tokio::test]
async fn issue1109_full_recipient_is_refused_not_evicted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    for i in 0..DIRECT_SEND_OUTBOX_CAPS.per_partition {
        let queued = outbox
            .enqueue(
                obligation(&format!("cap-{i}"), peer, NOW + 60_000),
                no_record(),
            )
            .await;
        assert_eq!(queued, EnqueueOutcome::Queued);
    }
    assert_eq!(
        outbox
            .enqueue(obligation("cap-over", peer, NOW + 60_000), no_record())
            .await,
        EnqueueOutcome::Full
    );
    assert_eq!(
        outbox.snapshot().await.len(),
        DIRECT_SEND_OUTBOX_CAPS.per_partition
    );
}

/// WHY: the terminal ledger's order queue must stay bounded even when one
/// id is rewritten many times (greptile's finding on #1901).
#[test]
fn issue1109_terminal_ledger_order_queue_stays_bounded() {
    let mut ledger = TerminalLedger::default();
    let now = NOW;
    for _ in 0..(RECEIPT_LEDGER_CAP * 2) {
        ledger.record([1; 16], DirectSendTerminal::Expired, [0; 32], now);
    }
    for i in 0..(RECEIPT_LEDGER_CAP + 10) {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        ledger.record(id, DirectSendTerminal::Delivered, [0; 32], now);
    }
    assert!(ledger.order.len() <= RECEIPT_LEDGER_CAP);
    assert!(ledger.entries.len() <= RECEIPT_LEDGER_CAP);
}

/// A transport that hands each attempt to the real durable receiver path
/// and loses the first ACK (the attempt reports a timeout).
struct ReceiverTransport {
    receiver: tokio::sync::Mutex<crate::dm_inbox::tests::DurableReceiverFixture>,
    calls: AtomicUsize,
}

impl DirectSendTransport for ReceiverTransport {
    fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn send(
        &self,
        _recipient: AgentId,
        payload: Vec<u8>,
        config: DmSendConfig,
        budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        Box::pin(async move {
            let attempt = self.calls.fetch_add(1, Ordering::SeqCst);
            let Some(request_id) = config.logical_request_id else {
                return Err(DmError::PublishFailed("no logical id".to_string()));
            };
            let acked = self
                .receiver
                .lock()
                .await
                .deliver(request_id, &payload)
                .await;
            if attempt == 0 || !acked {
                // The receiver committed and ACKed, but the ACK was lost.
                return Err(DmError::Timeout {
                    retries: 0,
                    elapsed: budget,
                    reason: crate::dm::TimeoutReason::AckTimeout,
                    stages: None,
                });
            }
            Ok(())
        })
    }
}

/// WHY: the retry after a lost ACK must reach the real durable receiver
/// as the same logical request: it is re-ACKed and dispatched only once.
#[tokio::test]
async fn issue1109_retry_after_a_lost_ack_is_delivered_once_at_a_real_receiver() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-8", peer);
    outbox
        .enqueue(obligation("order-8", peer, NOW + 60_000), no_record())
        .await;
    let transport = ReceiverTransport {
        receiver: tokio::sync::Mutex::new(
            crate::dm_inbox::tests::DurableReceiverFixture::new().await,
        ),
        calls: AtomicUsize::new(0),
    };
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");
    let next_due = outbox.snapshot().await[0].next_retry_at_ms;
    outbox
        .step(at(NOW + next_due, next_due), &unknown, &transport)
        .await;
    assert_eq!(transport.calls.load(Ordering::SeqCst), 2);
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");
    let dispatched = transport.receiver.lock().await.drain_dispatched();
    assert_eq!(
        dispatched,
        vec![b"hello".to_vec()],
        "dispatched exactly once"
    );
}

/// A transport whose single attempt waits at a gate, so a test can act
/// while the attempt is in flight.
struct GatedTransport {
    started: tokio::sync::Notify,
    release: tokio::sync::Notify,
    result: std::sync::Mutex<Option<Result<(), DmError>>>,
    calls: AtomicUsize,
}

impl GatedTransport {
    fn new(result: Result<(), DmError>) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            result: std::sync::Mutex::new(Some(result)),
            calls: AtomicUsize::new(0),
        })
    }
}

impl DirectSendTransport for GatedTransport {
    fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn send(
        &self,
        _recipient: AgentId,
        _payload: Vec<u8>,
        _config: DmSendConfig,
        _budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.started.notify_one();
            self.release.notified().await;
            self.result
                .lock()
                .expect("result lock")
                .take()
                .unwrap_or(Ok(()))
        })
    }
}

fn spawn_step(
    outbox: &std::sync::Arc<DirectSendOutbox>,
    transport: &std::sync::Arc<GatedTransport>,
    now: DirectSendNow,
) -> tokio::task::JoinHandle<()> {
    let outbox = std::sync::Arc::clone(outbox);
    let transport = std::sync::Arc::clone(transport);
    tokio::spawn(async move { outbox.step(now, &unknown, transport.as_ref()).await })
}

/// WHY: a cancel cannot recall an attempt in flight, so it must say so
/// (409) rather than answer `cancelled`; other bytes under the same key
/// are refused while the attempt runs, and its outcome is then recorded
/// against the bytes it sent.
#[tokio::test]
async fn issue1109_cancel_and_requeue_during_an_attempt_are_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    let rid = request_id_for("order-f", peer);
    let a = obligation("order-f", peer, NOW + 60_000);
    outbox.enqueue(a.clone(), no_record()).await;
    let transport = GatedTransport::new(Ok(()));
    let step = spawn_step(&outbox, &transport, at(NOW, 0));
    transport.started.notified().await;

    assert_eq!(outbox.cancel(&peer, &rid).await, CancelOutcome::InFlight);
    let mut b = a.clone();
    b.payload = b"payload B".to_vec();
    assert_eq!(
        outbox.enqueue(b.clone(), no_record()).await,
        EnqueueOutcome::InFlight
    );

    transport.release.notify_one();
    step.await.expect("step task");
    assert!(outbox.snapshot().await.is_empty());
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "delivered");
    assert_eq!(receipt.payload_digest, Some(digest_of(b"hello")));
    // A was delivered under this key: B can never be.
    assert_eq!(
        outbox.enqueue(b, no_record()).await,
        EnqueueOutcome::Conflict
    );
}

/// WHY: blocking a contact during an attempt records that attempt's
/// outcome and never sends again; other bytes cannot then be queued under
/// the same key, so the old attempt never reports them delivered.
#[tokio::test]
async fn issue1109_block_during_an_attempt_records_it_and_never_resends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    let rid = request_id_for("order-g", peer);
    let a = obligation("order-g", peer, NOW + 60_000);
    outbox.enqueue(a.clone(), no_record()).await;
    let transport = GatedTransport::new(Err(DmError::Timeout {
        retries: 0,
        elapsed: Duration::from_secs(1),
        reason: crate::dm::TimeoutReason::AckTimeout,
        stages: None,
    }));
    let step = spawn_step(&outbox, &transport, at(NOW, 0));
    transport.started.notified().await;

    assert_eq!(outbox.drop_recipient(&peer, RECIPIENT_BLOCKED).await, 1);
    assert_eq!(
        outbox.snapshot().await.len(),
        1,
        "held until the attempt ends"
    );

    transport.release.notify_one();
    step.await.expect("step task");
    assert!(outbox.snapshot().await.is_empty());
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some(RECIPIENT_BLOCKED));
    outbox
        .step(at(NOW + 5_000, 5_000), &unknown, transport.as_ref())
        .await;
    assert_eq!(
        transport.calls.load(Ordering::SeqCst),
        1,
        "never sent again"
    );

    // A was attempted with an unknown outcome: other bytes are refused.
    let mut b = a;
    b.payload = b"payload B".to_vec();
    assert_eq!(
        outbox.enqueue(b, no_record()).await,
        EnqueueOutcome::Conflict
    );
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.payload_digest, Some(digest_of(b"hello")));
}

/// WHY: #1109 S2 a receipt must answer the same after a restart: every
/// terminal status, its error code and its payload digest come back from
/// the owner-only outcomes sidecar.
#[cfg(unix)]
#[tokio::test]
async fn issue1109_outcomes_survive_restart_with_their_digest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let wall = now_unix_ms();
    let ids = [
        "out-delivered",
        "out-expired",
        "out-failed",
        "out-cancelled",
    ];
    {
        let before = outbox_in(&dir);
        for id in ids {
            let until = if id == "out-expired" {
                wall + 1
            } else {
                wall + 60_000
            };
            before
                .enqueue(obligation(id, peer, until), no_record())
                .await;
        }
        let cancel_rid = request_id_for("out-cancelled", peer);
        assert_eq!(
            before.cancel(&peer, &cancel_rid).await,
            CancelOutcome::Cancelled
        );
        // One pass: "out-expired" is past its deadline, "out-failed" is
        // rejected, "out-delivered" is delivered.
        let failed_rid = request_id_for("out-failed", peer);
        let transport = FailOne(failed_rid);
        before.step(at(wall + 10, 0), &unknown, &transport).await;
        assert!(before.snapshot().await.is_empty());
    }
    let mode = {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(dir.path().join(DIRECT_SEND_OUTBOX_FILE))
            .expect("outbox db written")
            .permissions()
            .mode()
    };
    assert_eq!(mode & 0o777, 0o600);
    assert!(
        !dir.path().join(DIRECT_SEND_OUTCOMES_FILE).exists(),
        "no legacy outcomes json is created"
    );
    let after = outbox_in(&dir);
    after.load(wall).await.expect("sidecars load");
    let expect = [
        ("out-delivered", "delivered", None),
        ("out-expired", "expired", None),
        ("out-failed", "failed", Some("recipient_rejected")),
        ("out-cancelled", "cancelled", None),
    ];
    for (id, want, error) in expect {
        let receipt = status(&after, peer, &request_id_for(id, peer)).await;
        assert_eq!(receipt.status, want, "{id}");
        assert_eq!(receipt.error.as_deref(), error, "{id}");
        assert_eq!(receipt.payload_digest, Some(digest_of(b"hello")), "{id}");
    }
}

/// A transport that rejects one request id and delivers the rest.
struct FailOne([u8; 16]);

impl DirectSendTransport for FailOne {
    fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn send(
        &self,
        _recipient: AgentId,
        _payload: Vec<u8>,
        config: DmSendConfig,
        _budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        let fail = config.logical_request_id == Some(self.0);
        Box::pin(async move {
            if fail {
                Err(DmError::RecipientRejected {
                    reason: "no".to_string(),
                })
            } else {
                Ok(())
            }
        })
    }
}

/// WHY: #1109 S2 after a restart the ACK waiter and tombstone are gone; a
/// late ACK from the recipient must still settle the held obligation, so
/// the worker does not send it again.
#[tokio::test]
async fn issue1109_late_ack_after_restart_settles_with_zero_sends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid = request_id_for("order-r", peer);
    {
        let before = outbox_in(&dir);
        before
            .enqueue(obligation("order-r", peer, NOW + 60_000), no_record())
            .await;
        // One attempt whose ACK is lost; then the daemon restarts.
        before
            .step(
                at(NOW, 0),
                &pinned,
                &ScriptedTransport::with(vec![Err(timeout())]),
            )
            .await;
    }
    let after = outbox_in(&dir);
    after.load(NOW).await.expect("sidecar loads");
    assert!(after.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert!(after.snapshot().await.is_empty());
    let transport = ScriptedTransport::default();
    after.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 0);
    let receipt = status(&after, peer, &rid).await;
    assert_eq!(receipt.status, "delivered");
    assert_eq!(receipt.payload_digest, Some(digest_of(b"hello")));
}

/// WHY: #1109 S2 only the recipient's ACK proves delivery: a late ACK
/// from another agent (or for another request) changes nothing.
#[tokio::test]
async fn issue1109_late_ack_from_another_agent_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-s", peer);
    outbox
        .enqueue(obligation("order-s", peer, NOW + 60_000), no_record())
        .await;
    assert!(
        !outbox
            .settle_late_ack(&rid, &agent(9), &peer_machine())
            .await
    );
    assert!(
        !outbox
            .settle_late_ack(&[0x77; 16], &peer, &peer_machine())
            .await
    );
    assert_eq!(outbox.snapshot().await.len(), 1);
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");
}

/// WHY: #1109 S2 a durable-capable advert from a recipient makes its held
/// sends due now instead of at the next retry time, and only its own.
#[tokio::test]
async fn issue1109_advert_nudge_makes_only_that_recipients_sends_due() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (cold, other) = (agent(2), agent(3));
    outbox
        .enqueue(obligation("nudge-a", cold, NOW + 600_000), no_record())
        .await;
    outbox
        .enqueue(obligation("nudge-b", other, NOW + 600_000), no_record())
        .await;
    let unavailable = || Err(DmError::AckSemanticsUnavailable("no v2 advert".to_string()));
    let transport = ScriptedTransport::with(vec![unavailable(), unavailable()]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 2);
    let other_hex = hex::encode(other.as_bytes());
    let other_due_before = outbox
        .snapshot()
        .await
        .into_iter()
        .find(|o| o.recipient == other_hex)
        .expect("other held")
        .next_retry_at_ms;
    assert!((1_600..=2_400).contains(&other_due_before));

    assert!(outbox.nudge_recipient(&cold, at(NOW + 100, 100)).await);
    assert!(!outbox.nudge_recipient(&agent(9), at(NOW + 100, 100)).await);
    outbox.step(at(NOW + 100, 100), &unknown, &transport).await;
    assert_eq!(
        transport.calls(),
        3,
        "only the nudged recipient was sent to"
    );
    let held = outbox.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].recipient, other_hex);
    assert_eq!(
        held[0].next_retry_at_ms, other_due_before,
        "the other schedule is unchanged"
    );
}

/// WHY: #1109 S2 a bad outcomes sidecar must not stop the daemon: it is
/// moved aside, the outcomes start empty and the outbox keeps working.
#[tokio::test]
async fn issue1109_corrupt_outcomes_sidecar_is_moved_aside() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(DIRECT_SEND_OUTCOMES_FILE);
    std::fs::write(&path, b"{not json").expect("write garbage");
    let outbox = outbox_in(&dir);
    let error = outbox
        .load(42)
        .await
        .expect_err("a corrupt sidecar is reported");
    assert!(error.contains("moved aside"), "{error}");
    assert!(!path.exists());
    assert!(store::aside_corrupt_path(&path, 42).exists());
    assert_eq!(
        outbox
            .enqueue(
                obligation("after-corrupt", agent(2), NOW + 60_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );
}

fn timeout() -> DmError {
    DmError::Timeout {
        retries: 0,
        elapsed: Duration::from_secs(1),
        reason: crate::dm::TimeoutReason::AckTimeout,
        stages: None,
    }
}

/// One attempt whose ACK is lost (a retryable timeout).
async fn attempt_once(outbox: &DirectSendOutbox, wall: u64, mono: u64) {
    let transport = ScriptedTransport::with(vec![Err(timeout())]);
    outbox.step(at(wall, mono), &pinned, &transport).await;
    assert_eq!(transport.calls(), 1, "one attempt was made");
}

/// WHY: #1109 S2 review — the outcome is written before the obligation is
/// removed; if a crash comes between, the reload removes the obligation
/// and the recorded outcome wins.
#[tokio::test]
async fn issue1109_outcome_written_before_removal_wins_on_reload() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid = request_id_for("crash-1", peer);
    {
        let before = outbox_in(&dir);
        before
            .enqueue(obligation("crash-1", peer, NOW + 60_000), no_record())
            .await;
        before
            .record_outcomes_only(vec![(
                rid,
                DirectSendTerminal::Expired,
                digest_of(b"hello"),
            )])
            .await
            .expect("outcome written");
        // Crash: the obligation was not removed.
        assert_eq!(before.snapshot().await.len(), 1);
    }
    let after = outbox_in(&dir);
    after.load(NOW).await.expect("sidecars load");
    assert!(after.snapshot().await.is_empty(), "the outcome wins");
    assert_eq!(status(&after, peer, &rid).await.status, "expired");
    let transport = ScriptedTransport::default();
    after.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 0);
}

/// WHY: #1109 S2 review — when the outcome cannot be written, nothing ends:
/// the send stays held, a cancel answers not-durable, and no attempt is
/// made until the attempt record can be written.
#[tokio::test]
async fn issue1109_failed_outcome_write_keeps_the_send_held() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("nowrite-1", peer);
    outbox
        .enqueue(obligation("nowrite-1", peer, NOW + 60_000), no_record())
        .await;
    outbox
        .set_read_only_for_test(true)
        .await
        .expect("set read-only");
    assert!(matches!(
        outbox.cancel(&peer, &rid).await,
        CancelOutcome::NotDurable(_)
    ));
    assert_eq!(outbox.snapshot().await.len(), 1, "still held");
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");
    let transport = ScriptedTransport::default();
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(
        transport.calls(),
        0,
        "no send without a durable attempt record"
    );
    outbox
        .set_read_only_for_test(false)
        .await
        .expect("restore writable");
    outbox.step(at(NOW, 1), &unknown, &transport).await;
    assert_eq!(transport.calls(), 1);
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");
}

/// WHY: #1109 S2 review — a late ACK for the only bytes ever attempted,
/// arriving after the send expired, is recorded truthfully.
#[tokio::test]
async fn issue1109_late_ack_after_expiry_reads_delivered_late() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("late-exp", peer);
    outbox
        .enqueue(obligation("late-exp", peer, NOW + 1_000), no_record())
        .await;
    attempt_once(&outbox, NOW, 0).await;
    outbox
        .step(
            at(NOW + 1_000, 1_000),
            &unknown,
            &ScriptedTransport::default(),
        )
        .await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");
    assert!(outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "delivered_late");
    assert_eq!(receipt.payload_digest, Some(digest_of(b"hello")));
}

/// WHY: #1109 S2 review — a late ACK for the only bytes ever attempted,
/// arriving after a cancel, is recorded truthfully.
#[tokio::test]
async fn issue1109_late_ack_after_cancel_reads_delivered_late() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("late-cancel", peer);
    outbox
        .enqueue(obligation("late-cancel", peer, NOW + 60_000), no_record())
        .await;
    attempt_once(&outbox, NOW, 0).await;
    assert_eq!(outbox.cancel(&peer, &rid).await, CancelOutcome::Cancelled);
    assert!(
        !outbox
            .settle_late_ack(&rid, &agent(9), &peer_machine())
            .await,
        "another agent"
    );
    assert!(outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered_late");
}

/// WHY: #1109 S2 review — once bytes were attempted under a key, other
/// bytes cannot be queued under it (their delivery is unknowable), and a
/// held send whose bytes were never attempted is not settled by a late
/// ACK.
#[tokio::test]
async fn issue1109_late_ack_never_settles_bytes_that_were_not_attempted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("requeue", peer);
    let a = obligation("requeue", peer, NOW + 60_000);
    outbox.enqueue(a.clone(), no_record()).await;
    attempt_once(&outbox, NOW, 0).await;
    assert_eq!(outbox.cancel(&peer, &rid).await, CancelOutcome::Cancelled);
    let mut b = a;
    b.payload = b"payload B".to_vec();
    assert_eq!(
        outbox.enqueue(b.clone(), no_record()).await,
        EnqueueOutcome::Conflict
    );

    // B held under a key whose only attempt was other bytes (A).
    let other_dir = tempfile::tempdir().expect("tempdir");
    let other = outbox_in(&other_dir);
    assert_eq!(other.enqueue(b, no_record()).await, EnqueueOutcome::Queued);
    other
        .note_attempts(vec![(
            rid,
            hex::encode(peer.as_bytes()),
            digest_of(b"hello"),
            peer_machine(),
        )])
        .await
        .expect("noted");
    assert!(!other.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(other.snapshot().await.len(), 1, "B is still held");
    let receipt = status(&other, peer, &rid).await;
    assert_eq!(receipt.status, "queued");
    assert_eq!(receipt.payload_digest, Some(digest_of(b"payload B")));
}

/// WHY: #1109 S2 review — with two digests attempted under one key, a late
/// ACK cannot say which bytes it proves, so it changes nothing.
#[tokio::test]
async fn issue1109_two_attempted_digests_make_a_late_ack_change_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("two-digests", peer);
    outbox
        .enqueue(obligation("two-digests", peer, NOW + 60_000), no_record())
        .await;
    outbox
        .note_attempts(vec![(
            rid,
            hex::encode(peer.as_bytes()),
            digest_of(b"other"),
            peer_machine(),
        )])
        .await
        .expect("noted");
    attempt_once(&outbox, NOW, 0).await;
    assert!(!outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(outbox.snapshot().await.len(), 1);
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");
}

/// WHY: #1109 S2 review — wake-ups arriving faster than the tick must not
/// starve the scheduled passes: due sends are still attempted and a
/// past-deadline send still expires.
#[tokio::test(start_paused = true)]
async fn issue1109_wake_up_flood_does_not_starve_the_scheduled_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    let rid = request_id_for("flood", peer);
    outbox
        .enqueue(obligation("flood", peer, NOW + 6_000), no_record())
        .await;
    let transport = std::sync::Arc::new(ScriptedTransport::with(vec![
        Err(timeout()),
        Err(timeout()),
        Err(timeout()),
    ]));
    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(64);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            let clock = move || {
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                at(NOW + elapsed, elapsed)
            };
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };
    // A wake-up every 300 ms for 9 s, for a recipient with nothing held.
    for _ in 0..30 {
        wake_tx
            .send(DirectSendWake::Advert(agent(9)))
            .await
            .expect("worker alive");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(transport.calls() >= 2, "retries ran on schedule");
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");
    let _ = stop_tx.send(());
    worker.await.expect("worker ends");
}

/// WHY: #1983 review MINOR 1 — a flood of adverts from a recipient that
/// HAS held sends must not resend on every advert: one nudge per
/// recipient per [`DIRECT_SEND_NUDGE_MIN_MS`].
#[tokio::test(start_paused = true)]
async fn issue1109_advert_flood_for_a_held_recipient_is_rate_limited() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    outbox
        .enqueue(obligation("advert-flood", peer, NOW + 600_000), no_record())
        .await;
    // Every attempt times out, so the send stays held throughout.
    let transport = std::sync::Arc::new(ScriptedTransport::with(
        (0..200).map(|_| Err(timeout())).collect(),
    ));
    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(256);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            let clock = move || {
                let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                at(NOW + elapsed, elapsed)
            };
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };
    // 100 adverts from the held recipient over 10 s (one every 100 ms).
    for _ in 0..100 {
        wake_tx
            .send(DirectSendWake::Advert(peer))
            .await
            .expect("worker alive");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = stop_tx.send(());
    worker.await.expect("worker ends");
    // Without the limit every advert would resend (about 100). With it, at
    // most one nudge per 2 s plus the scheduled passes: well under 20.
    let calls = transport.calls();
    assert!(calls >= 2, "the held send was still tried: {calls}");
    assert!(calls <= 12, "advert flood resent too often: {calls}");
    assert_eq!(outbox.snapshot().await.len(), 1, "still held");
}

/// WHY: #1983 review MINOR 1 — the nudge limit is per recipient: a nudge
/// of one recipient does not hold back another's.
#[tokio::test]
async fn issue1109_nudge_limit_is_per_recipient() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (a, b) = (agent(2), agent(3));
    for (id, peer) in [("lim-a", a), ("lim-b", b)] {
        outbox
            .enqueue(obligation(id, peer, NOW + 600_000), no_record())
            .await;
    }
    assert!(outbox.nudge_recipient(&a, at(NOW, 100)).await);
    assert!(
        !outbox.nudge_recipient(&a, at(NOW, 1_000)).await,
        "too soon"
    );
    assert!(
        outbox.nudge_recipient(&b, at(NOW, 1_000)).await,
        "other recipient"
    );
    assert!(
        outbox
            .nudge_recipient(&a, at(NOW, 100 + DIRECT_SEND_NUDGE_MIN_MS))
            .await,
        "after the interval"
    );
}

/// WHY: #1983 review MINOR 2 — the attempt memory must not drop a record
/// before its 24 hours: when held sends and attempt records fill it, a new
/// queued send is refused instead.
#[tokio::test]
async fn issue1109_full_attempt_memory_refuses_new_queued_sends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    // Fill the attempt memory up to one below its cap, with recent records.
    let now_ms = now_unix_ms();
    {
        let mut terminal = outbox.terminal();
        for i in 0..(DIRECT_SEND_OUTCOMES_CAP - 1) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            terminal.note_attempt(id, "aa", [1; 32], now_ms);
        }
    }
    // One held send without an attempt record fills the last place.
    assert_eq!(
        outbox
            .enqueue(obligation("mem-1", peer, NOW + 60_000), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox
            .enqueue(obligation("mem-2", peer, NOW + 60_000), no_record())
            .await,
        EnqueueOutcome::Full,
        "no room for another attempt record"
    );
    assert_eq!(
        outbox
            .enqueue(obligation("mem-1", peer, NOW + 60_000), no_record())
            .await,
        EnqueueOutcome::AlreadyQueued {
            deliver_until_ms: NOW + 60_000
        },
        "a repeat of a held send is still answered"
    );
    assert_eq!(
        outbox.terminal().attempts.len(),
        DIRECT_SEND_OUTCOMES_CAP - 1
    );
}

/// WHY: #1983 review MINOR 3 — when a pass decides `failed` but cannot
/// write it, the next pass must write it again and send nothing: the send
/// was already refused by the recipient's side.
#[tokio::test]
async fn issue1109_unwritten_failed_outcome_is_not_resent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    let rid = request_id_for("unwritten-1", peer);
    outbox
        .enqueue(obligation("unwritten-1", peer, NOW + 60_000), no_record())
        .await;
    let transport = BlockDuringSend {
        inner: ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
            reason: "blocked".to_string(),
        })]),
        outbox: std::sync::Arc::clone(&outbox),
    };
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.inner.calls(), 1);
    assert_eq!(outbox.snapshot().await.len(), 1, "held: outcome unwritten");
    outbox.step(at(NOW, 3_000), &unknown, &transport).await;
    assert_eq!(transport.inner.calls(), 1, "no resend");
    outbox
        .set_read_only_for_test(false)
        .await
        .expect("restore writable");
    outbox.step(at(NOW, 6_000), &unknown, &transport).await;
    assert_eq!(transport.inner.calls(), 1, "no resend once writable");
    assert!(outbox.snapshot().await.is_empty());
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some("recipient_rejected"));
}

struct BlockDuringSend {
    inner: ScriptedTransport,
    outbox: std::sync::Arc<DirectSendOutbox>,
}

impl DirectSendTransport for BlockDuringSend {
    fn recipient_blocked(&self, recipient: AgentId) -> TransportFuture<'_, bool> {
        self.inner.recipient_blocked(recipient)
    }

    fn send(
        &self,
        recipient: AgentId,
        payload: Vec<u8>,
        config: DmSendConfig,
        budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        let outbox = std::sync::Arc::clone(&self.outbox);
        let fut = self.inner.send(recipient, payload, config, budget);
        Box::pin(async move {
            outbox
                .set_read_only_for_test(true)
                .await
                .expect("set read-only");
            fut.await
        })
    }
}

/// WHY: #2007 after a restart only the machine the attempt was pinned to
/// can settle a held send: an orphan ACK from the right agent on another
/// machine changes nothing, and the pinned machine's ACK still settles it.
#[tokio::test]
async fn issue2007_late_ack_from_another_machine_after_restart_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid = request_id_for("pin-held", peer);
    {
        let before = outbox_in(&dir);
        before
            .enqueue(obligation("pin-held", peer, NOW + 60_000), no_record())
            .await;
        attempt_once(&before, NOW, 0).await;
    }
    let after = outbox_in(&dir);
    after.load(NOW).await.expect("sidecars load");
    let other_machine = MachineId([0xb3; 32]);
    assert!(
        !after.settle_late_ack(&rid, &peer, &other_machine).await,
        "an ACK from another machine settles nothing"
    );
    assert_eq!(after.snapshot().await.len(), 1, "still held");
    assert_eq!(status(&after, peer, &rid).await.status, "queued");
    assert!(after.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert!(after.snapshot().await.is_empty());
    assert_eq!(status(&after, peer, &rid).await.status, "delivered");
}

/// WHY: #2007 an ended send becomes `delivered_late` only on an ACK from
/// the machine its attempt was pinned to, also after a restart.
#[tokio::test]
async fn issue2007_delivered_late_needs_the_pinned_machine_after_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid = request_id_for("pin-cancel", peer);
    {
        let before = outbox_in(&dir);
        before
            .enqueue(obligation("pin-cancel", peer, NOW + 60_000), no_record())
            .await;
        attempt_once(&before, NOW, 0).await;
        assert_eq!(before.cancel(&peer, &rid).await, CancelOutcome::Cancelled);
    }
    let after = outbox_in(&dir);
    after.load(NOW).await.expect("sidecars load");
    assert!(
        !after
            .settle_late_ack(&rid, &peer, &MachineId([0xb3; 32]))
            .await
    );
    assert_eq!(status(&after, peer, &rid).await.status, "cancelled");
    assert!(after.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(status(&after, peer, &rid).await.status, "delivered_late");
}

/// WHY: #2007 an attempt record with no machine (written before #2007, or
/// whose machine was never known) still loads, but no late ACK can settle
/// it: the held send is sent again instead and the recipient re-ACKs.
#[tokio::test]
async fn issue2007_attempt_record_without_a_machine_loads_and_settles_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid = request_id_for("pin-legacy", peer);
    {
        let before = outbox_in(&dir);
        before
            .enqueue(obligation("pin-legacy", peer, NOW + 60_000), no_record())
            .await;
        // `unknown` names no machine: the record is what a pre-#2007
        // daemon wrote.
        let transport = ScriptedTransport::with(vec![Err(timeout())]);
        before.step(at(NOW, 0), &unknown, &transport).await;
        assert_eq!(transport.calls(), 1);
    }
    let conn =
        rusqlite::Connection::open(dir.path().join(DIRECT_SEND_OUTBOX_FILE)).expect("open db");
    let (digests_json, machines_json): (String, String) = conn
        .query_row(
            "SELECT digests_json, machines_json FROM attempt_records WHERE request_id = ?1",
            rusqlite::params![rid.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("attempt record persisted");
    assert_ne!(digests_json, "[]");
    assert_eq!(machines_json, "[]");
    drop(conn);

    let after = outbox_in(&dir);
    after
        .load(NOW)
        .await
        .expect("a record with no machine loads");
    assert!(!after.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(after.snapshot().await.len(), 1, "still held");
    let transport = ScriptedTransport::default();
    after
        .step(at(NOW, DIRECT_SEND_RESTART_SPREAD_MS), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 1, "sent again, not settled by the ACK");
    assert_eq!(status(&after, peer, &rid).await.status, "delivered");
}

/// WHY: #2007 the pinned machines survive the sidecar round trip, and a
/// malformed machine fails the file like any malformed record.
#[test]
fn issue2007_attempt_machines_round_trip_the_sidecar() {
    let rid = [0x5a; 16];
    let recipient = hex::encode([2u8; 32]);
    let mut ledger = TerminalLedger::default();
    ledger.note_attempt(rid, &recipient, [7; 32], NOW);
    ledger.note_machine(&rid, peer_machine());
    let bytes = serde_json::to_vec(&ledger.to_file()).expect("encode");
    let loaded = TerminalLedger::from_bytes(&bytes, NOW).expect("decode");
    assert_eq!(
        loaded.only_attempted(&rid, &recipient, &peer_machine()),
        Some([7; 32])
    );
    assert_eq!(
        loaded.only_attempted(&rid, &recipient, &MachineId([0xb3; 32])),
        None
    );

    let bad = serde_json::json!({
        "version": 1,
        "attempts": [{
            "request_id": hex::encode(rid),
            "recipient": recipient,
            "digests": [hex::encode([7u8; 32])],
            "machines": ["not hex"],
            "last_ms": NOW,
        }],
    });
    let bad = serde_json::to_vec(&bad).expect("encode");
    assert!(TerminalLedger::from_bytes(&bad, NOW).is_err());
}

/// WHY: #2007 each of the first `DIRECT_SEND_ATTEMPT_MACHINES_CAP` pinned
/// machines can settle, a machine past the cap cannot, and a sidecar
/// naming more machines than the cap fails to load.
#[test]
fn issue2007_attempt_machines_are_capped() {
    let rid = [0x5b; 16];
    let recipient = hex::encode([2u8; 32]);
    let machines: Vec<MachineId> = (0..=DIRECT_SEND_ATTEMPT_MACHINES_CAP)
        .map(|i| MachineId([0xc0 + i as u8; 32]))
        .collect();
    let mut ledger = TerminalLedger::default();
    ledger.note_attempt(rid, &recipient, [7; 32], NOW);
    for machine in &machines {
        ledger.note_machine(&rid, *machine);
    }
    let bytes = serde_json::to_vec(&ledger.to_file()).expect("encode");
    let loaded = TerminalLedger::from_bytes(&bytes, NOW).expect("decode");
    let (kept, past_cap) = machines.split_at(DIRECT_SEND_ATTEMPT_MACHINES_CAP);
    for machine in kept {
        assert_eq!(
            loaded.only_attempted(&rid, &recipient, machine),
            Some([7; 32])
        );
    }
    assert_eq!(loaded.only_attempted(&rid, &recipient, &past_cap[0]), None);

    let over = serde_json::json!({
        "version": 1,
        "attempts": [{
            "request_id": hex::encode(rid),
            "recipient": recipient,
            "digests": [hex::encode([7u8; 32])],
            "machines": machines.iter().map(|m| hex::encode(m.0)).collect::<Vec<_>>(),
            "last_ms": NOW,
        }],
    });
    let over = serde_json::to_vec(&over).expect("encode");
    assert!(TerminalLedger::from_bytes(&over, NOW).is_err());
}

/// WHY: retry jitter varies deterministically by request id and never schedules a retry past the deadline.
#[tokio::test]
async fn d20_g1_backoff_schedule_jitter_and_deadline_cap() {
    let peer = agent(2);
    let mut distinct_first_delays = std::collections::HashSet::new();
    for i in 0..32 {
        let rid = request_id_for(&format!("jitter-{i}"), peer);
        let delay = retry_delay_ms(&rid, 1);
        assert!((1_600..=2_400).contains(&delay), "delay {delay}");
        distinct_first_delays.insert(delay);
    }
    assert!(
        distinct_first_delays.len() > 16,
        "jitter should vary across request ids"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let deadline = NOW + 10_000;
    outbox
        .enqueue(obligation("deadline-cap", peer, deadline), no_record())
        .await;
    let transport = ScriptedTransport::with(vec![Err(timeout()), Err(timeout()), Err(timeout())]);
    let mut mono = 0u64;
    for _ in 0..3 {
        let wall = NOW + mono;
        outbox.step(at(wall, mono), &unknown, &transport).await;
        let held = outbox.snapshot().await;
        if held.is_empty() {
            break;
        }
        let max_allowed_mono = mono + deadline.saturating_sub(wall);
        assert!(
            held[0].next_retry_at_ms <= max_allowed_mono,
            "scheduled {} past deadline {}",
            held[0].next_retry_at_ms,
            max_allowed_mono
        );
        mono = held[0].next_retry_at_ms;
    }
    outbox.step(at(deadline, mono), &unknown, &transport).await;
    assert!(outbox.snapshot().await.is_empty());
    let rid = request_id_for("deadline-cap", peer);
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");
}

/// WHY: a peer already judged offline gets one immediate first attempt, zero sends for 1,800 s, one real probe at 1,800 s, and resumes once online.
#[tokio::test]
async fn d20_g1_offline_gate_skips_for_1800s_then_probes_and_resumes_online() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("offline-1", peer);
    outbox
        .enqueue(obligation("offline-1", peer, NOW + 20_000_000), no_record())
        .await;
    let transport = ScriptedTransport::with(vec![Err(timeout()), Err(timeout())]);
    transport.offline.store(true, Ordering::SeqCst);

    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(
        transport.calls(),
        1,
        "first attempt after daemon start runs immediately even when judged offline"
    );

    let mut mono = outbox.snapshot().await[0].next_retry_at_ms;
    assert!(mono > 0);
    while mono < DIRECT_SEND_OFFLINE_PROBE_MS {
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        assert_eq!(
            transport.calls(),
            1,
            "no second send while judged offline before 1800s (mono={mono})"
        );
        let held = outbox.snapshot().await;
        assert_eq!(held.len(), 1);
        assert!(held[0].next_retry_at_ms > mono);
        mono = held[0].next_retry_at_ms;
    }
    assert_eq!(mono, DIRECT_SEND_OFFLINE_PROBE_MS);

    outbox
        .step(at(NOW + mono, mono), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 2, "one real probe after 1800s");
    let next_due = outbox.snapshot().await[0].next_retry_at_ms;
    assert!(next_due > mono);

    transport.offline.store(false, Ordering::SeqCst);
    outbox
        .step(at(NOW + next_due, next_due), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 3, "resumes sending once online");
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");
}

/// WHY: after a real attempt, a peer then judged offline waits 1,800 s from that attempt before the next probe.
#[tokio::test]
async fn d20_g1_offline_gate_after_real_attempt_waits_1800s() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    outbox
        .enqueue(obligation("offline-2", peer, NOW + 20_000_000), no_record())
        .await;
    let transport = ScriptedTransport::with(vec![Err(timeout()), Err(timeout())]);

    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 1);

    transport.offline.store(true, Ordering::SeqCst);
    let mut mono = outbox.snapshot().await[0].next_retry_at_ms;
    while mono < DIRECT_SEND_OFFLINE_PROBE_MS {
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        assert_eq!(transport.calls(), 1, "no second send before 1800s");
        mono = outbox.snapshot().await[0].next_retry_at_ms;
    }
    assert_eq!(mono, DIRECT_SEND_OFFLINE_PROBE_MS);

    outbox
        .step(at(NOW + mono, mono), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 2, "real probe after 1800s");
}

/// WHY: an unresponsive recipient rotates one probe per pass until delivery clears the gate and bursts siblings.
#[tokio::test]
async fn d20_g1_head_of_line_rotates_probes_then_bursts_on_delivery() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let mut rids = Vec::new();
    let first_id = "hol-0";
    let mut first = obligation(first_id, peer, NOW + 3_600_000);
    first.first_seen_ms = NOW;
    rids.push(request_id_for(first_id, peer));
    assert_eq!(
        outbox.enqueue(first, no_record()).await,
        EnqueueOutcome::Queued
    );

    let transport = ScriptedTransport::with(vec![Err(timeout()), Err(timeout())]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(
        transport.calls(),
        1,
        "first pass fails and marks recipient unresponsive"
    );
    assert_eq!(transport.sent_requests(), vec![rids[0]]);

    let first_due = outbox.snapshot().await[0].next_retry_at_ms;
    assert!((1_600..=2_400).contains(&first_due), "{first_due}");

    for i in 1..10u64 {
        let id = format!("hol-{i}");
        let mut entry = obligation(&id, peer, NOW + 3_600_000);
        entry.first_seen_ms = NOW + i;
        rids.push(request_id_for(&id, peer));
        assert_eq!(
            outbox.enqueue(entry, no_record()).await,
            EnqueueOutcome::Queued
        );
    }

    outbox
        .step(at(NOW + 1_000, 1_000), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        1,
        "other held sends do not fire before probe backoff"
    );

    outbox
        .step(at(NOW + first_due, first_due), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 2, "one probe per pass");
    assert_eq!(transport.sent_requests(), vec![rids[0], rids[1]]);

    let second_due = outbox
        .snapshot()
        .await
        .into_iter()
        .find(|o| o.request_id_bytes() == Some(rids[1]))
        .expect("probed sibling held")
        .next_retry_at_ms;
    outbox
        .step(at(NOW + second_due, second_due), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 3, "probe delivers");
    assert_eq!(outbox.snapshot().await.len(), 9);
    assert_eq!(status(&outbox, peer, &rids[2]).await.status, "delivered");

    outbox
        .step(at(NOW + second_due, second_due), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        12,
        "all 9 remaining attempted in next pass"
    );
    assert!(outbox.snapshot().await.is_empty());
    for rid in &rids {
        assert_eq!(status(&outbox, peer, rid).await.status, "delivered");
    }
}

/// WHY: a late durable ACK for an unresponsive recipient clears the head-of-line gate and unblocks remaining sends.
#[tokio::test]
async fn d20_g1_head_of_line_late_ack_unblocks_remaining_held_sends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let mut rids = Vec::new();
    let first_id = "hol-ack-0";
    let mut first = obligation(first_id, peer, NOW + 3_600_000);
    first.first_seen_ms = NOW;
    rids.push(request_id_for(first_id, peer));
    outbox.enqueue(first, no_record()).await;

    let transport = ScriptedTransport::with(vec![Err(timeout())]);
    outbox.step(at(NOW, 0), &pinned, &transport).await;
    assert_eq!(transport.calls(), 1);

    for i in 1..10u64 {
        let id = format!("hol-ack-{i}");
        let mut entry = obligation(&id, peer, NOW + 3_600_000);
        entry.first_seen_ms = NOW + i;
        rids.push(request_id_for(&id, peer));
        outbox.enqueue(entry, no_record()).await;
    }

    outbox.step(at(NOW + 50, 50), &unknown, &transport).await;
    assert_eq!(
        transport.calls(),
        1,
        "siblings held behind unresponsive gate"
    );

    assert!(
        outbox
            .settle_late_ack(&rids[0], &peer, &peer_machine())
            .await
    );
    assert_eq!(outbox.snapshot().await.len(), 9);

    outbox.step(at(NOW + 100, 100), &unknown, &transport).await;
    assert_eq!(
        transport.calls(),
        10,
        "late ACK unblocks the other 9 in the next pass"
    );
    assert!(outbox.snapshot().await.is_empty());
}

/// WHY: PeerConnected and AgentOnline wakes make sends due under the 2 s limit without resetting backoff on failure.
#[tokio::test(start_paused = true)]
async fn d20_g1_peer_connected_and_agent_online_wakes_and_rate_limit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    let machine = peer_machine();
    outbox
        .enqueue(obligation("wake-peer", peer, NOW + 20_000_000), no_record())
        .await;

    let transport = std::sync::Arc::new(ScriptedTransport::with(vec![
        Err(timeout()),
        Err(timeout()),
        Err(timeout()),
        Err(timeout()),
        Err(timeout()),
        Err(timeout()),
        Err(timeout()),
        Ok(()),
    ]));
    transport
        .machine_agents
        .lock()
        .expect("machine_agents lock")
        .insert(machine, vec![peer]);

    let mut mono = 0u64;
    for _ in 0..5 {
        outbox
            .step(at(NOW + mono, mono), &unknown, transport.as_ref())
            .await;
        mono = outbox.snapshot().await[0].next_retry_at_ms;
    }
    assert_eq!(transport.calls(), 5);
    assert_eq!(outbox.snapshot().await[0].retry_count, 5);
    let wake_t = mono.saturating_sub(50_000);
    assert!(
        outbox.snapshot().await[0].next_retry_at_ms > wake_t + 40_000,
        "obligation should be backed off well past wake_t"
    );

    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(32);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let clock_mono = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(wake_t));
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        let clock_mono = std::sync::Arc::clone(&clock_mono);
        tokio::spawn(async move {
            let clock = move || {
                let m = clock_mono.load(Ordering::SeqCst);
                at(NOW + m, m)
            };
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };

    wake_tx
        .send(DirectSendWake::PeerConnected(machine))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(transport.calls(), 6, "PeerConnected wakes immediately");

    let after_nudge = outbox.snapshot().await;
    assert_eq!(after_nudge.len(), 1);
    assert_eq!(
        after_nudge[0].retry_count, 6,
        "wake must not reset retry_count when the attempt still fails"
    );
    let step6_delta = after_nudge[0].next_retry_at_ms - wake_t;
    assert!(
        step6_delta > 0 && step6_delta <= DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS,
        "expected first post-wake failure bounded to <={DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS}ms, got {step6_delta}"
    );

    clock_mono.store(wake_t + 500, Ordering::SeqCst);
    wake_tx
        .send(DirectSendWake::AgentOnline(peer))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        transport.calls(),
        6,
        "second wake within 2s must not cause a second pass"
    );

    let step7_t = wake_t + DIRECT_SEND_NUDGE_MIN_MS;
    clock_mono.store(step7_t, Ordering::SeqCst);
    wake_tx
        .send(DirectSendWake::AgentOnline(peer))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(transport.calls(), 7, "AgentOnline wakes after 2s window");
    let after_second_wake = outbox.snapshot().await;
    assert_eq!(after_second_wake[0].retry_count, 7);
    let step7_delta = after_second_wake[0].next_retry_at_ms - step7_t;
    assert!(
        (720_000..=1_080_000).contains(&step7_delta),
        "expected step-7 backoff ~900s on second consecutive wake failure, got {step7_delta}"
    );

    clock_mono.store(wake_t + 2 * DIRECT_SEND_NUDGE_MIN_MS, Ordering::SeqCst);
    wake_tx
        .send(DirectSendWake::PeerConnected(machine))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(transport.calls(), 8, "delivers on next wake");
    assert!(outbox.snapshot().await.is_empty());

    let _ = stop_tx.send(());
    worker.await.expect("worker ends");
}

/// WHY: startup spreads loaded obligations deterministically over 0–30 s to avoid a restart burst.
#[tokio::test]
async fn d20_g1_restart_spread_distributes_100_sends_over_30s() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let before = outbox_in(&dir);
        for i in 0..100usize {
            let peer = agent(2 + (i / 50) as u8);
            assert_eq!(
                before
                    .enqueue(
                        obligation(&format!("spread-{i}"), peer, NOW + 3_600_000),
                        no_record(),
                    )
                    .await,
                EnqueueOutcome::Queued
            );
        }
    }

    let t0 = 123_456u64;
    let after = outbox_in(&dir);
    after.load_at(at(NOW, t0)).await.expect("sidecar loads");
    let held = after.snapshot().await;
    assert_eq!(held.len(), 100);

    let mut buckets = [0usize; 3];
    let mut times = Vec::with_capacity(100);
    for entry in &held {
        assert!(
            entry.next_retry_at_ms >= t0,
            "due {} before t0 {t0}",
            entry.next_retry_at_ms
        );
        assert!(
            entry.next_retry_at_ms <= t0 + DIRECT_SEND_RESTART_SPREAD_MS,
            "due {} after t0 + 30s",
            entry.next_retry_at_ms
        );
        let offset = entry.next_retry_at_ms - t0;
        let bucket = ((offset * 3) / (DIRECT_SEND_RESTART_SPREAD_MS + 1)) as usize;
        buckets[bucket.min(2)] += 1;
        times.push((entry.request_id.clone(), entry.next_retry_at_ms));
    }
    for (idx, count) in buckets.iter().enumerate() {
        assert!(*count >= 15, "bucket {idx} too sparse: {buckets:?}");
    }
    times.sort();

    let replay = outbox_in(&dir);
    replay.load_at(at(NOW, t0)).await.expect("sidecar reloads");
    let mut replay_times: Vec<(String, u64)> = replay
        .snapshot()
        .await
        .into_iter()
        .map(|o| (o.request_id, o.next_retry_at_ms))
        .collect();
    replay_times.sort();
    assert_eq!(times, replay_times, "restart spread must be deterministic");
}

/// WHY: probe rotation by next_retry_at_ms prevents a persistently failing oldest send from blocking siblings.
#[tokio::test]
async fn d20_g1_head_of_line_probe_rotates_past_failing_oldest_send() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let oldest_rid = request_id_for("rot-0", peer);
    let sibling_rid = request_id_for("rot-1", peer);

    let mut oldest = obligation("rot-0", peer, NOW + 3_600_000);
    oldest.first_seen_ms = NOW;
    outbox.enqueue(oldest, no_record()).await;

    let transport = ScriptedTransport::with(vec![Err(timeout()), Ok(())]);
    *transport
        .always_fail_request
        .lock()
        .expect("always_fail_request lock") = Some(oldest_rid);

    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.sent_requests(), vec![oldest_rid]);
    let oldest_due_1 = outbox.snapshot().await[0].next_retry_at_ms;

    let mut sibling = obligation("rot-1", peer, NOW + 3_600_000);
    sibling.first_seen_ms = NOW + 1;
    outbox.enqueue(sibling, no_record()).await;

    outbox
        .step(at(NOW + oldest_due_1, oldest_due_1), &unknown, &transport)
        .await;
    assert_eq!(transport.sent_requests(), vec![oldest_rid, sibling_rid]);
    let sibling_due = outbox
        .snapshot()
        .await
        .into_iter()
        .find(|o| o.request_id_bytes() == Some(sibling_rid))
        .expect("sibling held")
        .next_retry_at_ms;
    assert!(sibling_due > oldest_due_1);

    outbox
        .step(at(NOW + sibling_due, sibling_due), &unknown, &transport)
        .await;
    assert_eq!(
        transport.sent_requests(),
        vec![oldest_rid, sibling_rid, oldest_rid]
    );
    let oldest_due_2 = outbox
        .snapshot()
        .await
        .into_iter()
        .find(|o| o.request_id_bytes() == Some(oldest_rid))
        .expect("oldest held")
        .next_retry_at_ms;
    assert!(oldest_due_2 > sibling_due);

    outbox
        .step(at(NOW + oldest_due_2, oldest_due_2), &unknown, &transport)
        .await;
    assert_eq!(
        transport.sent_requests(),
        vec![oldest_rid, sibling_rid, oldest_rid, sibling_rid]
    );
    assert_eq!(
        status(&outbox, peer, &sibling_rid).await.status,
        "delivered"
    );
    assert_eq!(status(&outbox, peer, &oldest_rid).await.status, "queued");
}

/// WHY: repeated wakes paired with retryable failures must still climb the backoff schedule to 1,800 s.
#[tokio::test]
async fn d20_g1_repeated_wakes_with_retryable_failures_still_climb_backoff() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    outbox
        .enqueue(
            obligation("wake-climb", peer, NOW + 20_000_000),
            no_record(),
        )
        .await;

    let errors = (0..9)
        .map(|_| Err(DmError::AckSemanticsUnavailable("old peer".into())))
        .collect();
    let transport = ScriptedTransport::with(errors);

    let mut mono = 0u64;
    outbox.step(at(NOW, mono), &unknown, &transport).await;
    let held = outbox.snapshot().await;
    assert_eq!(held[0].retry_count, 1);
    assert!((1_600..=2_400).contains(&held[0].next_retry_at_ms));

    for (idx, base_ms) in [
        5_000u64, 15_000, 45_000, 120_000, 300_000, 900_000, 1_800_000,
    ]
    .into_iter()
    .enumerate()
    {
        mono += DIRECT_SEND_NUDGE_MIN_MS;
        assert!(
            outbox.nudge_recipient(&peer, at(NOW + mono, mono)).await,
            "wake after 2s must still make send due now"
        );
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        let held = outbox.snapshot().await;
        assert_eq!(held.len(), 1);
        let expected_count = (idx as u32) + 2;
        assert_eq!(held[0].retry_count, expected_count);
        let delta = held[0].next_retry_at_ms - mono;
        let min = base_ms * 80 / 100;
        let max = base_ms * 120 / 100;
        assert!(
            (min..=max).contains(&delta),
            "step {expected_count}: delay {delta} outside [{min}, {max}]"
        );
    }
    assert_eq!(transport.calls(), 8);
}

/// WHY: N held sends to one offline recipient get one immediate first attempt, then at most one real probe per 1,800 s window without starving siblings.
#[tokio::test]
async fn d20_g1_offline_gate_anchor_is_per_recipient_across_multiple_sends() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    for i in 0..5u64 {
        let mut entry = obligation(&format!("off-m-{i}"), peer, NOW + 20_000_000);
        entry.first_seen_ms = NOW + i;
        outbox.enqueue(entry, no_record()).await;
    }

    let transport = ScriptedTransport::with(vec![Err(timeout()), Err(timeout()), Err(timeout())]);
    transport.offline.store(true, Ordering::SeqCst);

    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(
        transport.calls(),
        1,
        "one immediate first attempt runs when no prior real attempt exists"
    );
    let first_probed = transport.sent_requests()[0];

    let mut mono = outbox
        .snapshot()
        .await
        .iter()
        .map(|o| o.next_retry_at_ms)
        .max()
        .expect("non-empty");
    assert!(mono > 0);
    while mono < DIRECT_SEND_OFFLINE_PROBE_MS {
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        assert_eq!(
            transport.calls(),
            1,
            "no second probe for sibling sends before 1,800 s (mono={mono})"
        );
        let held = outbox.snapshot().await;
        assert_eq!(held.len(), 5);
        let next_gate = held
            .iter()
            .map(|o| o.next_retry_at_ms)
            .max()
            .expect("non-empty");
        assert!(next_gate > mono);
        mono = next_gate;
    }
    assert_eq!(mono, DIRECT_SEND_OFFLINE_PROBE_MS);

    outbox
        .step(at(NOW + mono, mono), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 2, "second real probe at 1,800 s");
    let second_probed = transport.sent_requests()[1];
    assert_ne!(
        second_probed, first_probed,
        "probe rotates to a sibling instead of starving"
    );

    mono = outbox
        .snapshot()
        .await
        .iter()
        .map(|o| o.next_retry_at_ms)
        .max()
        .expect("non-empty");
    if mono >= 2 * DIRECT_SEND_OFFLINE_PROBE_MS {
        let before_window = 2 * DIRECT_SEND_OFFLINE_PROBE_MS - 1;
        outbox
            .step(at(NOW + before_window, before_window), &unknown, &transport)
            .await;
        assert_eq!(
            transport.calls(),
            2,
            "no third probe before another 1,800 s"
        );
    } else {
        while mono < 2 * DIRECT_SEND_OFFLINE_PROBE_MS {
            outbox
                .step(at(NOW + mono, mono), &unknown, &transport)
                .await;
            assert_eq!(
                transport.calls(),
                2,
                "no third probe for sibling sends before another 1,800 s (mono={mono})"
            );
            let next_gate = outbox
                .snapshot()
                .await
                .iter()
                .map(|o| o.next_retry_at_ms)
                .max()
                .expect("non-empty");
            assert!(next_gate > mono);
            mono = next_gate;
        }
    }

    outbox
        .step(at(NOW + mono, mono), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        3,
        "third real probe after another 1,800 s"
    );
}

/// WHY: a wake matching held sends must bypass the offline gate for exactly one real attempt, then resume normal gating under the 2 s nudge limit.
#[tokio::test(start_paused = true)]
async fn d20_g1_agent_online_wake_bypasses_offline_gate_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    for i in 0..2u64 {
        let mut entry = obligation(&format!("wake-off-{i}"), peer, NOW + 20_000_000);
        entry.first_seen_ms = NOW + i;
        outbox.enqueue(entry, no_record()).await;
    }

    let transport = std::sync::Arc::new(ScriptedTransport::with(vec![
        Err(timeout()),
        Err(timeout()),
        Ok(()),
    ]));
    transport.offline.store(true, Ordering::SeqCst);

    outbox.step(at(NOW, 0), &unknown, transport.as_ref()).await;
    assert_eq!(
        transport.calls(),
        1,
        "initial attempt sets recent last_real_attempt"
    );

    outbox
        .step(at(NOW + 10_000, 10_000), &unknown, transport.as_ref())
        .await;
    assert_eq!(
        transport.calls(),
        1,
        "offline gate suppresses sends before wake"
    );

    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(16);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let clock_mono = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(20_000));
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        let clock_mono = std::sync::Arc::clone(&clock_mono);
        tokio::spawn(async move {
            let clock = move || {
                let m = clock_mono.load(Ordering::SeqCst);
                at(NOW + m, m)
            };
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };

    wake_tx
        .send(DirectSendWake::AgentOnline(peer))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        transport.calls(),
        2,
        "AgentOnline bypasses offline gate for exactly one real attempt"
    );

    outbox
        .step(at(NOW + 60_000, 60_000), &unknown, transport.as_ref())
        .await;
    outbox
        .step(at(NOW + 1_000_000, 1_000_000), &unknown, transport.as_ref())
        .await;
    assert_eq!(
        transport.calls(),
        2,
        "wake bypass is consumed; no further real send before schedule/gate"
    );

    clock_mono.store(20_500, Ordering::SeqCst);
    wake_tx
        .send(DirectSendWake::AgentOnline(peer))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        transport.calls(),
        2,
        "second AgentOnline inside 2 s nudge window does not bypass"
    );

    clock_mono.store(20_000 + DIRECT_SEND_NUDGE_MIN_MS, Ordering::SeqCst);
    wake_tx
        .send(DirectSendWake::AgentOnline(peer))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        transport.calls(),
        3,
        "AgentOnline after 2 s window triggers one real attempt"
    );

    let _ = stop_tx.send(());
    worker.await.expect("worker ends");
}

/// WHY: an AgentOnline wake for an agent with no held sends must wake nothing.
#[tokio::test(start_paused = true)]
async fn d20_g1_agent_online_without_held_sends_wakes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let held_peer = agent(2);
    let stranger = agent(99);
    outbox
        .enqueue(
            obligation("other-peer-msg", held_peer, NOW + 20_000_000),
            no_record(),
        )
        .await;

    let transport = std::sync::Arc::new(ScriptedTransport::with(vec![Err(timeout()), Ok(())]));
    outbox.step(at(NOW, 0), &unknown, transport.as_ref()).await;
    assert_eq!(transport.calls(), 1);
    assert!(
        !outbox.nudge_recipient(&stranger, at(NOW + 500, 500)).await,
        "nudge for agent with no held sends must not match"
    );

    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(16);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        tokio::spawn(async move {
            let clock = || at(NOW + 500, 500);
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };

    wake_tx
        .send(DirectSendWake::AgentOnline(stranger))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        transport.calls(),
        1,
        "AgentOnline for an agent with no held sends must not trigger a send"
    );

    let _ = stop_tx.send(());
    worker.await.expect("worker ends");
}

/// WHY: probing an unresponsive recipient uses one per-recipient backoff position, keeping 10 held sends to at most 10 real attempts in 30 minutes.
#[tokio::test]
async fn d20_g1_unresponsive_ten_held_sends_at_most_ten_attempts_in_30_minutes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let mut first = obligation("unresp-0", peer, NOW + 7_200_000);
    first.first_seen_ms = NOW;
    outbox.enqueue(first, no_record()).await;

    let transport = ScriptedTransport::with((0..50).map(|_| Err(timeout())).collect());

    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 1);
    let mut attempt_times = vec![0u64];

    for i in 1..10u64 {
        let mut entry = obligation(&format!("unresp-{i}"), peer, NOW + 7_200_000);
        entry.first_seen_ms = NOW + i;
        outbox.enqueue(entry, no_record()).await;
    }

    outbox
        .step(at(NOW + 1_000, 1_000), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        1,
        "first probe after a failure must wait per the backoff schedule"
    );

    let mut mono = 200u64;
    while mono <= DIRECT_SEND_OFFLINE_PROBE_MS {
        let before = transport.calls();
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        let after = transport.calls();
        assert!(
            after - before <= 1,
            "at most one probe per pass at mono={mono}"
        );
        if after > before {
            attempt_times.push(mono);
        }
        mono += if mono < 10_000 { 200 } else { 2_000 };
    }

    assert!(
        transport.calls() <= 10,
        "expected at most 10 real attempts in 30 minutes, got {} at {:?}",
        transport.calls(),
        attempt_times
    );
    assert!(
        attempt_times.len() >= 3,
        "expected probes along the schedule, got {:?}",
        attempt_times
    );
    let first_probe_wait = attempt_times[1] - attempt_times[0];
    assert!(
        (1_600..=2_600).contains(&first_probe_wait),
        "first probe wait {first_probe_wait} ms outside step-1 band"
    );
    let second_probe_wait = attempt_times[2] - attempt_times[1];
    assert!(
        (4_000..=6_200).contains(&second_probe_wait),
        "second probe wait {second_probe_wait} ms should use per-recipient step-2 (~5s), not reset to step-1"
    );
    let distinct: HashSet<[u8; 16]> = transport.sent_requests().into_iter().collect();
    assert!(distinct.len() > 1, "probes should rotate across held sends");
}

/// WHY: PeerConnected must filter to recipients with held sends before applying the 32-agent limit.
#[tokio::test(start_paused = true)]
async fn d20_g1_peer_connected_filters_held_sends_before_32_limit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let machine = peer_machine();
    let bound_agents: Vec<AgentId> = (10u8..50u8).map(agent).collect();
    let target = bound_agents[39];
    outbox
        .enqueue(
            obligation("late-index-agent", target, NOW + 20_000_000),
            no_record(),
        )
        .await;

    let transport = std::sync::Arc::new(ScriptedTransport::with(vec![Err(timeout()), Ok(())]));
    transport
        .machine_agents
        .lock()
        .expect("machine_agents lock")
        .insert(machine, bound_agents);

    outbox.step(at(NOW, 0), &unknown, transport.as_ref()).await;
    assert_eq!(transport.calls(), 1);

    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(16);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        tokio::spawn(async move {
            let clock = || at(NOW + 500, 500);
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };

    wake_tx
        .send(DirectSendWake::PeerConnected(machine))
        .await
        .expect("worker alive");
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        transport.calls(),
        2,
        "recipient past index 32 on the machine must still be woken when earlier agents have no held sends"
    );
    assert!(outbox.snapshot().await.is_empty());

    let _ = stop_tx.send(());
    worker.await.expect("worker ends");
}

#[tokio::test]
async fn d20_g2_restart_survival_offline_then_online_delivers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid = request_id_for("g2-restart-1", peer);
    let deadline = NOW + 3_600_000;
    let mut entry = obligation("g2-restart-1", peer, deadline);
    entry.payload = b"survive restart payload".to_vec();
    entry.options.require_gossip = true;
    entry.options.prefer_raw_quic_if_connected = Some(false);

    {
        let before = outbox_in(&dir);
        assert_eq!(
            before.enqueue(entry.clone(), no_record()).await,
            EnqueueOutcome::Queued
        );
        let offline = ScriptedTransport::with(vec![Err(timeout())]);
        offline.offline.store(true, Ordering::SeqCst);
        before.step(at(NOW, 0), &unknown, &offline).await;
        assert_eq!(offline.calls(), 1, "first attempt after start is immediate");
        let first_due = before.snapshot().await[0].next_retry_at_ms;
        before
            .step(at(NOW + first_due, first_due), &unknown, &offline)
            .await;
        assert_eq!(offline.calls(), 1, "subsequent offline pass is gated");
        let held = before.snapshot().await;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].retry_count, 2);
        assert_eq!(held[0].last_error.as_deref(), Some("peer_likely_offline"));
    }

    let after = outbox_in(&dir);
    after
        .load_at(at(NOW + 60_000, 0))
        .await
        .expect("reopen outbox db");
    let held = after.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].logical_id, "g2-restart-1");
    assert_eq!(held[0].request_id, entry.request_id);
    assert_eq!(held[0].deliver_until_ms, deadline);
    assert_eq!(held[0].payload, b"survive restart payload");
    assert_eq!(held[0].retry_count, 2);
    assert_eq!(held[0].last_error.as_deref(), Some("peer_likely_offline"));
    assert_eq!(held[0].options, entry.options);

    let online = ScriptedTransport::default();
    after
        .step(
            at(
                NOW + 60_000 + held[0].next_retry_at_ms,
                held[0].next_retry_at_ms,
            ),
            &unknown,
            &online,
        )
        .await;
    assert_eq!(online.calls(), 1);
    assert!(after.snapshot().await.is_empty());
    let receipt = status(&after, peer, &rid).await;
    assert_eq!(receipt.status, "delivered");
    assert_eq!(
        receipt.payload_digest,
        Some(digest_of(b"survive restart payload"))
    );
}

#[tokio::test]
async fn d20_g2_last_real_attempt_persists_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let fresh_peer = agent(3);
    let rid1 = request_id_for("g2-real-attempt-1", peer);
    let rid2 = request_id_for("g2-real-attempt-2", peer);
    let fresh_rid = request_id_for("g2-fresh-peer", fresh_peer);
    let deadline = NOW + 20_000_000;

    {
        let before = outbox_in(&dir);
        assert_eq!(
            before
                .enqueue(obligation("g2-real-attempt-1", peer, deadline), no_record())
                .await,
            EnqueueOutcome::Queued
        );
        let transport = ScriptedTransport::with(vec![Err(timeout())]);
        before.step(at(NOW, 0), &pinned, &transport).await;
        assert_eq!(transport.calls(), 1);
        assert_eq!(
            before
                .enqueue(obligation("g2-real-attempt-2", peer, deadline), no_record())
                .await,
            EnqueueOutcome::Queued
        );
        assert_eq!(
            before
                .enqueue(
                    obligation("g2-fresh-peer", fresh_peer, deadline),
                    no_record()
                )
                .await,
            EnqueueOutcome::Queued
        );
    }

    let restart_wall = NOW + 600_000;
    let after = outbox_in(&dir);
    after.load_at(at(restart_wall, 0)).await.expect("reopen");
    let transport = ScriptedTransport::with(vec![Err(timeout()), Err(timeout())]);
    transport.offline.store(true, Ordering::SeqCst);

    let fresh_due = after
        .snapshot()
        .await
        .into_iter()
        .find(|o| o.request_id_bytes() == Some(fresh_rid))
        .expect("fresh peer held")
        .next_retry_at_ms;
    after
        .step(
            at(restart_wall + fresh_due, fresh_due),
            &unknown,
            &transport,
        )
        .await;
    assert_eq!(
        transport.sent_requests(),
        vec![fresh_rid],
        "fresh recipient with no prior real attempt probes immediately after restart"
    );

    let peer_hex = hex::encode(peer.as_bytes());
    let next_peer_gate = |held: &[DirectSendObligation]| -> u64 {
        held.iter()
            .filter(|o| o.recipient == peer_hex)
            .map(|o| o.next_retry_at_ms)
            .max()
            .expect("peer obligations held")
    };

    let mut mono = next_peer_gate(&after.snapshot().await).max(fresh_due + 1);
    while mono < 1_200_000 {
        after
            .step(at(restart_wall + mono, mono), &unknown, &transport)
            .await;
        assert!(
            transport
                .sent_requests()
                .iter()
                .all(|id| *id != rid1 && *id != rid2),
            "neither send to peer may probe before remaining 20 min at mono={mono}"
        );
        let next_gate = next_peer_gate(&after.snapshot().await);
        assert!(
            next_gate > mono,
            "peer gate must advance past mono={mono}, got {next_gate}"
        );
        mono = next_gate;
    }
    assert_eq!(mono, 1_200_000);
    after
        .step(at(restart_wall + mono, mono), &unknown, &transport)
        .await;
    let peer_probes: Vec<[u8; 16]> = transport
        .sent_requests()
        .into_iter()
        .filter(|id| *id == rid1 || *id == rid2)
        .collect();
    assert_eq!(
        peer_probes.len(),
        1,
        "peer gets exactly one probe once full 1800s elapsed"
    );
    assert_eq!(status(&after, peer, &rid1).await.status, "queued");
    assert_eq!(status(&after, peer, &rid2).await.status, "queued");
}

#[tokio::test]
async fn d20_g2_sqlite_pragmas_and_crash_atomicity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let committed_rid = request_id_for("g2-atom-1", peer);
    let settled_rid = request_id_for("g2-atom-2", peer);
    let uncommitted_rid = request_id_for("g2-atom-uncommitted", peer);

    let outbox = outbox_in(&dir);
    assert_eq!(
        outbox
            .enqueue(obligation("g2-atom-1", peer, NOW + 3_600_000), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox
            .enqueue(obligation("g2-atom-2", peer, NOW + 3_600_000), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox.cancel(&peer, &settled_rid).await,
        CancelOutcome::Cancelled
    );
    let transport = ScriptedTransport::with(vec![Err(timeout())]);
    outbox.step(at(NOW, 0), &pinned, &transport).await;

    let pragmas = outbox.pragmas_for_test().await.expect("pragmas");
    assert_eq!(pragmas.journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(pragmas.synchronous, 2);
    assert_eq!(pragmas.fullfsync, 1);
    assert_eq!(pragmas.checkpoint_fullfsync, 1);
    assert_eq!(pragmas.user_version, 1);
    outbox
        .sync_parent_dir_for_test()
        .expect("parent dir fsync succeeds");
    let db_path = outbox.db_path().to_path_buf();
    let wal_path = dir.path().join(format!("{DIRECT_SEND_OUTBOX_FILE}-wal"));

    let crash_dir = tempfile::tempdir().expect("crash tempdir");
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        conn.pragma_update(None, "cache_size", 1i64)
            .expect("small cache_size");
        conn.execute_batch("BEGIN IMMEDIATE;").expect("begin tx");
        conn.execute(
            "INSERT INTO obligations (
                 recipient, request_id, logical_id, payload,
                 deliver_until_ms, first_seen_ms, retry_count,
                 next_retry_at_ms, last_error, options_json,
                 last_real_attempt_wall_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, NULL, '{}', NULL)",
            rusqlite::params![
                hex::encode(peer.as_bytes()),
                hex::encode(uncommitted_rid),
                "g2-atom-uncommitted",
                vec![0xCCu8; 32 * 1024],
                (NOW + 60_000) as i64,
                NOW as i64,
            ],
        )
        .expect("uncommitted insert");
        conn.execute(
            "DELETE FROM obligations WHERE request_id = ?1",
            rusqlite::params![hex::encode(committed_rid)],
        )
        .expect("uncommitted delete");

        assert!(
            wal_path.exists(),
            "hot WAL must exist during uncommitted tx"
        );
        std::fs::copy(&db_path, crash_dir.path().join(DIRECT_SEND_OUTBOX_FILE)).expect("copy db");
        std::fs::copy(
            &wal_path,
            crash_dir
                .path()
                .join(format!("{DIRECT_SEND_OUTBOX_FILE}-wal")),
        )
        .expect("copy hot wal");
    }

    let crash_reopened = outbox_in(&crash_dir);
    crash_reopened
        .load(NOW)
        .await
        .expect("reopen from hot WAL crash snapshot");
    let held = crash_reopened.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].request_id, hex::encode(committed_rid));
    assert_eq!(held[0].retry_count, 1);
    assert_eq!(held[0].last_error.as_deref(), Some("timeout"));
    assert_eq!(
        status(&crash_reopened, peer, &settled_rid).await.status,
        "cancelled"
    );
    assert_eq!(
        status(&crash_reopened, peer, &uncommitted_rid).await.status,
        "unknown"
    );

    #[cfg(unix)]
    {
        std::mem::forget(outbox);
        assert!(
            std::fs::metadata(&wal_path).is_ok_and(|m| m.len() > 0),
            "WAL remains hot after forgetting connection"
        );
        let reopened = outbox_in(&dir);
        reopened.load(NOW).await.expect("reopen over hot WAL");
        let held = reopened.snapshot().await;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].request_id, hex::encode(committed_rid));
        assert_eq!(held[0].retry_count, 1);
        assert_eq!(held[0].last_error.as_deref(), Some("timeout"));
        assert_eq!(
            status(&reopened, peer, &settled_rid).await.status,
            "cancelled"
        );
        assert_eq!(
            status(&reopened, peer, &uncommitted_rid).await.status,
            "unknown"
        );
    }
    #[cfg(not(unix))]
    drop(outbox);
}

#[tokio::test]
async fn d20_g2_legacy_json_migration_once_and_crash_before_rename() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let wall_now = now_unix_ms();

    let held_ob = {
        let mut o = obligation("mig-held", peer, wall_now + 3_600_000);
        o.payload = b"legacy payload".to_vec();
        o.retry_count = 3;
        o.last_error = Some("timeout".to_string());
        o.options.stop_fallback_on_raw_error = true;
        o
    };
    let cancel_after_ob = obligation("mig-cancel-after-import", peer, wall_now + 3_600_000);
    let held_rid = request_id_for("mig-held", peer);
    let cancel_after_rid = request_id_for("mig-cancel-after-import", peer);
    let done_rid = request_id_for("mig-done", peer);
    let failed_rid = request_id_for("mig-failed", peer);
    let attempt_rid = request_id_for("mig-attempted", peer);

    let mut legacy_map: OutboxMap<DirectSendObligation> = HashMap::new();
    legacy_map.insert(
        held_ob.recipient.clone(),
        vec![held_ob.clone(), cancel_after_ob.clone()],
    );
    let outbox_bytes = DirectSendObligation::encode(&legacy_map).expect("encode legacy outbox");

    let mut legacy_ledger = TerminalLedger::default();
    legacy_ledger.record(
        done_rid,
        DirectSendTerminal::Delivered,
        digest_of(b"done bytes"),
        wall_now,
    );
    legacy_ledger.record(
        failed_rid,
        DirectSendTerminal::failed("recipient_rejected"),
        digest_of(b"failed bytes"),
        wall_now,
    );
    legacy_ledger.note_attempt(
        attempt_rid,
        &hex::encode(peer.as_bytes()),
        digest_of(b"attempted bytes"),
        wall_now,
    );
    legacy_ledger.note_machine(&attempt_rid, peer_machine());
    let outcomes_bytes =
        serde_json::to_vec(&legacy_ledger.to_file()).expect("encode legacy outcomes");

    let legacy_outbox_path = dir.path().join(DIRECT_SEND_OUTBOX_LEGACY_FILE);
    let legacy_outcomes_path = dir.path().join(DIRECT_SEND_OUTCOMES_FILE);
    std::fs::write(&legacy_outbox_path, &outbox_bytes).expect("write legacy outbox");
    std::fs::write(&legacy_outcomes_path, &outcomes_bytes).expect("write legacy outcomes");

    {
        let crashed = outbox_in(&dir);
        crashed.set_skip_migration_rename_for_test(true);
        crashed
            .load(100)
            .await
            .expect("first migration pass commits import and marker");
        assert!(legacy_outbox_path.exists(), "not renamed before crash");
        assert!(legacy_outcomes_path.exists(), "not renamed before crash");
        assert_eq!(crashed.snapshot().await.len(), 2);
        assert_eq!(
            crashed.cancel(&peer, &cancel_after_rid).await,
            CancelOutcome::Cancelled
        );
    }

    let extra_before_retry = obligation("mig-never-reimport", peer, wall_now + 3_600_000);
    legacy_map
        .entry(extra_before_retry.recipient.clone())
        .or_default()
        .push(extra_before_retry);
    std::fs::write(
        &legacy_outbox_path,
        DirectSendObligation::encode(&legacy_map).expect("rewrite legacy outbox"),
    )
    .expect("rewrite legacy outbox");

    {
        let migrated = outbox_in(&dir);
        migrated
            .load(200)
            .await
            .expect("second start skips re-import and retries rename");
        assert!(!legacy_outbox_path.exists());
        assert!(!legacy_outcomes_path.exists());
        assert!(dir
            .path()
            .join(format!("{DIRECT_SEND_OUTBOX_LEGACY_FILE}.migrated-200"))
            .exists());
        assert!(dir
            .path()
            .join(format!("{DIRECT_SEND_OUTCOMES_FILE}.migrated-200"))
            .exists());

        let held = migrated.snapshot().await;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].request_id, hex::encode(held_rid));
        assert_eq!(held[0].payload, b"legacy payload");
        assert_eq!(held[0].retry_count, 3);
        assert_eq!(held[0].last_error.as_deref(), Some("timeout"));
        assert!(held[0].options.stop_fallback_on_raw_error);
        assert_eq!(
            status(&migrated, peer, &cancel_after_rid).await.status,
            "cancelled"
        );

        let r_done = status(&migrated, peer, &done_rid).await;
        assert_eq!(r_done.status, "delivered");
        assert_eq!(r_done.payload_digest, Some(digest_of(b"done bytes")));
        let r_failed = status(&migrated, peer, &failed_rid).await;
        assert_eq!(r_failed.status, "failed");
        assert_eq!(r_failed.error.as_deref(), Some("recipient_rejected"));
        assert_eq!(
            migrated.terminal().only_attempted(
                &attempt_rid,
                &hex::encode(peer.as_bytes()),
                &peer_machine()
            ),
            Some(digest_of(b"attempted bytes"))
        );

        let conn = rusqlite::Connection::open(migrated.db_path()).expect("open db");
        let ob_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM obligations", [], |r| r.get(0))
            .expect("count obligations");
        let out_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM terminal_outcomes", [], |r| r.get(0))
            .expect("count outcomes");
        let att_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM attempt_records", [], |r| r.get(0))
            .expect("count attempts");
        assert_eq!(ob_count, 1);
        assert_eq!(out_count, 3);
        assert_eq!(att_count, 1);
    }

    let extra_ob = obligation("mig-should-not-import", peer, wall_now + 3_600_000);
    let mut stray_map: OutboxMap<DirectSendObligation> = HashMap::new();
    stray_map.insert(extra_ob.recipient.clone(), vec![extra_ob]);
    std::fs::write(
        &legacy_outbox_path,
        DirectSendObligation::encode(&stray_map).expect("encode stray"),
    )
    .expect("write stray json");

    let third = outbox_in(&dir);
    third.load(300).await.expect("third load ignores json");
    assert_eq!(third.snapshot().await.len(), 1);
    assert_eq!(third.snapshot().await[0].logical_id, "mig-held");
    assert!(
        !legacy_outbox_path.exists()
            && dir
                .path()
                .join(format!("{DIRECT_SEND_OUTBOX_LEGACY_FILE}.migrated-300"))
                .exists(),
        "leftover legacy json is moved aside without importing once marker is set"
    );
}

#[tokio::test]
async fn d20_g2_corrupt_or_bad_version_db_is_moved_aside_and_starts_empty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join(DIRECT_SEND_OUTBOX_FILE);
    let legacy_path = dir.path().join(DIRECT_SEND_OUTBOX_LEGACY_FILE);
    assert_ne!(
        store::aside_corrupt_path(&db_path, 77),
        store::aside_corrupt_path(&legacy_path, 77),
        "db and legacy json corrupt aside paths must not collide"
    );
    std::fs::write(&db_path, b"not a sqlite db at all").expect("write garbage db");
    let wal_path = dir.path().join(format!("{DIRECT_SEND_OUTBOX_FILE}-wal"));
    std::fs::write(&wal_path, b"garbage wal").expect("write garbage wal");

    let outbox = outbox_in(&dir);
    let err = outbox
        .load(77)
        .await
        .expect_err("corrupt db error is reported");
    assert!(err.contains("moved aside"), "{err}");
    assert!(store::aside_corrupt_path(&db_path, 77).exists());
    assert!(
        std::fs::read(&wal_path).ok().as_deref() != Some(b"garbage wal".as_slice()),
        "stale garbage wal must not remain active"
    );
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(
        outbox
            .enqueue(
                obligation("after-corrupt-db", agent(2), NOW + 60_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );
    drop(outbox);

    {
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        conn.pragma_update(None, "user_version", 99i32)
            .expect("bump user_version");
    }
    let outbox2 = outbox_in(&dir);
    let err2 = outbox2
        .load(88)
        .await
        .expect_err("bad schema version reported");
    assert!(err2.contains("moved aside"), "{err2}");
    assert!(store::aside_corrupt_path(&db_path, 88).exists());
    assert!(outbox2.snapshot().await.is_empty());
    assert_eq!(
        outbox2
            .enqueue(
                obligation("after-bad-ver", agent(2), NOW + 60_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );

    let comp_dir = tempfile::tempdir().expect("companion tempdir");
    let comp_db = comp_dir.path().join(DIRECT_SEND_OUTBOX_FILE);
    let comp_wal = comp_dir
        .path()
        .join(format!("{DIRECT_SEND_OUTBOX_FILE}-wal"));
    let comp_shm = comp_dir
        .path()
        .join(format!("{DIRECT_SEND_OUTBOX_FILE}-shm"));
    std::fs::write(&comp_db, b"corrupt").expect("write db");
    std::fs::write(&comp_wal, b"stale wal").expect("write wal");
    std::fs::write(&comp_shm, b"stale shm").expect("write shm");
    let moved = store::move_db_aside(&comp_db, 99);
    assert_eq!(
        moved,
        comp_dir
            .path()
            .join(format!("{DIRECT_SEND_OUTBOX_FILE}.corrupt-99"))
    );
    assert!(moved.exists());
    assert!(comp_dir
        .path()
        .join(format!("{DIRECT_SEND_OUTBOX_FILE}.corrupt-99-wal"))
        .exists());
    assert!(comp_dir
        .path()
        .join(format!("{DIRECT_SEND_OUTBOX_FILE}.corrupt-99-shm"))
        .exists());
    assert!(!comp_wal.exists() && !comp_shm.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn d20_g2_db_file_mode_is_0600_and_non_corrupt_open_errors_keep_db() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join(DIRECT_SEND_OUTBOX_FILE);
    {
        let outbox = outbox_in(&dir);
        assert_eq!(
            outbox
                .enqueue(
                    obligation("mode-check", agent(2), NOW + 60_000),
                    no_record()
                )
                .await,
            EnqueueOutcome::Queued
        );
        let mode = std::fs::metadata(&db_path)
            .expect("db metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let wal_path = dir.path().join(format!("{DIRECT_SEND_OUTBOX_FILE}-wal"));
        if wal_path.exists() {
            let wal_mode = std::fs::metadata(&wal_path)
                .expect("wal metadata")
                .permissions()
                .mode();
            assert_eq!(wal_mode & 0o777, 0o600);
        }
    }

    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
    if std::fs::OpenOptions::new()
        .read(true)
        .open(&db_path)
        .is_err()
    {
        let outbox2 = outbox_in(&dir);
        let err = outbox2
            .load(99)
            .await
            .expect_err("permission denied is reported");
        assert!(
            !err.contains("moved aside"),
            "permission error must not move db aside: {err}"
        );
        assert!(db_path.exists(), "db must stay in place");
        assert!(!store::aside_corrupt_path(&db_path, 99).exists());
    }
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");

    {
        let locker = rusqlite::Connection::open(&db_path).expect("open locker");
        locker
            .execute_batch(
                "PRAGMA locking_mode = EXCLUSIVE;
                 BEGIN EXCLUSIVE;
                 UPDATE obligations SET retry_count = retry_count;",
            )
            .expect("acquire exclusive lock");
        let busy_outbox = outbox_in(&dir);
        busy_outbox.set_busy_timeout_ms_for_test(50);
        let err = busy_outbox
            .load(101)
            .await
            .expect_err("busy db error is reported");
        assert!(
            !err.contains("moved aside"),
            "busy error must not move db aside: {err}"
        );
        assert!(db_path.exists(), "busy db must stay in place");
        assert!(!store::aside_corrupt_path(&db_path, 101).exists());
    }

    let recovered = outbox_in(&dir);
    recovered
        .load(102)
        .await
        .expect("reopen succeeds once error clears");
    let held = recovered.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].logical_id, "mode-check");
}

#[tokio::test]
async fn d20_g2_enqueue_is_cancel_safe_after_commit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let ob = obligation("cancel-safe-enqueue", peer, NOW + 60_000);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (proceed_tx, proceed_rx) = std::sync::mpsc::channel();
    outbox.set_after_enqueue_commit_hook_for_test((entered_tx, proceed_rx));

    let dropped_after_commit = tokio::select! {
        _ = outbox.enqueue(ob.clone(), no_record()) => false,
        res = entered_rx => res.is_ok(),
    };
    assert!(
        dropped_after_commit,
        "caller future must be dropped after SQLite commit"
    );
    let _ = proceed_tx.send(());

    assert_eq!(
        outbox.enqueue(ob.clone(), no_record()).await,
        EnqueueOutcome::AlreadyQueued {
            deliver_until_ms: ob.deliver_until_ms
        }
    );
    let held = outbox.snapshot().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].request_id, ob.request_id);

    let conn = rusqlite::Connection::open(outbox.db_path()).expect("open db");
    let db_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM obligations", [], |r| r.get(0))
        .expect("count obligations");
    assert_eq!(db_count, 1);
}

#[tokio::test]
async fn d20_g2_load_skips_bad_and_over_cap_rows_without_moving_db_aside() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let wall_now = now_unix_ms();

    let db_path = {
        let before = outbox_in(&dir);
        for i in 0..DIRECT_SEND_OUTBOX_CAPS.per_partition {
            let mut ob = obligation(&format!("in-cap-{i}"), peer, wall_now + 60_000);
            ob.first_seen_ms = wall_now + i as u64;
            assert_eq!(
                before.enqueue(ob, no_record()).await,
                EnqueueOutcome::Queued
            );
        }
        before.db_path().to_path_buf()
    };

    {
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        for extra in 0..2u64 {
            let ob = obligation(&format!("overflow-{extra}"), peer, wall_now + 60_000);
            conn.execute(
                "INSERT INTO obligations (
                     recipient, request_id, logical_id, payload,
                     deliver_until_ms, first_seen_ms, retry_count,
                     next_retry_at_ms, last_error, options_json,
                     last_real_attempt_wall_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, NULL, '{}', NULL)",
                rusqlite::params![
                    &ob.recipient,
                    &ob.request_id,
                    &ob.logical_id,
                    &ob.payload,
                    ob.deliver_until_ms as i64,
                    (wall_now + 10_000 + extra) as i64,
                ],
            )
            .expect("insert overflow row");
        }
        conn.execute(
            "INSERT INTO obligations (
                 recipient, request_id, logical_id, payload,
                 deliver_until_ms, first_seen_ms, retry_count,
                 next_retry_at_ms, last_error, options_json,
                 last_real_attempt_wall_ms
             ) VALUES ('not-hex', 'bad-rid', 'bad', X'00', 1, 1, 0, 0, NULL, '{bad json', NULL)",
            [],
        )
        .expect("insert invalid obligation row");
        conn.execute(
            "INSERT INTO terminal_outcomes (
                 request_id, status, error, payload_digest, recorded_at_ms, seq
             ) VALUES (X'01', 'invalid_status', NULL, X'02', ?1, 999)",
            rusqlite::params![wall_now as i64],
        )
        .expect("insert invalid outcome row");
        conn.execute(
            "INSERT INTO attempt_records (
                 request_id, recipient, digests_json, machines_json, last_ms
             ) VALUES (X'01', 'not-hex', '[]', '[]', ?1)",
            rusqlite::params![wall_now as i64],
        )
        .expect("insert invalid attempt row");
    }

    let after = outbox_in(&dir);
    after
        .load(500)
        .await
        .expect("bad and overflow rows skipped without moving db aside");
    assert!(!store::aside_corrupt_path(&db_path, 500).exists());
    let held = after.snapshot().await;
    assert_eq!(held.len(), DIRECT_SEND_OUTBOX_CAPS.per_partition);
    assert!(held.iter().all(|o| o.logical_id.starts_with("in-cap-")));
}

#[tokio::test]
async fn d20_g2_enqueue_preserves_recipient_last_real_attempt_wall_ms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rid1 = request_id_for("preserve-attempt-1", peer);
    let rid2 = request_id_for("preserve-attempt-2", peer);
    let deadline = NOW + 20_000_000;

    {
        let before = outbox_in(&dir);
        assert_eq!(
            before
                .enqueue(
                    obligation("preserve-attempt-1", peer, deadline),
                    no_record()
                )
                .await,
            EnqueueOutcome::Queued
        );
        let transport = ScriptedTransport::with(vec![Err(timeout())]);
        before.step(at(NOW, 0), &pinned, &transport).await;
        assert_eq!(transport.calls(), 1);

        assert_eq!(
            before
                .enqueue(
                    obligation("preserve-attempt-2", peer, deadline),
                    no_record()
                )
                .await,
            EnqueueOutcome::Queued
        );
        assert_eq!(before.cancel(&peer, &rid1).await, CancelOutcome::Cancelled);

        let conn = rusqlite::Connection::open(before.db_path()).expect("open db");
        let persisted_wall: Option<i64> = conn
            .query_row(
                "SELECT last_real_attempt_wall_ms FROM obligations WHERE request_id = ?1",
                rusqlite::params![hex::encode(rid2)],
                |r| r.get(0),
            )
            .expect("query last_real_attempt_wall_ms");
        assert_eq!(persisted_wall, Some(NOW as i64));
    }

    let restart_wall = NOW + 600_000;
    let after = outbox_in(&dir);
    after.load_at(at(restart_wall, 0)).await.expect("reopen");
    let transport = ScriptedTransport::with(vec![Err(timeout())]);
    transport.offline.store(true, Ordering::SeqCst);
    let due = after.snapshot().await[0].next_retry_at_ms;
    after
        .step(at(restart_wall + due, due), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        0,
        "persisted last_real_attempt_wall_ms still gates offline recipient after restart"
    );
}

#[tokio::test]
async fn d20_g2_concurrent_cancel_not_overwritten_by_expired_pass() {
    struct PausingTransport {
        started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }

    impl DirectSendTransport for PausingTransport {
        fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
            Box::pin(async { false })
        }

        fn send(
            &self,
            _recipient: AgentId,
            _payload: Vec<u8>,
            _config: DmSendConfig,
            _budget: Duration,
        ) -> TransportFuture<'_, Result<(), DmError>> {
            let started = self.started.lock().expect("started lock").take();
            let release = self.release.lock().expect("release lock").take();
            Box::pin(async move {
                if let Some(tx) = started {
                    let _ = tx.send(());
                }
                if let Some(rx) = release {
                    let _ = rx.await;
                }
                Ok(())
            })
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(2);
    let expiring_rid = request_id_for("race-expiring", peer);
    let sending_rid = request_id_for("race-sending", peer);
    assert_eq!(
        outbox
            .enqueue(obligation("race-expiring", peer, NOW), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox
            .enqueue(obligation("race-sending", peer, NOW + 60_000), no_record())
            .await,
        EnqueueOutcome::Queued
    );

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let transport = std::sync::Arc::new(PausingTransport {
        started: std::sync::Mutex::new(Some(started_tx)),
        release: std::sync::Mutex::new(Some(release_rx)),
    });

    let step_task = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        tokio::spawn(async move {
            outbox.step(at(NOW, 0), &unknown, transport.as_ref()).await;
        })
    };

    started_rx.await.expect("send started");
    assert_eq!(
        outbox.cancel(&peer, &expiring_rid).await,
        CancelOutcome::Cancelled
    );
    let _ = release_tx.send(());
    step_task.await.expect("step completes");

    assert_eq!(
        status(&outbox, peer, &sending_rid).await.status,
        "delivered"
    );
    assert_eq!(
        status(&outbox, peer, &expiring_rid).await.status,
        "cancelled",
        "expired outcome from pass must not overwrite concurrent cancel"
    );

    let reopened = outbox_in(&dir);
    reopened.load(NOW + 1_000).await.expect("reopen");
    assert_eq!(
        status(&reopened, peer, &expiring_rid).await.status,
        "cancelled"
    );
}

#[tokio::test]
async fn d20_g2_dedup_conflict_caps_and_outcome_prune_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let wall_now = now_unix_ms();

    {
        let before = outbox_in(&dir);
        let ob = obligation("g2-idem-1", peer, wall_now + 60_000);
        assert_eq!(
            before.enqueue(ob, no_record()).await,
            EnqueueOutcome::Queued
        );
        let done = obligation("g2-old-done", peer, wall_now + 60_000);
        assert_eq!(
            before.enqueue(done, no_record()).await,
            EnqueueOutcome::Queued
        );
        let transport = ScriptedTransport::with(vec![Err(timeout()), Ok(())]);
        before.step(at(wall_now, 0), &pinned, &transport).await;

        let conn = rusqlite::Connection::open(before.db_path()).expect("open db");
        let stale_rid = request_id_for("g2-stale-outcome", peer);
        let stale_ts = wall_now.saturating_sub(DIRECT_SEND_OUTCOMES_KEEP_MS + 60_000);
        conn.execute(
            "INSERT INTO terminal_outcomes (request_id, status, error, payload_digest, recorded_at_ms, seq)
             VALUES (?1, 'expired', NULL, ?2, ?3, 9999)",
            rusqlite::params![
                stale_rid.as_slice(),
                digest_of(b"stale").as_slice(),
                stale_ts as i64,
            ],
        )
        .expect("insert stale outcome");
    }

    let after = outbox_in(&dir);
    after.load(wall_now).await.expect("reload");

    let stale_rid = request_id_for("g2-stale-outcome", peer);
    assert_eq!(status(&after, peer, &stale_rid).await.status, "unknown");
    {
        let conn = rusqlite::Connection::open(after.db_path()).expect("open db");
        let remaining: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM terminal_outcomes WHERE request_id = ?1",
                rusqlite::params![stale_rid.as_slice()],
                |r| r.get(0),
            )
            .expect("query stale outcome");
        assert_eq!(remaining, 0);
    }

    let repeat = obligation("g2-idem-1", peer, wall_now + 90_000);
    assert_eq!(
        after.enqueue(repeat, no_record()).await,
        EnqueueOutcome::AlreadyQueued {
            deliver_until_ms: wall_now + 60_000
        }
    );
    let mut conflict = obligation("g2-idem-1", peer, wall_now + 60_000);
    conflict.payload = b"different bytes".to_vec();
    assert_eq!(
        after.enqueue(conflict, no_record()).await,
        EnqueueOutcome::Conflict
    );

    for i in 1..DIRECT_SEND_OUTBOX_CAPS.per_partition {
        assert_eq!(
            after
                .enqueue(
                    obligation(&format!("g2-cap-{i}"), peer, wall_now + 60_000),
                    no_record()
                )
                .await,
            EnqueueOutcome::Queued
        );
    }
    assert_eq!(
        after
            .enqueue(
                obligation("g2-cap-overflow", peer, wall_now + 60_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Full
    );
    assert_eq!(
        after.snapshot().await.len(),
        DIRECT_SEND_OUTBOX_CAPS.per_partition
    );

    let blocked_dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(blocked_dir.path().join(DIRECT_SEND_OUTBOX_FILE)).expect("blocker dir");
    let blocked_outbox = outbox_in(&blocked_dir);
    assert!(matches!(
        blocked_outbox
            .enqueue(
                obligation("blocked-db", peer, wall_now + 60_000),
                no_record()
            )
            .await,
        EnqueueOutcome::WriteFailed(_)
    ));
    assert!(blocked_outbox.snapshot().await.is_empty());
}

/// #2454: a history store, and the outbound row of a queued send `pending`
/// in it, as the route writes it at accept.
fn issue2454_history(
    dir: &tempfile::TempDir,
    peer: AgentId,
    rid: [u8; 16],
) -> (crate::history::HistoryService, [u8; 32]) {
    let service = crate::history::HistoryService::start(
        &crate::history::HistoryConfig {
            enabled: true,
            db_path: Some(dir.path().join("history.db")),
            ..crate::history::HistoryConfig::default()
        },
        dir.path(),
    )
    .expect("history");
    let msg_id = issue2454_insert_sent(&service.handle(), peer, rid);
    (service, msg_id)
}

fn issue2454_insert_sent(
    history: &crate::history::HistoryHandle,
    peer: AgentId,
    rid: [u8; 16],
) -> [u8; 32] {
    let record = crate::history::HistoryRecord {
        msg_id: crate::history::HistoryRecord::compute_local_send_msg_id(&rid, b"hello"),
        scope: crate::history::Scope::Dm(hex::encode(peer.as_bytes())),
        author_agent: Some(hex::encode(agent(1).as_bytes())),
        author_machine: None,
        author_pubkey: None,
        sent_at_ms: 1_000,
        seen_at_ms: 1_000,
        direction: crate::history::Direction::Outbound,
        content_type: "text/plain".into(),
        payload: b"hello".to_vec(),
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
    let msg_id = record.msg_id;
    history.record_outbound_dm(record, rid, crate::history::OutboundDmWrite::Queue);
    msg_id
}

/// #2454: the row's state once it equals `want`, or the last one read.
async fn issue2454_state_until(
    history: &crate::history::HistoryHandle,
    msg_id: [u8; 32],
    want: crate::history::DmDeliveryState,
) -> Option<crate::history::DmDeliveryState> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let state = history
            .store()
            .dm_delivery_states(&[msg_id])
            .expect("states")
            .get(&msg_id)
            .copied();
        if state == Some(want) || Instant::now() >= deadline {
            return state;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// #2454: a queued send that passes its deadline reads `expired` in history.
#[tokio::test]
async fn issue2454_expired_queued_send_reads_expired_in_history() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-2454-expired", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    outbox
        .enqueue(
            obligation("order-2454-expired", peer, NOW + 500),
            no_record(),
        )
        .await;
    outbox
        .step(at(NOW + 500, 0), &unknown, &ScriptedTransport::default())
        .await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Expired).await,
        Some(DmDeliveryState::Expired)
    );
}

/// #2454: a retryable error keeps the queued send `pending`; the later
/// delivery reads `delivered`.
#[tokio::test]
async fn issue2454_queued_send_delivered_later_reads_delivered_in_history() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-2454-later", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    outbox
        .enqueue(
            obligation("order-2454-later", peer, NOW + 60_000),
            no_record(),
        )
        .await;
    let transport = ScriptedTransport::with(vec![Err(timeout())]);
    outbox.step(at(NOW, 100), &unknown, &transport).await;
    let held = outbox.snapshot().await;
    assert_eq!(held.len(), 1, "held for a retry");
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Pending).await,
        Some(DmDeliveryState::Pending)
    );
    let due = held[0].next_retry_at_ms;
    outbox.step(at(NOW + due, due), &unknown, &transport).await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Delivered).await,
        Some(DmDeliveryState::Delivered)
    );
}

/// #2454 review F: a queued send the recipient refuses reads `failed`.
#[tokio::test]
async fn issue2454_failed_queued_send_reads_failed_in_history() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-2454-failed", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    outbox
        .enqueue(
            obligation("order-2454-failed", peer, NOW + 60_000),
            no_record(),
        )
        .await;
    let transport = ScriptedTransport::with(vec![Err(DmError::IdempotencyConflict(
        "bound to other bytes".to_string(),
    ))]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "failed");
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Failed).await,
        Some(DmDeliveryState::Failed)
    );
}

/// #2454 review F: a late ACK after expiry (`delivered_late`) reads
/// `delivered`.
#[tokio::test]
async fn issue2454_late_ack_after_expiry_reads_delivered_in_history() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-2454-late", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    outbox
        .enqueue(
            obligation("order-2454-late", peer, NOW + 1_000),
            no_record(),
        )
        .await;
    attempt_once(&outbox, NOW, 0).await;
    outbox
        .step(
            at(NOW + 1_000, 1_000),
            &unknown,
            &ScriptedTransport::default(),
        )
        .await;
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Expired).await,
        Some(DmDeliveryState::Expired)
    );
    assert!(outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered_late");
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Delivered).await,
        Some(DmDeliveryState::Delivered)
    );
}

/// #2454 review F: a cancelled queued send reads `failed` (there is no
/// `cancelled` state); a late ACK after the cancel still reads `delivered`.
#[tokio::test]
async fn issue2454_cancelled_queued_send_reads_failed_in_history() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-2454-cancel", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    outbox
        .enqueue(
            obligation("order-2454-cancel", peer, NOW + 60_000),
            no_record(),
        )
        .await;
    attempt_once(&outbox, NOW, 0).await;
    assert_eq!(outbox.cancel(&peer, &rid).await, CancelOutcome::Cancelled);
    assert_eq!(status(&outbox, peer, &rid).await.status, "cancelled");
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Failed).await,
        Some(DmDeliveryState::Failed)
    );
    assert!(outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Delivered).await,
        Some(DmDeliveryState::Delivered)
    );
}

#[tokio::test]
async fn queued_pending_approval_outbox_records_pending_approval_and_late_ack_delivers() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-pending-approval", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    outbox
        .enqueue(
            obligation("order-pending-approval", peer, NOW + 60_000),
            no_record(),
        )
        .await;
    let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
        reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
    })]);
    outbox.step(at(NOW, 0), &pinned, &transport).await;
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "pending");
    assert_eq!(receipt.error, None);
    assert_eq!(
        receipt.reason.as_deref(),
        Some(crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL)
    );
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::PendingApproval).await,
        Some(DmDeliveryState::PendingApproval)
    );
    assert!(outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Delivered).await,
        Some(DmDeliveryState::Delivered)
    );
}

#[tokio::test]
async fn other_recipient_rejected_reasons_stay_failed_in_history() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("order-unverified-reject", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    outbox
        .enqueue(
            obligation("order-unverified-reject", peer, NOW + 60_000),
            no_record(),
        )
        .await;
    let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
        reason: "reject_unverified_sender".to_string(),
    })]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    let receipt = status(&outbox, peer, &rid).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some("recipient_rejected"));
    assert_eq!(receipt.reason.as_deref(), Some("reject_unverified_sender"));
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Failed).await,
        Some(DmDeliveryState::Failed)
    );
}

/// WHY: expiring a held send past `deliver_until_ms` must emit one WARN line with logical id, 8-hex recipient prefix, attempt count, and last_error, without leaking payload bytes or full recipient id.
#[tokio::test]
async fn d20_expiry_emits_warn_with_fields_and_no_payload() {
    #[derive(Clone, Default)]
    struct LogSink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for LogSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log sink").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
        type Writer = LogSink;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = AgentId([0xab; 32]);
    let peer_hex = hex::encode(peer.as_bytes());
    let peer_prefix = &peer_hex[..8];
    let logical_id = "d20-expire-warn-1";
    let rid = request_id_for(logical_id, peer);
    let rid_hex = hex::encode(rid);
    let secret = b"secret-payload-never-log";
    let mut entry = obligation(logical_id, peer, NOW + 60_000);
    entry.payload = secret.to_vec();
    assert_eq!(
        outbox.enqueue(entry, no_record()).await,
        EnqueueOutcome::Queued
    );

    let transport = ScriptedTransport::with(vec![Err(timeout())]);
    transport.offline.store(true, Ordering::SeqCst);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 1);
    let first_due = outbox.snapshot().await[0].next_retry_at_ms;
    outbox
        .step(at(NOW + first_due, first_due), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 1);
    assert_eq!(outbox.snapshot().await[0].retry_count, 2);

    let sink = LogSink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    outbox
        .step(at(NOW + 60_000, 60_000), &unknown, &transport)
        .await;
    drop(guard);

    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");

    let logs = String::from_utf8_lossy(&sink.0.lock().expect("log sink")).into_owned();
    let warn_lines: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("expired past deliver_until_ms"))
        .collect();
    assert_eq!(warn_lines.len(), 1, "expected one expiry WARN line: {logs}");
    let line = warn_lines[0];
    assert!(line.contains("WARN"), "expected WARN level: {line}");
    assert!(
        line.contains(&format!("logical_id={logical_id}")),
        "expected logical_id: {line}"
    );
    assert!(
        line.contains(&format!("request_id={rid_hex}")),
        "expected hex request_id: {line}"
    );
    assert!(
        line.contains(&format!("recipient={peer_prefix}")),
        "expected 8-hex recipient prefix: {line}"
    );
    assert!(
        !line.contains(&peer_hex),
        "must not log full recipient id: {line}"
    );
    assert!(
        line.contains("retry_count=2"),
        "expected attempt/skip count: {line}"
    );
    assert!(
        line.contains("last_error=peer_likely_offline"),
        "expected last_error: {line}"
    );
    assert!(
        !logs.contains("secret-payload-never-log"),
        "must not log payload bytes: {logs}"
    );
}

#[tokio::test]
async fn transient_sender_network_errors_are_retryable_and_deliver_on_recovery() {
    for (label, err, expected_code) in [
        (
            "no-conn",
            DmError::NoConnectivity("sender offline".to_string()),
            "no_connectivity",
        ),
        (
            "pub-fail",
            DmError::PublishFailed("transient transport failure".to_string()),
            "publish_failed",
        ),
    ] {
        assert!(is_retryable(&err), "{label} must be retryable");
        let dir = tempfile::tempdir().expect("tempdir");
        let outbox = outbox_in(&dir);
        let peer = agent(2);
        let rid = request_id_for(label, peer);
        outbox
            .enqueue(obligation(label, peer, NOW + 60_000), no_record())
            .await;

        let transport = ScriptedTransport::with(vec![Err(err), Ok(())]);
        outbox.step(at(NOW, 0), &unknown, &transport).await;
        let held = outbox.snapshot().await;
        assert_eq!(held.len(), 1, "{label}: obligation must stay held");
        assert_eq!(held[0].last_error.as_deref(), Some(expected_code));
        assert_eq!(status(&outbox, peer, &rid).await.status, "queued");

        let due = held[0].next_retry_at_ms;
        outbox.step(at(NOW + due, due), &unknown, &transport).await;
        assert!(outbox.snapshot().await.is_empty());
        assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");
    }
}

#[test]
fn non_retryable_errors_stay_terminal() {
    let terminal = [
        DmError::RecipientRejected {
            reason: "reject_blocked".to_string(),
        },
        DmError::RecipientPairingDenied {
            denial: crate::key_move::PairingDenial::BindingRevoked,
        },
        DmError::RecipientMachineRevoked {
            machine: peer_machine(),
        },
        DmError::IdempotencyConflict("different bytes".to_string()),
        DmError::RecipientUpgradeRequired {
            capability: "durable_ack",
        },
        DmError::RecipientCapabilityUnavailable {
            capability: "durable_ack",
        },
        DmError::PayloadTooLarge {
            len: 100,
            max: 50,
            limit: crate::dm::DmPayloadLimit::LocalGossip,
        },
        DmError::EnvelopeConstruction("bad key".to_string()),
    ];
    for err in &terminal {
        assert!(!is_retryable(err), "{err:?} must remain non-retryable");
    }
}

fn test_discovered_agent(agent_id: AgentId, machine_id: MachineId) -> crate::DiscoveredAgent {
    let now = now_unix_ms() / 1_000;
    crate::DiscoveredAgent {
        agent_id,
        machine_id,
        user_id: None,
        addresses: Vec::new(),
        announced_at: now,
        last_seen: now,
        machine_public_key: Vec::new(),
        nat_type: None,
        can_receive_direct: None,
        is_relay: None,
        is_coordinator: None,
        reachable_via: Vec::new(),
        relay_candidates: Vec::new(),
        self_name: None,
        cert_digest: None,
        cert_not_after: None,
        agent_certificate: None,
        agent_public_key: Vec::new(),
    }
}

#[tokio::test]
async fn peer_connected_wake_falls_back_to_discovery_cache_when_bindings_cold() {
    let (state, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("test state");
    let machine_a = MachineId([0x11; 32]);
    let machine_b = MachineId([0x22; 32]);

    let a_cold_match = AgentId([0x01; 32]);
    let a_cold_other = AgentId([0x02; 32]);
    let a_cold_zero = AgentId([0x03; 32]);
    let a_auth_override = AgentId([0x04; 32]);
    let a_auth_match = AgentId([0x05; 32]);

    {
        let discovery = state.agent.identity_discovery_cache();
        let mut cache = discovery.write().await;
        for (id, machine) in [
            (a_cold_match, machine_a),
            (a_cold_other, machine_b),
            (a_cold_zero, MachineId([0; 32])),
            // Discovery says machine_a, but authoritative binding says machine_b.
            (a_auth_override, machine_a),
        ] {
            cache.insert(id, test_discovered_agent(id, machine));
        }
    }

    let now_secs = now_unix_ms() / 1_000;
    crate::dm_inbox::record_authenticated_machine_binding(
        &state.agent.authenticated_machine_bindings(),
        a_auth_override,
        machine_b,
        now_secs,
    )
    .await;
    crate::dm_inbox::record_authenticated_machine_binding(
        &state.agent.authenticated_machine_bindings(),
        a_auth_match,
        machine_a,
        now_secs,
    )
    .await;

    let transport = AgentDirectSendTransport(&state);
    let held: HashSet<AgentId> = [
        a_cold_match,
        a_cold_other,
        a_cold_zero,
        a_auth_override,
        a_auth_match,
    ]
    .into_iter()
    .collect();

    assert_eq!(
        transport.agents_on_machine(machine_a, &held, 10).await,
        vec![a_auth_match, a_cold_match],
        "warm binding match precedes cold discovery fallback; warm binding overrides stale discovery; zero machine ignored"
    );

    assert_eq!(
        transport.agents_on_machine(machine_a, &held, 1).await,
        vec![a_auth_match],
        "authenticated binding is kept ahead of lower-AgentId discovery fallback when truncated"
    );

    assert_eq!(
        transport
            .agents_on_machine(MachineId([0; 32]), &held, 10)
            .await,
        Vec::<AgentId>::new(),
        "zero machine_id never matches discovery fallback"
    );
}

#[tokio::test]
async fn agents_on_machine_prioritizes_authenticated_bindings_over_discovery_above_limit() {
    let (state, _dir) = crate::server::routes::named_groups::tests::secure_endpoint_test_state()
        .await
        .expect("test state");
    let machine_a = MachineId([0x33; 32]);
    let now_secs = now_unix_ms() / 1_000;

    // Lower AgentIds only in discovery cache; higher AgentIds in authenticated bindings.
    let discovery_only: Vec<AgentId> = (1u8..=20).map(|b| AgentId([b; 32])).collect();
    {
        let discovery = state.agent.identity_discovery_cache();
        let mut cache = discovery.write().await;
        for &id in &discovery_only {
            cache.insert(id, test_discovered_agent(id, machine_a));
        }
    }

    let auth_first_25: Vec<AgentId> = (0x80u8..0x99).map(|b| AgentId([b; 32])).collect();
    for &id in &auth_first_25 {
        crate::dm_inbox::record_authenticated_machine_binding(
            &state.agent.authenticated_machine_bindings(),
            id,
            machine_a,
            now_secs,
        )
        .await;
    }

    let transport = AgentDirectSendTransport(&state);

    // Case A: 20 discovery + 25 authenticated (45 > limit 32) -> all 25 auth first, then lowest 7 discovery.
    let held_a: HashSet<AgentId> = discovery_only
        .iter()
        .chain(auth_first_25.iter())
        .copied()
        .collect();
    let res_a = transport
        .agents_on_machine(machine_a, &held_a, DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT)
        .await;
    let mut expected_a = auth_first_25.clone();
    expected_a.extend_from_slice(&discovery_only[..DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT - 25]);
    assert_eq!(res_a.len(), DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT);
    assert_eq!(res_a, expected_a);

    // Case B: add 15 more authenticated (40 auth + 20 discovery = 60 > 32) -> all 32 are authenticated.
    let auth_extra_15: Vec<AgentId> = (0x99u8..0xa8).map(|b| AgentId([b; 32])).collect();
    for &id in &auth_extra_15 {
        crate::dm_inbox::record_authenticated_machine_binding(
            &state.agent.authenticated_machine_bindings(),
            id,
            machine_a,
            now_secs,
        )
        .await;
    }
    let mut all_auth = auth_first_25;
    all_auth.extend_from_slice(&auth_extra_15);
    let held_b: HashSet<AgentId> = discovery_only
        .iter()
        .chain(all_auth.iter())
        .copied()
        .collect();
    let res_b = transport
        .agents_on_machine(machine_a, &held_b, DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT)
        .await;
    assert_eq!(res_b.len(), DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT);
    assert_eq!(res_b, all_auth[..DIRECT_SEND_PEER_CONNECTED_WAKE_LIMIT]);

    // Case C: limit == 0 returns empty.
    assert!(transport
        .agents_on_machine(machine_a, &held_b, 0)
        .await
        .is_empty());
}

#[tokio::test]
async fn throttled_early_wakes_coalesce_and_fire_after_nudge_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let stranger = agent(9);
    outbox
        .enqueue(
            obligation("coalesce-1", peer, NOW + 20_000_000),
            no_record(),
        )
        .await;

    let transport = ScriptedTransport::with(vec![Err(timeout()), Err(timeout()), Ok(())]);

    let mono = 10_000u64;
    outbox
        .step(at(NOW + mono, mono), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 1);
    let scheduled_due = outbox.snapshot().await[0].next_retry_at_ms;
    assert!(scheduled_due > mono);

    // First wake fires immediately at `wake_t`, fails fast, and schedules ~5s retry.
    let wake_t = mono + 100;
    assert!(
        outbox
            .nudge_recipient(&peer, at(NOW + wake_t, wake_t))
            .await
    );
    outbox
        .step(at(NOW + wake_t, wake_t), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 2);

    // Multiple wakes inside the 2s throttle window coalesce to one pending nudge.
    assert!(
        !outbox
            .nudge_recipient(&peer, at(NOW + wake_t + 300, wake_t + 300))
            .await
    );
    assert!(
        !outbox
            .nudge_recipient(&peer, at(NOW + wake_t + 900, wake_t + 900))
            .await
    );
    // Throttled wake for an agent with no held sends stores no pending nudge.
    assert!(
        !outbox
            .nudge_recipient(&stranger, at(NOW + wake_t + 900, wake_t + 900))
            .await
    );
    {
        let pending = outbox.inner.pending_nudges();
        assert_eq!(
            pending.len(),
            1,
            "only one coalesced pending nudge for peer"
        );
        assert_eq!(
            pending.get(&hex::encode(peer.as_bytes())).copied(),
            Some(wake_t + DIRECT_SEND_NUDGE_MIN_MS)
        );
    }

    // Before the 2s window expires, step() does not fire the coalesced nudge.
    outbox
        .step(
            at(
                NOW + wake_t + DIRECT_SEND_NUDGE_MIN_MS - 1,
                wake_t + DIRECT_SEND_NUDGE_MIN_MS - 1,
            ),
            &unknown,
            &transport,
        )
        .await;
    assert_eq!(transport.calls(), 2);

    // Once the 2s window expires, step() flushes the coalesced nudge without any further wake.
    let flush_t = wake_t + DIRECT_SEND_NUDGE_MIN_MS;
    outbox
        .step(at(NOW + flush_t, flush_t), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 3);
    assert!(outbox.snapshot().await.is_empty());
    assert!(outbox.inner.pending_nudges().is_empty());
}

#[tokio::test]
async fn first_post_wake_failure_bounds_retry_delay_and_resumes_schedule_if_followup_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    outbox
        .enqueue(
            obligation("wake-cap-1", peer, NOW + 20_000_000),
            no_record(),
        )
        .await;

    let transport = ScriptedTransport::with((0..8).map(|_| Err(timeout())).collect());
    let mut mono = 0u64;
    for _ in 0..5 {
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        mono = outbox.snapshot().await[0].next_retry_at_ms;
    }
    assert_eq!(transport.calls(), 5);
    assert_eq!(outbox.snapshot().await[0].retry_count, 5);

    // Wake arrives before the scheduled step-5 retry; first post-wake failure
    // keeps retry_count (advancing to 6) but bounds the gap to <= 15s.
    let wake_t = mono.saturating_sub(50_000);
    assert!(
        outbox
            .nudge_recipient(&peer, at(NOW + wake_t, wake_t))
            .await
    );
    outbox
        .step(at(NOW + wake_t, wake_t), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 6);
    let after_wake = outbox.snapshot().await;
    assert_eq!(after_wake[0].retry_count, 6);
    let capped_delta = after_wake[0].next_retry_at_ms - wake_t;
    assert!(
        capped_delta > 0 && capped_delta <= DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS,
        "expected capped follow-up <= {DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS}ms, got {capped_delta}"
    );

    // When that bounded scheduled follow-up also fails, full step-7 backoff resumes.
    let followup_t = after_wake[0].next_retry_at_ms;
    outbox
        .step(at(NOW + followup_t, followup_t), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 7);
    let after_followup = outbox.snapshot().await;
    assert_eq!(after_followup[0].retry_count, 7);
    let step7_delta = after_followup[0].next_retry_at_ms - followup_t;
    assert!(
        (720_000..=1_080_000).contains(&step7_delta),
        "expected step-7 backoff ~900s after scheduled follow-up fails, got {step7_delta}"
    );
}

#[tokio::test]
async fn flapping_peer_rearms_wake_followup_cap_after_non_woken_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    outbox
        .enqueue(
            obligation("wake-flap-1", peer, NOW + 20_000_000),
            no_record(),
        )
        .await;

    let transport = ScriptedTransport::with((0..10).map(|_| Err(timeout())).collect());
    let mut mono = 0u64;
    for _ in 0..5 {
        outbox
            .step(at(NOW + mono, mono), &unknown, &transport)
            .await;
        mono = outbox.snapshot().await[0].next_retry_at_ms;
    }
    assert_eq!(transport.calls(), 5);
    assert_eq!(outbox.snapshot().await[0].retry_count, 5);

    // First wake: post-wake failure bounds the follow-up gap to <= 15s.
    let wake1_t = mono.saturating_sub(50_000);
    assert!(
        outbox
            .nudge_recipient(&peer, at(NOW + wake1_t, wake1_t))
            .await
    );
    outbox
        .step(at(NOW + wake1_t, wake1_t), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 6);
    let after_wake1 = outbox.snapshot().await;
    assert_eq!(after_wake1[0].retry_count, 6);
    let capped_delta1 = after_wake1[0].next_retry_at_ms - wake1_t;
    assert!(
        capped_delta1 > 0 && capped_delta1 <= DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS,
        "expected first capped follow-up <= {DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS}ms, got {capped_delta1}"
    );

    // Scheduled (non-woken) follow-up fails: full step-7 backoff resumes.
    let followup1_t = after_wake1[0].next_retry_at_ms;
    outbox
        .step(at(NOW + followup1_t, followup1_t), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 7);
    let after_followup1 = outbox.snapshot().await;
    assert_eq!(after_followup1[0].retry_count, 7);
    let step7_delta = after_followup1[0].next_retry_at_ms - followup1_t;
    assert!(
        (720_000..=1_080_000).contains(&step7_delta),
        "expected step-7 backoff ~900s after scheduled follow-up fails, got {step7_delta}"
    );

    // Peer drops and returns: second wake's first post-wake failure is capped again.
    let wake2_t = after_followup1[0].next_retry_at_ms.saturating_sub(50_000);
    assert!(
        outbox
            .nudge_recipient(&peer, at(NOW + wake2_t, wake2_t))
            .await
    );
    outbox
        .step(at(NOW + wake2_t, wake2_t), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), 8);
    let after_wake2 = outbox.snapshot().await;
    assert_eq!(after_wake2[0].retry_count, 8);
    let capped_delta2 = after_wake2[0].next_retry_at_ms - wake2_t;
    assert!(
        capped_delta2 > 0 && capped_delta2 <= DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS,
        "expected second-cycle post-wake follow-up <= {DIRECT_SEND_WAKE_FOLLOWUP_CAP_MS}ms, got {capped_delta2}"
    );
}

struct CapabilityGatedTransport {
    capability_store: Arc<crate::dm_capability::CapabilityStore>,
    attempts: AtomicUsize,
    delivered: AtomicUsize,
}

impl CapabilityGatedTransport {
    fn new(capability_store: Arc<crate::dm_capability::CapabilityStore>) -> Self {
        Self {
            capability_store,
            attempts: AtomicUsize::new(0),
            delivered: AtomicUsize::new(0),
        }
    }
}

impl DirectSendTransport for CapabilityGatedTransport {
    fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn send(
        &self,
        recipient: AgentId,
        payload: Vec<u8>,
        _config: DmSendConfig,
        _budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let result = self
            .capability_store
            .require_payload_capability(&recipient, &payload);
        if result.is_ok() {
            self.delivered.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(async move { result })
    }
}

#[tokio::test]
async fn owner_rider_dm_empty_capability_cache_retries_until_advert_arrives() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let rid = request_id_for("owner-rider-cap-retry", peer);
    let payload = [crate::dm::OWNER_RIDER_DM_PREFIX, br#"{"v":1}"#].concat();
    let mut entry = obligation("owner-rider-cap-retry", peer, NOW + 24 * 60 * 60 * 1000);
    entry.payload = payload.clone();
    assert_eq!(
        outbox.enqueue(entry, no_record()).await,
        EnqueueOutcome::Queued
    );

    let store = Arc::new(crate::dm_capability::CapabilityStore::new());
    let transport = CapabilityGatedTransport::new(Arc::clone(&store));

    // Attempt 1 with empty capability cache: must remain queued, not fail terminally.
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(transport.delivered.load(Ordering::SeqCst), 0);
    let snapshot = outbox.snapshot().await;
    assert_eq!(snapshot.len(), 1, "obligation must stay queued");
    assert_eq!(
        snapshot[0].last_error.as_deref(),
        Some("recipient_capability_pending")
    );
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");

    // Attempt 2 while cache is still empty: still queued and retried.
    let first_due = snapshot[0].next_retry_at_ms;
    outbox
        .step(at(NOW + first_due, first_due), &unknown, &transport)
        .await;
    assert_eq!(transport.attempts.load(Ordering::SeqCst), 2);
    assert_eq!(transport.delivered.load(Ordering::SeqCst), 0);
    let snapshot = outbox.snapshot().await;
    assert_eq!(snapshot.len(), 1, "obligation must remain queued");
    assert_eq!(status(&outbox, peer, &rid).await.status, "queued");

    // Recipient's verified advert arrives with OWNER_RIDER_DM_V1 -> next retry sends once.
    assert!(store.insert(
        peer,
        peer_machine(),
        crate::dm::DmCapabilities::v2_durable_gossip_ready(vec![1; 1184]),
        crate::dm_capability::now_unix_ms(),
    ));
    let second_due = snapshot[0].next_retry_at_ms;
    outbox
        .step(at(NOW + second_due, second_due), &unknown, &transport)
        .await;
    assert_eq!(transport.attempts.load(Ordering::SeqCst), 3);
    assert_eq!(transport.delivered.load(Ordering::SeqCst), 1);
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered");

    // Control: a verified advert lacking OWNER_RIDER_DM_V1 remains terminal.
    let old_peer = agent(3);
    let old_rid = request_id_for("owner-rider-cap-upgrade", old_peer);
    let mut legacy = crate::dm::DmCapabilities::v2_durable_gossip_ready(vec![1; 1184]);
    legacy.application_registry = crate::dm::CapabilityRegistry {
        version: 1,
        bits: crate::dm::CapabilityRegistry::current().bits
            & !crate::dm::CapabilityRegistry::OWNER_RIDER_DM_V1,
    };
    assert!(store.insert(
        old_peer,
        MachineId([0xa3; 32]),
        legacy,
        crate::dm_capability::now_unix_ms(),
    ));
    let mut old_entry = obligation(
        "owner-rider-cap-upgrade",
        old_peer,
        NOW + 24 * 60 * 60 * 1000,
    );
    old_entry.payload = payload;
    assert_eq!(
        outbox.enqueue(old_entry, no_record()).await,
        EnqueueOutcome::Queued
    );
    outbox
        .step(at(NOW + second_due, second_due), &unknown, &transport)
        .await;
    assert_eq!(transport.delivered.load(Ordering::SeqCst), 1);
    assert!(outbox.snapshot().await.is_empty());
    let old_receipt = status(&outbox, old_peer, &old_rid).await;
    assert_eq!(old_receipt.status, "failed");
    assert_eq!(
        old_receipt.error.as_deref(),
        Some("recipient_upgrade_required")
    );
}

#[tokio::test]
async fn direct_send_expired_emits_sse_and_ws_event() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (broadcast_tx, mut broadcast_rx) =
        tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(16);
    outbox.emit_events_to(broadcast_tx);

    let peer = AgentId([0xcd; 32]);
    let peer_hex = hex::encode(peer.as_bytes());
    let logical_id = "expire-sse-1";
    let rid = request_id_for(logical_id, peer);
    let rid_hex = hex::encode(rid);
    let mut entry = obligation(logical_id, peer, NOW + 30_000);
    entry.payload = b"secret-sse-payload".to_vec();
    assert_eq!(
        outbox.enqueue(entry, no_record()).await,
        EnqueueOutcome::Queued
    );

    let transport = ScriptedTransport::with(vec![Err(timeout())]);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), 1);
    assert!(
        broadcast_rx.try_recv().is_err(),
        "retryable attempt before deadline must not emit direct_send.expired"
    );

    outbox
        .step(at(NOW + 30_000, 30_000), &unknown, &transport)
        .await;
    assert!(outbox.snapshot().await.is_empty());
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");

    let event = broadcast_rx
        .try_recv()
        .expect("direct_send.expired event emitted on expiry");
    assert_eq!(event.event_type, DIRECT_SEND_EXPIRED_EVENT);
    assert_eq!(event.data["logical_id"], logical_id);
    assert_eq!(event.data["request_id"], rid_hex);
    assert_eq!(event.data["agent_id"], peer_hex);
    assert_eq!(event.data["retry_count"], 1);
    assert_eq!(event.data["last_error"], "timeout");
    let recorded_at_ms = outbox.terminal().entries[&rid].recorded_at_ms;
    assert_eq!(event.data["expired_at_ms"], recorded_at_ms);
    assert!(
        event.data.get("payload").is_none(),
        "direct_send.expired must never include payload bytes: {:?}",
        event.data
    );
    assert!(broadcast_rx.try_recv().is_err());

    // A failed SQLite commit must not emit `direct_send.expired`.
    let entry2 = obligation("expire-sse-ro", peer, NOW + 40_000);
    assert_eq!(
        outbox.enqueue(entry2, no_record()).await,
        EnqueueOutcome::Queued
    );
    outbox
        .set_read_only_for_test(true)
        .await
        .expect("set read-only");
    outbox
        .step(at(NOW + 40_000, 40_000), &unknown, &transport)
        .await;
    assert!(
        broadcast_rx.try_recv().is_err(),
        "failed outbox commit must not emit direct_send.expired"
    );
    outbox
        .set_read_only_for_test(false)
        .await
        .expect("clear read-only");
}

#[tokio::test]
async fn direct_outbox_system_resume_bypasses_offline_probe_and_delivers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(19);
    let rid = request_id_for("resume-wake-1", peer);
    assert_eq!(
        outbox
            .enqueue(
                obligation("resume-wake-1", peer, NOW + 7_200_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );

    let transport = std::sync::Arc::new(ScriptedTransport::with(vec![Err(timeout()), Ok(())]));
    transport.offline.store(true, Ordering::SeqCst);

    // First attempt fails and sets `offline_probe_after` (~30m) + backoff.
    outbox.step(at(NOW, 0), &unknown, transport.as_ref()).await;
    assert_eq!(transport.calls(), 1);
    assert_eq!(outbox.snapshot().await.len(), 1);

    // Regular step 1s later is gated by backoff + offline_probe_after.
    outbox
        .step(at(NOW + 1_000, 1_000), &unknown, transport.as_ref())
        .await;
    assert_eq!(transport.calls(), 1);

    // Rapid duplicate nudge inside DIRECT_SEND_NUDGE_MIN_MS does not double-nudge.
    assert!(
        outbox.nudge_all_on_resume(at(NOW + 1_000, 1_000)).await,
        "first resume nudge must match held recipient"
    );
    assert!(
        !outbox.nudge_all_on_resume(at(NOW + 1_500, 1_500)).await,
        "duplicate resume nudge inside DIRECT_SEND_NUDGE_MIN_MS must be suppressed"
    );

    // Reset state for full worker-loop `DirectSendWake::SystemResume` test past nudge min interval.
    transport.results.lock().unwrap().push_front(Ok(()));
    let dir2 = tempfile::tempdir().expect("tempdir2");
    let outbox2 = std::sync::Arc::new(outbox_in(&dir2));
    assert_eq!(
        outbox2
            .enqueue(
                obligation("resume-wake-2", peer, NOW + 7_200_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );
    let transport2 = std::sync::Arc::new(ScriptedTransport::with(vec![Err(timeout()), Ok(())]));
    transport2.offline.store(true, Ordering::SeqCst);
    outbox2
        .step(at(NOW, 0), &unknown, transport2.as_ref())
        .await;
    assert_eq!(transport2.calls(), 1);

    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(16);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox2);
        let transport = std::sync::Arc::clone(&transport2);
        tokio::spawn(async move {
            let clock = || at(NOW + 5_000, 5_000);
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };

    wake_tx
        .send(DirectSendWake::SystemResume)
        .await
        .expect("worker alive");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while status(&outbox2, peer, &request_id_for("resume-wake-2", peer))
        .await
        .status
        != "delivered"
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "SystemResume must bypass offline_probe_after and deliver held send"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport2.calls(), 2);
    assert!(outbox2.snapshot().await.is_empty());

    let _ = stop_tx.send(());
    let _ = worker.await;
    let _ = rid;
}

#[tokio::test]
async fn direct_outbox_nudge_all_on_resume_paces_large_outbox_by_pass_budget() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);

    let total_recipients = DIRECT_SEND_PASS_BUDGET * 2 + 8;
    assert_eq!(total_recipients, 40);

    for idx in 0..total_recipients {
        let mut id = [0u8; 32];
        id[0] = 0x50;
        id[31] = idx as u8;
        let peer = AgentId(id);
        let lid = format!("large-outbox-{idx}");
        assert_eq!(
            outbox
                .enqueue(obligation(&lid, peer, NOW + 7_200_000), no_record())
                .await,
            EnqueueOutcome::Queued
        );
    }

    let transport = ScriptedTransport::default();
    transport.offline.store(true, Ordering::SeqCst);
    {
        let mut results = transport.results.lock().expect("results lock");
        for _ in 0..total_recipients {
            results.push_back(Err(timeout()));
        }
    }

    // Drain initial due sends in pass-budget chunks (16 + 16 + 8 = 40) so every
    // recipient fails once and becomes offline-gated (`offline_probe_after`).
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), DIRECT_SEND_PASS_BUDGET);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), DIRECT_SEND_PASS_BUDGET * 2);
    outbox.step(at(NOW, 0), &unknown, &transport).await;
    assert_eq!(transport.calls(), total_recipients);

    // Regular step 1s later is offline-gated across all 40 recipients.
    outbox
        .step(at(NOW + 1_000, 1_000), &unknown, &transport)
        .await;
    assert_eq!(transport.calls(), total_recipients);

    // Resume clears offline gates and nudges all 40 recipients past DIRECT_SEND_NUDGE_MIN_MS.
    // Remaining `transport` calls return Ok(()), paced at DIRECT_SEND_PASS_BUDGET per pass.
    assert!(outbox.nudge_all_on_resume(at(NOW + 5_000, 5_000)).await);

    outbox
        .step(at(NOW + 5_000, 5_000), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        total_recipients + DIRECT_SEND_PASS_BUDGET,
        "first resume pass must send at most DIRECT_SEND_PASS_BUDGET (16)"
    );

    outbox
        .step(at(NOW + 5_000, 5_000), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        total_recipients + DIRECT_SEND_PASS_BUDGET * 2,
        "second resume pass must send next DIRECT_SEND_PASS_BUDGET (16)"
    );

    outbox
        .step(at(NOW + 5_000, 5_000), &unknown, &transport)
        .await;
    assert_eq!(
        transport.calls(),
        total_recipients * 2,
        "third resume pass must finish the remaining 8 held sends"
    );
    assert!(outbox.snapshot().await.is_empty());
}

#[tokio::test]
async fn resume_fix4_system_resume_retries_immediately_even_within_nudge_min_ms() {
    use std::sync::atomic::AtomicU64;

    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = std::sync::Arc::new(outbox_in(&dir));
    let peer = agent(23);
    let rid = request_id_for("resume-fix4-immediate", peer);
    assert_eq!(
        outbox
            .enqueue(
                obligation("resume-fix4-immediate", peer, NOW + 7_200_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );

    let transport = std::sync::Arc::new(ScriptedTransport::with(vec![
        Err(timeout()),
        Err(timeout()),
        Ok(()),
    ]));
    transport.offline.store(true, Ordering::SeqCst);

    outbox.step(at(NOW, 0), &unknown, transport.as_ref()).await;
    assert_eq!(transport.calls(), 1);

    let mono_ms = std::sync::Arc::new(AtomicU64::new(1_000));
    let (wake_tx, wake_rx) = tokio::sync::mpsc::channel(16);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = {
        let outbox = std::sync::Arc::clone(&outbox);
        let transport = std::sync::Arc::clone(&transport);
        let mono_ms = std::sync::Arc::clone(&mono_ms);
        tokio::spawn(async move {
            let clock = move || {
                let m = mono_ms.load(Ordering::SeqCst);
                at(NOW + m, m)
            };
            run_direct_send_worker(
                &outbox,
                &unknown,
                transport.as_ref(),
                &clock,
                wake_rx,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await;
        })
    };

    wake_tx
        .send(DirectSendWake::Advert(peer))
        .await
        .expect("worker alive");
    let advert_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while transport.calls() < 2 {
        assert!(
            tokio::time::Instant::now() < advert_deadline,
            "advert wake did not trigger attempt 2"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    mono_ms.store(1_500, Ordering::SeqCst);
    assert!(
        !outbox.nudge_recipient(&peer, at(NOW + 1_500, 1_500)).await,
        "normal advert nudge inside DIRECT_SEND_NUDGE_MIN_MS must remain paced"
    );

    wake_tx
        .send(DirectSendWake::SystemResume)
        .await
        .expect("worker alive");
    let resume_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while status(&outbox, peer, &rid).await.status != "delivered" {
        assert!(
            tokio::time::Instant::now() < resume_deadline,
            "SystemResume 500ms after advert nudge must retry immediately"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(transport.calls(), 3);
    assert!(outbox.snapshot().await.is_empty());

    let _ = stop_tx.send(());
    let _ = worker.await;
}

#[tokio::test]
async fn direct_outbox_terminal_transitions_emit_once_and_do_not_replay_on_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (broadcast_tx, mut rx) =
        tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(32);
    outbox.emit_events_to(broadcast_tx);

    let peer = AgentId([0xee; 32]);
    let peer_hex = hex::encode(peer.as_bytes());

    let mut deliv = obligation("term-deliv", peer, NOW + 60_000);
    deliv.payload = b"secret-delivered-body".to_vec();
    let deliv_digest = hex::encode(deliv.payload_digest());
    let deliv_rid = hex::encode(request_id_for("term-deliv", peer));
    assert_eq!(
        outbox.enqueue(deliv, no_record()).await,
        EnqueueOutcome::Queued
    );
    let ok_transport = ScriptedTransport::with(vec![Ok(())]);
    outbox.step(at(NOW, 0), &unknown, &ok_transport).await;
    let ev = rx.try_recv().expect("direct_send.delivered event");
    assert_eq!(ev.event_type, DIRECT_SEND_DELIVERED_EVENT);
    assert_eq!(ev.data["logical_id"], "term-deliv");
    assert_eq!(ev.data["request_id"], deliv_rid);
    assert_eq!(ev.data["agent_id"], peer_hex);
    assert_eq!(ev.data["late"], false);
    assert_eq!(ev.data["payload_digest"], deliv_digest);
    assert!(ev.data["delivered_at_ms"].as_u64().is_some());
    assert!(ev.data.get("payload").is_none());
    outbox
        .step(at(NOW + 1_000, 1_000), &unknown, &ok_transport)
        .await;
    assert!(rx.try_recv().is_err(), "no duplicate on subsequent step");

    let mut fail = obligation("term-fail", peer, NOW + 60_000);
    fail.payload = b"secret-failed-body".to_vec();
    let fail_digest = hex::encode(fail.payload_digest());
    let fail_rid = hex::encode(request_id_for("term-fail", peer));
    assert_eq!(
        outbox.enqueue(fail, no_record()).await,
        EnqueueOutcome::Queued
    );
    let fail_transport =
        ScriptedTransport::with(vec![Err(DmError::IdempotencyConflict("dup".to_string()))]);
    outbox.step(at(NOW, 0), &unknown, &fail_transport).await;
    let ev = rx.try_recv().expect("direct_send.failed event");
    assert_eq!(ev.event_type, DIRECT_SEND_FAILED_EVENT);
    assert_eq!(ev.data["logical_id"], "term-fail");
    assert_eq!(ev.data["request_id"], fail_rid);
    assert_eq!(ev.data["agent_id"], peer_hex);
    assert_eq!(ev.data["error"], "idempotency_conflict");
    assert_eq!(ev.data["payload_digest"], fail_digest);
    assert!(ev.data.get("payload").is_none());
    assert!(rx.try_recv().is_err());

    let drop_ob = obligation("term-drop", peer, NOW + 60_000);
    assert_eq!(
        outbox.enqueue(drop_ob, no_record()).await,
        EnqueueOutcome::Queued
    );
    assert_eq!(outbox.drop_recipient(&peer, RECIPIENT_BLOCKED).await, 1);
    let ev = rx.try_recv().expect("drop_recipient failed event");
    assert_eq!(ev.event_type, DIRECT_SEND_FAILED_EVENT);
    assert_eq!(ev.data["logical_id"], "term-drop");
    assert_eq!(ev.data["error"], RECIPIENT_BLOCKED);
    assert!(rx.try_recv().is_err());

    let cancel_rid = request_id_for("term-cancel", peer);
    let cancel_ob = obligation("term-cancel", peer, NOW + 60_000);
    let cancel_digest = hex::encode(cancel_ob.payload_digest());
    assert_eq!(
        outbox.enqueue(cancel_ob, no_record()).await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox.cancel(&peer, &cancel_rid).await,
        CancelOutcome::Cancelled
    );
    let ev = rx.try_recv().expect("direct_send.cancelled event");
    assert_eq!(ev.event_type, DIRECT_SEND_CANCELLED_EVENT);
    assert_eq!(ev.data["logical_id"], "term-cancel");
    assert_eq!(ev.data["request_id"], hex::encode(cancel_rid));
    assert_eq!(ev.data["agent_id"], peer_hex);
    assert_eq!(ev.data["payload_digest"], cancel_digest);
    assert!(ev.data.get("payload").is_none());
    assert!(rx.try_recv().is_err());

    let late_rid = request_id_for("term-late", peer);
    let mut late_ob = obligation("term-late", peer, NOW + 20_000);
    late_ob.payload = b"secret-late-body".to_vec();
    let late_digest = hex::encode(late_ob.payload_digest());
    assert_eq!(
        outbox.enqueue(late_ob, no_record()).await,
        EnqueueOutcome::Queued
    );
    let timeout_transport = ScriptedTransport::with(vec![Err(timeout())]);
    outbox.step(at(NOW, 0), &pinned, &timeout_transport).await;
    assert!(rx.try_recv().is_err(), "retryable failure must not emit");

    outbox
        .step(at(NOW + 20_000, 20_000), &pinned, &timeout_transport)
        .await;
    let ev = rx.try_recv().expect("direct_send.expired event");
    assert_eq!(ev.event_type, DIRECT_SEND_EXPIRED_EVENT);
    assert_eq!(ev.data["logical_id"], "term-late");
    assert!(rx.try_recv().is_err());

    assert!(
        outbox
            .settle_late_ack(&late_rid, &peer, &peer_machine())
            .await
    );
    let ev = rx.try_recv().expect("direct_send.delivered late event");
    assert_eq!(ev.event_type, DIRECT_SEND_DELIVERED_EVENT);
    assert_eq!(ev.data["logical_id"], "term-late");
    assert_eq!(ev.data["request_id"], hex::encode(late_rid));
    assert_eq!(ev.data["agent_id"], peer_hex);
    assert_eq!(ev.data["late"], true);
    assert_eq!(ev.data["payload_digest"], late_digest);
    assert!(ev.data.get("payload").is_none());
    assert!(rx.try_recv().is_err());

    assert!(
        !outbox
            .settle_late_ack(&late_rid, &peer, &peer_machine())
            .await,
        "second late ACK for already-settled send must be ignored"
    );
    assert!(rx.try_recv().is_err(), "duplicate late ACK must not emit");

    drop(outbox);
    let reloaded = outbox_in(&dir);
    let (broadcast_tx2, mut rx2) =
        tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(32);
    reloaded.emit_events_to(broadcast_tx2);
    reloaded.load(NOW + 25_000).await.expect("reload outbox db");
    assert!(
        rx2.try_recv().is_err(),
        "loading persisted terminal outcomes on restart must not replay push events"
    );
}

#[tokio::test]
async fn queued_pending_approval_stays_pending_across_7d_and_settles_delivered_late_with_event() {
    use crate::history::DmDeliveryState;

    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(42);
    let peer_hex = hex::encode(peer.as_bytes());
    let logical_id = "stranger-dm-22";
    let rid = request_id_for(logical_id, peer);
    let rid_hex = hex::encode(rid);
    let wall_now = now_unix_ms();

    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();

    let acks = crate::dm::InFlightAcks::new();
    {
        let _rx = acks.register_for_protocol(
            rid,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            Some(peer_machine()),
        );
        assert!(acks.resolve_for_protocol(
            &rid,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            peer_machine(),
            crate::dm::DmAckOutcome::RejectedByPolicy {
                reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            },
        ));
    }
    assert_eq!(
        acks.queued_approval_machine(&rid),
        Some(peer_machine()),
        "queued_pending_approval must record the authenticated recipient machine"
    );

    {
        let outbox = outbox_in(&dir);
        outbox.mirror_outcomes_to(history.clone());
        let (tx, mut rx) = tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(16);
        outbox.emit_events_to(tx);

        let mut ob = obligation(logical_id, peer, wall_now + 10_000);
        ob.payload = b"hello".to_vec();
        assert_eq!(
            outbox.enqueue(ob, LedgerReceipt::of(&acks, &rid)).await,
            EnqueueOutcome::Queued
        );

        let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
            reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
        })]);
        let ledger = |id: &[u8; 16]| LedgerReceipt::of(&acks, id);
        outbox.step(at(wall_now, 0), &ledger, &transport).await;
        assert_eq!(transport.calls(), 1);
        assert!(
            outbox.snapshot().await.is_empty(),
            "queued_pending_approval must not stay in active retry schedule"
        );

        let rec = outbox
            .receipt(&peer, &rid, LedgerReceipt::of(&acks, &rid))
            .await;
        assert_eq!(rec.status, "pending");
        assert_eq!(rec.error, None, "must never be recorded as terminal failed");
        assert_eq!(
            rec.reason.as_deref(),
            Some(crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL)
        );
        assert_eq!(rec.payload_digest, Some(digest_of(b"hello")));
        assert_eq!(
            issue2454_state_until(&history, msg_id, DmDeliveryState::PendingApproval).await,
            Some(DmDeliveryState::PendingApproval)
        );

        outbox
            .step(at(wall_now + 20_000, 20_000), &ledger, &transport)
            .await;
        assert_eq!(transport.calls(), 1);
        assert!(
            rx.try_recv().is_err(),
            "held pending-approval send must not emit direct_send.expired past deliver_until_ms"
        );

        let three_days_ago = wall_now.saturating_sub(3 * 24 * 60 * 60 * 1000);
        let expired_7d_rid = request_id_for("stranger-dm-expired-7d", peer);
        let eight_days_ago = wall_now.saturating_sub(DIRECT_SEND_PENDING_APPROVAL_KEEP_MS + 60_000);
        let conn = rusqlite::Connection::open(outbox.db_path()).expect("open db");
        conn.execute(
            "UPDATE terminal_outcomes SET recorded_at_ms = ?1 WHERE request_id = ?2",
            rusqlite::params![three_days_ago as i64, rid.as_slice()],
        )
        .expect("backdate 3d outcome");
        conn.execute(
            "UPDATE attempt_records SET last_ms = ?1 WHERE request_id = ?2",
            rusqlite::params![three_days_ago as i64, rid.as_slice()],
        )
        .expect("backdate 3d attempt");
        conn.execute(
            "INSERT INTO terminal_outcomes (request_id, status, error, payload_digest, recorded_at_ms, seq, reason)
             VALUES (?1, 'pending', NULL, ?2, ?3, 9999, 'queued_pending_approval')",
            rusqlite::params![
                expired_7d_rid.as_slice(),
                digest_of(b"stale").as_slice(),
                eight_days_ago as i64,
            ],
        )
        .expect("insert 8d pending outcome");
        conn.execute(
            "INSERT INTO attempt_records (request_id, recipient, digests_json, machines_json, last_ms, logical_id)
             VALUES (?1, ?2, ?3, ?4, ?5, 'stranger-dm-expired-7d')",
            rusqlite::params![
                expired_7d_rid.as_slice(),
                &peer_hex,
                serde_json::to_string(&vec![hex::encode(digest_of(b"stale"))]).unwrap(),
                serde_json::to_string(&vec![hex::encode(peer_machine().0)]).unwrap(),
                eight_days_ago as i64,
            ],
        )
        .expect("insert 8d attempt");
    }

    let restarted = outbox_in(&dir);
    restarted.mirror_outcomes_to(history.clone());
    let (broadcast_tx, mut broadcast_rx) =
        tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(16);
    restarted.emit_events_to(broadcast_tx);
    restarted.load(wall_now).await.expect("reload after 3 days");

    let expired_7d_rid = request_id_for("stranger-dm-expired-7d", peer);
    assert_eq!(
        status(&restarted, peer, &expired_7d_rid).await.status,
        "expired",
        "a pending approval past the 7-day request TTL must read expired"
    );

    let after_3d = status(&restarted, peer, &rid).await;
    assert_eq!(
        after_3d.status, "pending",
        "pending_approval within 7 days must survive 24h prune and restart"
    );
    assert_eq!(
        after_3d.reason.as_deref(),
        Some(crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL)
    );

    assert!(
        !restarted
            .settle_late_ack(&rid, &agent(99), &peer_machine())
            .await,
        "third-party agent late ACK must be rejected"
    );
    assert!(
        !restarted
            .settle_late_ack(&rid, &peer, &MachineId([0xee; 32]))
            .await,
        "unpinned machine late ACK must be rejected"
    );
    assert!(broadcast_rx.try_recv().is_err());

    assert!(
        restarted
            .settle_late_ack(&rid, &peer, &peer_machine())
            .await
    );
    let settled = status(&restarted, peer, &rid).await;
    assert_eq!(settled.status, "delivered_late");
    assert_eq!(settled.error, None);
    assert_eq!(settled.reason, None);
    assert_eq!(settled.payload_digest, Some(digest_of(b"hello")));
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Delivered).await,
        Some(DmDeliveryState::Delivered)
    );

    let ev = broadcast_rx
        .try_recv()
        .expect("direct_send.delivered event emitted on late ACK settlement");
    assert_eq!(ev.event_type, DIRECT_SEND_DELIVERED_EVENT);
    assert_eq!(ev.data["logical_id"], logical_id);
    assert_eq!(ev.data["request_id"], rid_hex);
    assert_eq!(ev.data["agent_id"], peer_hex);
    assert_eq!(ev.data["status"], "delivered_late");
    assert_eq!(ev.data["late"], true);
    assert_eq!(ev.data["payload_digest"], hex::encode(digest_of(b"hello")));
    assert!(ev.data["delivered_at_ms"].is_u64());
    assert!(
        ev.data.get("payload").is_none(),
        "direct_send.delivered must never leak raw payload bytes: {:?}",
        ev.data
    );
}

#[tokio::test]

async fn pending_approval_without_an_ack_reads_expired_in_history_after_7_days() {
    use crate::history::DmDeliveryState;

    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(43);
    let rid = request_id_for("never-approved", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    {
        let outbox = outbox_in(&dir);
        outbox.mirror_outcomes_to(history.clone());
        outbox
            .record_pending_approval(
                rid,
                "never-approved",
                peer,
                peer_machine(),
                digest_of(b"hello"),
            )
            .await
            .expect("record");
        assert!(outbox.is_pending_approval(&rid));
        let expired_ms = now_unix_ms() - DIRECT_SEND_PENDING_APPROVAL_KEEP_MS - 60_000;
        rusqlite::Connection::open(outbox.db_path())
            .expect("open db")
            .execute(
                "UPDATE terminal_outcomes SET recorded_at_ms = ?1 WHERE request_id = ?2",
                rusqlite::params![expired_ms as i64, rid.as_slice()],
            )
            .expect("backdate");
    }

    {
        let stopped_before_mirroring = outbox_in(&dir);
        stopped_before_mirroring
            .load(now_unix_ms())
            .await
            .expect("load");
    }
    let outbox = outbox_in(&dir);
    outbox.mirror_outcomes_to(history.clone());
    let (tx, mut events) = tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(16);
    outbox.emit_events_to(tx.clone());
    outbox.load(now_unix_ms()).await.expect("reload");
    assert_eq!(
        history
            .store()
            .dm_delivery_states(&[msg_id])
            .expect("states")[&msg_id],
        DmDeliveryState::PendingApproval
    );
    let transport = ScriptedTransport::with(Vec::new());
    outbox
        .step(at(now_unix_ms(), 0), &|_| no_record(), &transport)
        .await;
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Expired).await,
        Some(DmDeliveryState::Expired)
    );
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");
    let event = events.try_recv().expect("direct_send.expired event");
    assert_eq!(event.event_type, DIRECT_SEND_EXPIRED_EVENT);
    assert_eq!(event.data["logical_id"], "never-approved");
    assert_eq!(event.data["request_id"], hex::encode(rid));
    assert_eq!(event.data["agent_id"], hex::encode(peer.as_bytes()));
    assert_eq!(event.data["reason"], "approval_timeout");
    assert!(event.data["expired_at_ms"].is_u64());
    outbox
        .step(at(now_unix_ms(), 0), &|_| no_record(), &transport)
        .await;
    drop(outbox);

    let restarted = outbox_in(&dir);
    restarted.emit_events_to(tx);
    restarted.load(now_unix_ms()).await.expect("reload");
    restarted
        .step(at(now_unix_ms(), 0), &|_| no_record(), &transport)
        .await;
    assert!(events.try_recv().is_err(), "the expiry is announced once");
    assert_eq!(status(&restarted, peer, &rid).await.status, "expired");
    assert!(
        restarted
            .settle_late_ack(&rid, &peer, &peer_machine())
            .await,
        "an approval that comes soon after the expiry still counts"
    );
    assert_eq!(
        status(&restarted, peer, &rid).await.status,
        "delivered_late"
    );
}

#[tokio::test]
async fn failed_write_of_an_expired_approval_is_announced_by_a_later_pass() {
    use crate::history::DmDeliveryState;
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (tx, mut events) = tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(16);
    outbox.emit_events_to(tx);
    let peer = agent(44);
    let rid = request_id_for("unwritten-expiry", peer);
    let (service, msg_id) = issue2454_history(&dir, peer, rid);
    let history = service.handle();
    outbox.mirror_outcomes_to(history.clone());
    let digest = digest_of(b"hello");
    outbox
        .record_pending_approval(rid, "unwritten-expiry", peer, peer_machine(), digest)
        .await
        .expect("record");
    let expired_at = now_unix_ms() + DIRECT_SEND_PENDING_APPROVAL_KEEP_MS;

    outbox
        .set_read_only_for_test(true)
        .await
        .expect("read only");
    outbox.announce_expired_approvals(expired_at).await;
    assert!(events.try_recv().is_err());
    let fence = request_id_for("history-fence", peer);
    let fence_msg_id = issue2454_insert_sent(&history, peer, fence);
    history.mirror_dm_delivery(fence, None, DmDeliveryState::Expired);
    assert_eq!(
        issue2454_state_until(&history, fence_msg_id, DmDeliveryState::Expired).await,
        Some(DmDeliveryState::Expired)
    );
    assert_eq!(
        history
            .store()
            .dm_delivery_states(&[msg_id])
            .expect("states")[&msg_id],
        DmDeliveryState::PendingApproval,
        "history must not read expired before the outbox records it"
    );
    outbox
        .set_read_only_for_test(false)
        .await
        .expect("writable");
    outbox.announce_expired_approvals(expired_at).await;
    let event = events.try_recv().expect("announced after the retry");
    assert_eq!(event.data["logical_id"], "unwritten-expiry");
    assert_eq!(
        issue2454_state_until(&history, msg_id, DmDeliveryState::Expired).await,
        Some(DmDeliveryState::Expired)
    );
}

#[tokio::test]
async fn pending_approval_dropped_at_the_cap_is_announced_and_still_settles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (tx, mut events) = tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(16);
    outbox.emit_events_to(tx);
    let peer = agent(45);
    let oldest = request_id_for("oldest", peer);
    let digest = digest_of(b"hello");
    outbox
        .record_pending_approval(oldest, "oldest", peer, peer_machine(), digest)
        .await
        .expect("record");
    let now_ms = now_unix_ms();
    let filler = |i: usize| {
        let mut id = [0xffu8; 16];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        id
    };
    {
        let mut terminal = outbox.terminal();
        for i in 0..(DIRECT_SEND_OUTCOMES_CAP - 1) {
            terminal.note_attempt(filler(i), "aa", [1; 32], now_ms);
            terminal.record(
                filler(i),
                DirectSendTerminal::PendingApproval,
                [1; 32],
                now_ms,
            );
        }
    }
    assert_eq!(status(&outbox, peer, &oldest).await.status, "pending");
    assert_eq!(
        outbox
            .enqueue(obligation("other", peer, now_ms + 60_000), no_record())
            .await,
        EnqueueOutcome::Queued,
        "pending approvals must not fill the attempt memory"
    );

    let newest = request_id_for("newest", peer);
    outbox
        .record_pending_approval(newest, "newest", peer, peer_machine(), digest)
        .await
        .expect("record");
    assert_eq!(status(&outbox, peer, &oldest).await.status, "expired");
    outbox.announce_expired_approvals(now_unix_ms()).await;
    let event = events.try_recv().expect("direct_send.expired event");
    assert_eq!(event.event_type, DIRECT_SEND_EXPIRED_EVENT);
    assert_eq!(event.data["logical_id"], "oldest");
    assert_eq!(event.data["reason"], "approval_evicted");
    assert!(events.try_recv().is_err());

    assert!(
        outbox
            .settle_late_ack(&oldest, &peer, &peer_machine())
            .await
    );
    assert_eq!(
        status(&outbox, peer, &oldest).await.status,
        "delivered_late"
    );
}

#[test]
fn other_outcomes_never_push_out_a_pending_approval() {
    let mut ledger = TerminalLedger::default();
    ledger.record([1; 16], DirectSendTerminal::PendingApproval, [0; 32], NOW);
    for i in 0..(DIRECT_SEND_OUTCOMES_CAP + 10) {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        ledger.record(id, DirectSendTerminal::Delivered, [0; 32], NOW);
    }
    assert!(ledger.entries[&[1; 16]].is_pending());
    assert_eq!(ledger.order.len(), DIRECT_SEND_OUTCOMES_CAP);
}

#[test]
fn a_pending_approval_without_an_attempt_does_not_lower_the_attempt_count() {
    let mut ledger = TerminalLedger::default();
    ledger.record([1; 16], DirectSendTerminal::PendingApproval, [0; 32], NOW);
    ledger.note_attempt([2; 16], "aa", [0; 32], NOW);
    assert_eq!(ledger.capped_attempts(), 1);
    ledger.note_attempt([1; 16], "aa", [0; 32], NOW);
    assert_eq!(ledger.capped_attempts(), 1);
}

#[tokio::test]
async fn upgraded_pending_approval_without_a_start_time_keeps_its_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(48);
    let rid = request_id_for("upgraded", peer);
    let since = now_unix_ms() - 3 * DIRECT_SEND_OUTCOMES_KEEP_MS;
    {
        let outbox = outbox_in(&dir);
        outbox
            .record_pending_approval(rid, "upgraded", peer, peer_machine(), digest_of(b"hello"))
            .await
            .expect("record");
        let conn = rusqlite::Connection::open(outbox.db_path()).expect("open db");
        conn.execute(
            "UPDATE terminal_outcomes SET recorded_at_ms = ?1",
            rusqlite::params![since as i64],
        )
        .expect("backdate outcome");
        conn.execute("UPDATE attempt_records SET approval_since_ms = NULL", [])
            .expect("clear start time");
    }
    let outbox = outbox_in(&dir);
    outbox.load(now_unix_ms()).await.expect("load");
    assert_eq!(
        outbox.terminal().approval_since_ms(&rid, now_unix_ms()),
        since
    );
}

#[tokio::test]
async fn resend_of_a_pending_approval_keeps_its_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(46);
    let rid = request_id_for("resent", peer);
    let digest = digest_of(b"hello");
    let since = now_unix_ms() - 3 * DIRECT_SEND_OUTCOMES_KEEP_MS;
    let recorded_at = |outbox: &DirectSendOutbox| -> u64 {
        let stored: i64 = rusqlite::Connection::open(outbox.db_path())
            .expect("open db")
            .query_row(
                "SELECT recorded_at_ms FROM terminal_outcomes WHERE request_id = ?1",
                rusqlite::params![rid.as_slice()],
                |row| row.get(0),
            )
            .expect("outcome row");
        stored as u64
    };
    {
        let outbox = outbox_in(&dir);
        outbox
            .record_pending_approval(rid, "resent", peer, peer_machine(), digest)
            .await
            .expect("record");
        let conn = rusqlite::Connection::open(outbox.db_path()).expect("open db");
        conn.execute(
            "UPDATE terminal_outcomes SET recorded_at_ms = ?1",
            rusqlite::params![since as i64],
        )
        .expect("backdate outcome");
        conn.execute(
            "UPDATE attempt_records SET last_ms = ?1, approval_since_ms = ?1",
            rusqlite::params![since as i64],
        )
        .expect("backdate attempt");
    }

    let outbox = outbox_in(&dir);
    outbox.load(now_unix_ms()).await.expect("load");
    outbox
        .record_pending_approval(rid, "resent", peer, peer_machine(), digest)
        .await
        .expect("record again");
    assert_eq!(recorded_at(&outbox), since, "a direct resend");

    let queued = obligation("resent", peer, now_unix_ms() + 60_000);
    assert_eq!(
        outbox.enqueue(queued, no_record()).await,
        EnqueueOutcome::Queued
    );
    drop(outbox);
    let outbox = outbox_in(&dir);
    outbox.load(now_unix_ms()).await.expect("load");
    let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
        reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
    })]);
    let far = DIRECT_SEND_RESTART_SPREAD_MS + 1;
    outbox
        .step(at(now_unix_ms(), far), &pinned, &transport)
        .await;
    assert_eq!(transport.calls(), 1);
    assert_eq!(recorded_at(&outbox), since, "a queued resend");

    let closed = since + DIRECT_SEND_PENDING_APPROVAL_KEEP_MS;
    assert_eq!(
        outbox.terminal().approval_since_ms(&rid, closed),
        closed,
        "a closed window does not shorten the next one"
    );
}

#[tokio::test]
async fn ack_that_arrives_during_the_pass_settles_the_pending_approval() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (tx, mut events) = tokio::sync::broadcast::channel::<crate::server::sse::SseEvent>(16);
    outbox.emit_events_to(tx);
    let peer = agent(47);
    let rid = request_id_for("raced", peer);
    let wall_now = now_unix_ms();
    assert_eq!(
        outbox
            .enqueue(obligation("raced", peer, wall_now + 60_000), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
        reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
    })]);
    transport.approval_accepted.store(true, Ordering::SeqCst);
    outbox.step(at(wall_now, 0), &pinned, &transport).await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "delivered_late");
    let event = events.try_recv().expect("direct_send.delivered event");
    assert_eq!(event.event_type, DIRECT_SEND_DELIVERED_EVENT);
    assert_eq!(event.data["logical_id"], "raced");
}

#[test]
fn pending_approval_expiry_is_reported_once_and_not_after_a_late_ack() {
    let day_ms = DIRECT_SEND_OUTCOMES_KEEP_MS;
    let mut ledger = TerminalLedger::default();
    ledger.record([1; 16], DirectSendTerminal::PendingApproval, [0; 32], NOW);
    ledger.record([2; 16], DirectSendTerminal::PendingApproval, [0; 32], NOW);
    ledger.record([3; 16], DirectSendTerminal::Expired, [0; 32], NOW);

    assert!(ledger
        .unannounced_expired_approvals(NOW + 2 * day_ms)
        .is_empty());
    assert!(!ledger.entries.contains_key(&[3; 16]));
    ledger.record(
        [2; 16],
        DirectSendTerminal::DeliveredLate,
        [0; 32],
        NOW + 2 * day_ms,
    );
    let expired_at = NOW + DIRECT_SEND_PENDING_APPROVAL_KEEP_MS;
    let expired = ledger.unannounced_expired_approvals(expired_at);
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].request_id, [1; 16]);
    assert_eq!(expired[0].reason, PENDING_APPROVAL_TIMED_OUT);
    ledger.expired_approvals_announced(&expired);
    assert!(ledger.unannounced_expired_approvals(expired_at).is_empty());
    assert!(ledger
        .get(&[1; 16], expired_at)
        .is_some_and(|(outcome, _)| outcome == DirectSendTerminal::Expired));
}

#[tokio::test]
async fn outbox_receipt_preserves_recipient_rejected_reason_and_upgrades_v1_table() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join(DIRECT_SEND_OUTBOX_FILE);
    let peer = agent(2);
    let pre_upgrade_rid = request_id_for("pre-upgrade-rejected", peer);

    {
        let conn = rusqlite::Connection::open(&db_path).expect("open pre-upgrade db");
        conn.execute_batch(
            "CREATE TABLE outbox_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);
             CREATE TABLE obligations (
                 recipient TEXT NOT NULL,
                 request_id TEXT NOT NULL,
                 logical_id TEXT NOT NULL,
                 payload BLOB NOT NULL,
                 deliver_until_ms INTEGER NOT NULL,
                 first_seen_ms INTEGER NOT NULL,
                 retry_count INTEGER NOT NULL,
                 next_retry_at_ms INTEGER NOT NULL,
                 last_error TEXT,
                 options_json TEXT NOT NULL,
                 last_real_attempt_wall_ms INTEGER,
                 PRIMARY KEY (recipient, request_id)
             );
             CREATE TABLE terminal_outcomes (
                 request_id BLOB PRIMARY KEY NOT NULL,
                 status TEXT NOT NULL,
                 error TEXT,
                 payload_digest BLOB NOT NULL,
                 recorded_at_ms INTEGER NOT NULL,
                 seq INTEGER NOT NULL
             );
             CREATE TABLE attempt_records (
                 request_id BLOB PRIMARY KEY NOT NULL,
                 recipient TEXT NOT NULL,
                 digests_json TEXT NOT NULL,
                 machines_json TEXT NOT NULL,
                 last_ms INTEGER NOT NULL
             );",
        )
        .expect("create pre-upgrade tables");
        conn.pragma_update(None, "user_version", 1i32)
            .expect("set user_version=1");
        conn.execute(
            "INSERT INTO terminal_outcomes (
                 request_id, status, error, payload_digest, recorded_at_ms, seq
             ) VALUES (?1, 'failed', 'recipient_rejected', ?2, ?3, 0)",
            rusqlite::params![
                pre_upgrade_rid.as_slice(),
                digest_of(b"legacy").as_slice(),
                NOW as i64,
            ],
        )
        .expect("insert pre-upgrade row");
    }

    let held_rid = request_id_for("held-approval", peer);
    let dropped_rid = request_id_for("dropped-unverified", peer);
    let blocked_rid = request_id_for("dropped-blocked", peer);

    {
        let outbox = outbox_in(&dir);
        outbox.load(NOW).await.expect("upgrade load succeeds");
        assert_eq!(outbox.pragmas_for_test().await.unwrap().user_version, 1);

        let pre_receipt = status(&outbox, peer, &pre_upgrade_rid).await;
        assert_eq!(pre_receipt.status, "failed");
        assert_eq!(pre_receipt.error.as_deref(), Some("recipient_rejected"));
        assert_eq!(pre_receipt.reason, None);

        for (id, reason) in [
            (
                "held-approval",
                crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL,
            ),
            (
                "dropped-unverified",
                crate::dm_inbox::DM_ACK_REASON_REJECT_UNVERIFIED_SENDER,
            ),
            ("dropped-blocked", "reject_blocked"),
        ] {
            assert_eq!(
                outbox
                    .enqueue(obligation(id, peer, NOW + 60_000), no_record())
                    .await,
                EnqueueOutcome::Queued
            );
            let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
                reason: reason.to_string(),
            })]);
            outbox.step(at(NOW, 0), &pinned, &transport).await;
            assert_eq!(
                transport.calls(),
                1,
                "{id} must not retry or queue a second copy"
            );
            assert!(outbox.snapshot().await.is_empty());
        }
    }

    let reloaded = outbox_in(&dir);
    reloaded.load(NOW + 1_000).await.expect("reload succeeds");

    let held = status(&reloaded, peer, &held_rid).await;
    assert_eq!(held.status, "pending");
    assert_eq!(held.error, None);
    assert_eq!(
        held.reason.as_deref(),
        Some(crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL)
    );
    let mut held_json = serde_json::json!({ "ok": true });
    super::super::direct::apply_queued_receipt(&mut held_json, held);
    assert_eq!(held_json["status"], "pending");
    assert!(held_json.get("error").is_none(), "{held_json}");
    assert_eq!(held_json["reason"], "queued_pending_approval");
    assert!(
        held_json["hint"]
            .as_str()
            .is_some_and(|h| h.contains("holds this message") && h.contains("do not resend")),
        "{held_json}"
    );

    let dropped = status(&reloaded, peer, &dropped_rid).await;
    assert_eq!(dropped.status, "failed");
    assert_eq!(dropped.error.as_deref(), Some("recipient_rejected"));
    assert_eq!(
        dropped.reason.as_deref(),
        Some(crate::dm_inbox::DM_ACK_REASON_REJECT_UNVERIFIED_SENDER)
    );
    let mut dropped_json = serde_json::json!({ "ok": true });
    super::super::direct::apply_queued_receipt(&mut dropped_json, dropped);
    assert_eq!(dropped_json["status"], "failed");
    assert_eq!(dropped_json["error"], "recipient_rejected");
    assert_eq!(dropped_json["reason"], "reject_unverified_sender");
    assert!(
        dropped_json["hint"]
            .as_str()
            .is_some_and(|h| h.contains("NOT held")),
        "{dropped_json}"
    );

    let blocked = status(&reloaded, peer, &blocked_rid).await;
    assert_eq!(blocked.status, "failed");
    assert_eq!(blocked.error.as_deref(), Some("recipient_rejected"));
    assert_eq!(blocked.reason.as_deref(), Some("reject_blocked"));
    let mut blocked_json = serde_json::json!({ "ok": true });
    super::super::direct::apply_queued_receipt(&mut blocked_json, blocked);
    assert_eq!(blocked_json["status"], "failed");
    assert_eq!(blocked_json["error"], "recipient_rejected");
    assert_eq!(blocked_json["reason"], "reject_blocked");
    assert!(blocked_json.get("hint").is_none(), "{blocked_json}");

    assert!(
        reloaded
            .settle_late_ack(&held_rid, &peer, &peer_machine())
            .await
    );
    let late = status(&reloaded, peer, &held_rid).await;
    assert_eq!(late.status, "delivered_late");
    assert_eq!(late.error, None);
    assert_eq!(late.reason, None);
}

#[tokio::test]
async fn step_reports_late_true_when_the_ledger_reads_delivered_late() {
    for (name, resend_first, ledger_status, late) in [
        (
            "tombstone-late",
            false,
            DmReceiptStatus::DeliveredLate,
            true,
        ),
        (
            "tombstone-in-time",
            false,
            DmReceiptStatus::Delivered,
            false,
        ),
        ("attempt-late", true, DmReceiptStatus::DeliveredLate, true),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let outbox = outbox_in(&dir);
        let (tx, mut rx) = tokio::sync::broadcast::channel(16);
        outbox.emit_events_to(tx);
        let peer = agent(2);
        let ob = obligation(name, peer, NOW + 60_000);
        let digest = ob.payload_digest();
        assert_eq!(
            outbox.enqueue(ob, no_record()).await,
            EnqueueOutcome::Queued
        );

        let transport = ScriptedTransport::default();
        let ledger = |_: &[u8; 16]| {
            if resend_first && transport.calls() == 0 {
                return no_record();
            }
            LedgerReceipt {
                status: ledger_status,
                digest: Some(digest),
                machine: Some(peer_machine()),
            }
        };
        outbox.step(at(NOW, 0), &ledger, &transport).await;
        assert_eq!(transport.calls(), usize::from(resend_first), "{name}");
        let ev = rx.try_recv().expect("delivered event");
        assert_eq!(ev.event_type, DIRECT_SEND_DELIVERED_EVENT, "{name}");
        assert_eq!(ev.data["late"], late, "{name}");

        let ack = crate::dm::OrphanDurableAck {
            request_id: request_id_for(name, peer),
            sender: peer,
            machine: peer_machine(),
        };
        outbox
            .emit_unsettled_late_ack(&ack, ledger(&ack.request_id))
            .await;
        assert!(rx.try_recv().is_err(), "{name}: one event per delivery");
    }
}

#[tokio::test]
async fn late_ack_the_outbox_cannot_settle_emits_from_the_ledger_only_when_proved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    outbox.emit_events_to(tx);
    let peer = agent(2);
    let rid = request_id_for("never-attempted", peer);
    let ob = obligation("never-attempted", peer, NOW + 60_000);
    let digest = ob.payload_digest();
    let late = LedgerReceipt {
        status: DmReceiptStatus::DeliveredLate,
        digest: Some(digest),
        machine: Some(peer_machine()),
    };
    let ack = crate::dm::OrphanDurableAck {
        request_id: rid,
        sender: peer,
        machine: peer_machine(),
    };
    assert_eq!(
        outbox.enqueue(ob, no_record()).await,
        EnqueueOutcome::Queued
    );
    outbox.emit_unsettled_late_ack(&ack, late).await;
    assert!(rx.try_recv().is_err(), "a held send is left to the pass");

    assert_eq!(outbox.cancel(&peer, &rid).await, CancelOutcome::Cancelled);
    assert_eq!(
        rx.try_recv().expect("cancelled event").event_type,
        DIRECT_SEND_CANCELLED_EVENT
    );
    assert!(!outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);

    let other_machine = crate::dm::OrphanDurableAck {
        machine: MachineId([0xb3; 32]),
        ..ack
    };
    outbox.emit_unsettled_late_ack(&other_machine, late).await;
    outbox.emit_unsettled_late_ack(&ack, no_record()).await;
    assert!(rx.try_recv().is_err(), "unproved ACKs emit nothing");

    outbox.emit_unsettled_late_ack(&ack, late).await;
    let ev = rx.try_recv().expect("late delivered event");
    assert_eq!(ev.event_type, DIRECT_SEND_DELIVERED_EVENT);
    assert_eq!(ev.data["logical_id"], "never-attempted");
    assert_eq!(ev.data["late"], true);
    outbox.emit_unsettled_late_ack(&ack, late).await;
    assert!(rx.try_recv().is_err(), "one event per delivery");
}

#[tokio::test]
async fn late_ack_on_a_send_the_outbox_never_recorded_emits_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    outbox.emit_events_to(tx);
    let peer = agent(2);
    let acks = crate::dm::InFlightAcks::new();
    let mut late_acks = acks.subscribe_late_acks();

    let internal = [0x5a; 16];
    let user = request_id_for("user-send", peer);
    let reused = request_id_for("reused-id", peer);
    let digest = digest_of(b"frame");
    outbox.note_sync_send(
        SyncSend {
            request_id: user,
            logical_id: Some("user-send".to_string()),
            recipient: peer,
            payload_digest: digest,
            sub_agent_id: None,
        },
        now_unix_ms(),
    );
    // "reused-id" ended in the outbox with other bytes than the late ACK proves.
    assert_eq!(
        outbox
            .enqueue(obligation("reused-id", peer, NOW + 60_000), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox.cancel(&peer, &reused).await,
        CancelOutcome::Cancelled
    );
    assert_eq!(
        rx.try_recv().expect("cancelled event").event_type,
        DIRECT_SEND_CANCELLED_EVENT
    );

    for (rid, logical_id) in [(internal, None), (reused, None), (user, Some("user-send"))] {
        let waiter = acks.register_for_protocol(
            rid,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            Some(peer_machine()),
        );
        acks.set_payload_digest(&rid, digest);
        drop(waiter);
        acks.abandon(&rid);
        assert!(!acks.resolve_for_protocol(
            &rid,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            peer_machine(),
            crate::dm::DmAckOutcome::Accepted,
        ));
        let ack = late_acks.try_recv().expect("late ACK signal");
        let ledger = LedgerReceipt::of(&acks, &rid);
        assert_eq!(ledger.status, DmReceiptStatus::DeliveredLate);
        assert_eq!(ledger.digest, Some(digest));

        assert!(
            !outbox
                .settle_late_ack(&ack.request_id, &ack.sender, &ack.machine)
                .await
        );
        outbox.emit_unsettled_late_ack(&ack, ledger).await;
        let event = rx.try_recv().ok();
        assert_eq!(event.is_some(), logical_id.is_some(), "{event:?}");
        if let Some(event) = event {
            assert_eq!(event.event_type, DIRECT_SEND_DELIVERED_EVENT);
            assert_eq!(event.data["logical_id"].as_str(), logical_id);
            assert_eq!(event.data["late"], true);
        }
    }
}

#[tokio::test]
async fn late_ack_after_restart_keeps_the_logical_id_and_upgrades_the_outcomes_table() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    outbox_in(&dir).load(NOW).await.expect("create db");
    {
        let conn = rusqlite::Connection::open(dir.path().join(DIRECT_SEND_OUTBOX_FILE))
            .expect("open outbox db");
        conn.execute_batch(
            "ALTER TABLE terminal_outcomes DROP COLUMN logical_id;
             ALTER TABLE terminal_outcomes DROP COLUMN sub_agent_id;",
        )
        .expect("restore the table shape before these columns");
    }

    {
        let outbox = outbox_in(&dir);
        outbox.load(NOW).await.expect("upgrade load");
        for lid in ["restart-expired", "restart-failed", "restart-cancelled"] {
            assert_eq!(
                outbox
                    .enqueue(obligation(lid, peer, NOW + 20_000), no_record())
                    .await,
                EnqueueOutcome::Queued
            );
            outbox
                .step(
                    at(NOW, 0),
                    &pinned,
                    &ScriptedTransport::with(vec![Err(timeout())]),
                )
                .await;
            match lid {
                "restart-expired" => {
                    outbox
                        .step(
                            at(NOW + 20_000, 20_000),
                            &pinned,
                            &ScriptedTransport::default(),
                        )
                        .await;
                }
                "restart-failed" => {
                    assert_eq!(outbox.drop_recipient(&peer, RECIPIENT_BLOCKED).await, 1);
                }
                _ => assert_eq!(
                    outbox.cancel(&peer, &request_id_for(lid, peer)).await,
                    CancelOutcome::Cancelled
                ),
            }
            assert!(outbox.snapshot().await.is_empty(), "{lid} ended");
        }
    }

    let reloaded = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    reloaded.emit_events_to(tx);
    reloaded.load(NOW + 25_000).await.expect("reload");
    assert!(rx.try_recv().is_err(), "a restart replays nothing");
    for lid in ["restart-expired", "restart-failed", "restart-cancelled"] {
        assert!(
            reloaded
                .settle_late_ack(&request_id_for(lid, peer), &peer, &peer_machine())
                .await,
            "{lid}"
        );
        let ev = rx.try_recv().expect("late delivered event");
        assert_eq!(ev.event_type, DIRECT_SEND_DELIVERED_EVENT);
        assert_eq!(ev.data["logical_id"], lid);
        assert_eq!(ev.data["late"], true);
    }
}

const RIDER_A: &str = "aa";
const RIDER_B: &str = "bb";

fn rider_id(byte: &str) -> String {
    byte.repeat(32)
}

fn rider_obligation(rider: &str, logical_id: &str, recipient: AgentId) -> DirectSendObligation {
    let sub_agent_id = rider_id(rider);
    let sub = AgentId(
        hex::decode(&sub_agent_id)
            .expect("hex")
            .try_into()
            .expect("32 bytes"),
    );
    let mut o = obligation(logical_id, recipient, now_unix_ms() + 3_600_000);
    o.request_id = hex::encode(
        crate::dm::DmLogicalId::parse(logical_id)
            .expect("valid logical id")
            .rider_request_id(agent(1), sub, recipient),
    );
    o.options.rider_dm = Some(RiderDmSender {
        sub_agent_id,
        token_id: 1,
        target_sub_agent_id: "cd".repeat(32),
    });
    o
}

/// Hold `count` sends without a durable write for each.
async fn hold(
    outbox: &DirectSendOutbox,
    count: usize,
    make: impl Fn(usize) -> DirectSendObligation,
) {
    let mut entries = outbox.inner.entries.write().await;
    for i in 0..count {
        let o = make(i);
        entries.entry(o.recipient.clone()).or_default().push(o);
    }
}

#[tokio::test]
async fn rider_dm_sender_cannot_fill_a_recipient_partition() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    let own = RIDER_DM_SENDER_CAPS.per_partition;
    let all = RIDER_DM_ALL_CAPS.per_partition;
    hold(&outbox, own - 1, |i| {
        rider_obligation(RIDER_A, &format!("a-{i}"), peer)
    })
    .await;
    let last = rider_obligation(RIDER_A, "a-last", peer);
    assert_eq!(
        outbox.enqueue(last.clone(), no_record()).await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_A, "a-over", peer), no_record())
            .await,
        EnqueueOutcome::RiderQuota
    );
    assert_ne!(
        outbox.enqueue(last, no_record()).await,
        EnqueueOutcome::RiderQuota,
        "a replay of a held send needs no room"
    );

    hold(&outbox, all - own - 1, |i| {
        rider_obligation(RIDER_B, &format!("b-{i}"), peer)
    })
    .await;
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_B, "b-last", peer), no_record())
            .await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_B, "b-over", peer), no_record())
            .await,
        EnqueueOutcome::RiderQuota,
        "all riders together leave room for the owner"
    );
    assert_eq!(
        outbox
            .enqueue(
                obligation("owner", peer, now_unix_ms() + 60_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );
}

#[tokio::test]
async fn rider_dm_sender_cannot_fill_the_outbox() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    hold(&outbox, RIDER_DM_SENDER_CAPS.total, |i| {
        let peer = agent(10 + u8::try_from(i / 16).expect("small"));
        rider_obligation(RIDER_A, &format!("a-{i}"), peer)
    })
    .await;
    let fresh = agent(200);
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_A, "a-over", fresh), no_record())
            .await,
        EnqueueOutcome::RiderQuota
    );
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_B, "b-1", fresh), no_record())
            .await,
        EnqueueOutcome::Queued,
        "one rider's quota does not limit another"
    );
    assert_eq!(
        outbox
            .enqueue(
                obligation("owner", fresh, now_unix_ms() + 60_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );
}

#[tokio::test]
async fn rider_dm_payload_bytes_count_against_the_sender() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    hold(&outbox, 1, |_| {
        let mut o = rider_obligation(RIDER_A, "big", peer);
        o.payload = vec![0; RIDER_DM_SENDER_CAPS.per_partition_bytes];
        o
    })
    .await;
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_A, "small", peer), no_record())
            .await,
        EnqueueOutcome::RiderQuota
    );
}

/// WHY: ended sends stay in the shared outcome ledger for a day, so a rider
/// that sends fast must not push the owner's receipts out of it.
#[tokio::test]
async fn rider_dm_ended_sends_count_against_the_sender() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outbox = outbox_in(&dir);
    let peer = agent(2);
    {
        let sub_agent_id = rider_id(RIDER_A);
        let mut terminal = outbox.inner.terminal();
        for i in 0..RIDER_DM_SENDER_LEDGER_CAP {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let now_ms = now_unix_ms();
            terminal.note_obligation_meta(
                id,
                &format!("ended-{i}"),
                Some(sub_agent_id.clone()),
                now_ms,
            );
            terminal.record(id, DirectSendTerminal::Delivered, [0; 32], now_ms);
        }
    }
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_A, "a-over", peer), no_record())
            .await,
        EnqueueOutcome::RiderQuota
    );
    assert_eq!(
        outbox
            .enqueue(rider_obligation(RIDER_B, "b-1", peer), no_record())
            .await,
        EnqueueOutcome::Queued
    );
}

#[tokio::test]
async fn rider_dm_outcomes_survive_restart_and_stay_with_their_sender() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rider_a = rider_id(RIDER_A);
    let rid;
    {
        let outbox = outbox_in(&dir);
        let (tx, mut rx) = tokio::sync::broadcast::channel(16);
        outbox.emit_events_to(tx);
        let ob = rider_obligation(RIDER_A, "kept", peer);
        rid = ob.request_id_bytes().expect("request id");
        assert_eq!(
            outbox.enqueue(ob, no_record()).await,
            EnqueueOutcome::Queued
        );
        let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
            reason: "policy".to_string(),
        })]);
        outbox
            .step(at(now_unix_ms(), 0), &unknown, &transport)
            .await;
        let ev = rx.try_recv().expect("failed event");
        assert_eq!(ev.event_type, DIRECT_SEND_FAILED_EVENT);
        assert_eq!(ev.data["logical_id"], "kept");
        assert_eq!(
            ev.data["sub_agent_id"],
            rider_a.as_str(),
            "the outcome names its rider"
        );
        assert_eq!(ev.data["error"], "recipient_rejected");
    }
    let outbox = outbox_in(&dir);
    outbox.load(now_unix_ms()).await.expect("outcomes load");
    let mut terminal = outbox.inner.terminal();
    let (outcome, _) = terminal.get(&rid, now_unix_ms()).expect("outcome kept");
    let (status, error, reason) = outcome.wire();
    assert_eq!(status, "failed");
    assert_eq!(error.as_deref(), Some("recipient_rejected"));
    assert_eq!(reason.as_deref(), Some("policy"));
    assert_eq!(
        terminal.rider_owner_of(&rid, now_unix_ms()).as_deref(),
        Some(rider_a.as_str()),
        "the rider attribution survives the restart"
    );
    assert_ne!(
        terminal.rider_owner_of(&rid, now_unix_ms()).as_deref(),
        Some(rider_id(RIDER_B).as_str())
    );
}

/// Queue a rider DM from `rider` and let the recipient hold it for approval.
async fn rider_pending_approval(
    outbox: &DirectSendOutbox,
    rider: &str,
    logical_id: &str,
    peer: AgentId,
) -> ([u8; 16], crate::dm::InFlightAcks) {
    let ob = rider_obligation(rider, logical_id, peer);
    let rid = ob.request_id_bytes().expect("request id");
    let acks = crate::dm::InFlightAcks::new();
    {
        let _rx = acks.register_for_protocol(
            rid,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            Some(peer_machine()),
        );
        assert!(acks.resolve_for_protocol(
            &rid,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            peer,
            peer_machine(),
            crate::dm::DmAckOutcome::RejectedByPolicy {
                reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
            },
        ));
    }
    assert_eq!(
        outbox.enqueue(ob, LedgerReceipt::of(&acks, &rid)).await,
        EnqueueOutcome::Queued
    );
    let transport = ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
        reason: crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL.to_string(),
    })]);
    let ledger = |id: &[u8; 16]| LedgerReceipt::of(&acks, id);
    outbox.step(at(now_unix_ms(), 0), &ledger, &transport).await;
    assert!(outbox.is_pending_approval(&rid), "{logical_id} is pending");
    (rid, acks)
}

/// Backdate a pending approval, and its attempt, by `age_ms`.
fn backdate_pending(outbox: &DirectSendOutbox, rid: &[u8; 16], age_ms: u64) {
    let then = now_unix_ms().saturating_sub(age_ms) as i64;
    let conn = rusqlite::Connection::open(outbox.db_path()).expect("open db");
    conn.execute(
        "UPDATE terminal_outcomes SET recorded_at_ms = ?1 WHERE request_id = ?2",
        rusqlite::params![then, rid.as_slice()],
    )
    .expect("backdate outcome");
    conn.execute(
        "UPDATE attempt_records SET last_ms = ?1, approval_since_ms = ?1 WHERE request_id = ?2",
        rusqlite::params![then, rid.as_slice()],
    )
    .expect("backdate attempt");
}

const THREE_DAYS_MS: u64 = 3 * 24 * 60 * 60 * 1000;

#[tokio::test]
async fn rider_pending_approval_keeps_its_rider_past_24h_across_restart_and_late_ack() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rider_a = rider_id(RIDER_A);
    let rid;
    {
        let outbox = outbox_in(&dir);
        (rid, _) = rider_pending_approval(&outbox, RIDER_A, "pending-rider", peer).await;
        backdate_pending(&outbox, &rid, THREE_DAYS_MS);
    }
    let outbox = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    outbox.emit_events_to(tx);
    outbox
        .load(now_unix_ms())
        .await
        .expect("reload after 3 days");
    assert!(outbox.is_pending_approval(&rid));
    assert_eq!(
        outbox
            .terminal()
            .rider_owner_of(&rid, now_unix_ms())
            .as_deref(),
        Some(rider_a.as_str()),
        "the rider attribution outlives the 24-hour window while approval is pending"
    );
    assert!(
        outbox.rider_outcomes(&rider_a, now_unix_ms()).is_empty(),
        "a pending approval is not a terminal outcome to replay"
    );

    assert!(
        outbox.settle_late_ack(&rid, &peer, &peer_machine()).await,
        "a late ACK on day 3 settles the rider's pending approval"
    );
    let ev = rx.try_recv().expect("late delivered event");
    assert_eq!(ev.event_type, DIRECT_SEND_DELIVERED_EVENT);
    assert_eq!(ev.data["late"], true);
    assert_eq!(ev.data["logical_id"], "pending-rider");
    assert_eq!(
        ev.data["sub_agent_id"],
        rider_a.as_str(),
        "the day 2-7 late ACK still names the rider"
    );
    let replay = outbox.rider_outcomes(&rider_a.to_ascii_uppercase(), now_unix_ms());
    assert_eq!(
        replay.len(),
        1,
        "replay matches the rider case-insensitively"
    );
    assert_eq!(replay[0].data["status"], "delivered_late");
    assert_eq!(replay[0].data["replay"], true);
}

#[tokio::test]
async fn rider_pending_approval_expiry_is_pushed_to_its_rider() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rider_a = rider_id(RIDER_A);
    let rid;
    {
        let outbox = outbox_in(&dir);
        (rid, _) = rider_pending_approval(&outbox, RIDER_A, "expiring-rider", peer).await;
        backdate_pending(&outbox, &rid, DIRECT_SEND_PENDING_APPROVAL_KEEP_MS + 60_000);
    }
    let outbox = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    outbox.emit_events_to(tx);
    outbox
        .load(now_unix_ms())
        .await
        .expect("reload after 7 days");
    outbox
        .step(
            at(now_unix_ms(), 0),
            &|_| no_record(),
            &ScriptedTransport::with(Vec::new()),
        )
        .await;
    assert_eq!(status(&outbox, peer, &rid).await.status, "expired");
    let mut event = None;
    while let Ok(ev) = rx.try_recv() {
        if ev.event_type == DIRECT_SEND_EXPIRED_EVENT {
            event = Some(ev);
        }
    }
    let event = event.expect("direct_send.expired event");
    assert_eq!(event.data["reason"], "approval_timeout");
    assert_eq!(event.data["logical_id"], "expiring-rider");
    assert_eq!(
        event.data["sub_agent_id"],
        rider_a.as_str(),
        "the expiry of a rider's pending approval names the rider"
    );

    // A late ACK in the 24 hours after the expiry still names the rider.
    assert!(outbox.settle_late_ack(&rid, &peer, &peer_machine()).await);
    let mut late = None;
    while let Ok(ev) = rx.try_recv() {
        if ev.event_type == DIRECT_SEND_DELIVERED_EVENT {
            late = Some(ev);
        }
    }
    let late = late.expect("late delivered event");
    assert_eq!(late.data["sub_agent_id"], rider_a.as_str());
}

#[tokio::test]
async fn rider_outcomes_replay_oldest_first_for_the_sending_rider_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let outbox = outbox_in(&dir);
    outbox.load(now_unix_ms()).await.expect("load");
    for (rider, lid, result) in [
        (RIDER_A, "r-a-1", Ok(())),
        (RIDER_B, "r-b-1", Ok(())),
        (
            RIDER_A,
            "r-a-2",
            Err(DmError::RecipientRejected {
                reason: "policy".to_string(),
            }),
        ),
    ] {
        assert_eq!(
            outbox
                .enqueue(rider_obligation(rider, lid, peer), no_record())
                .await,
            EnqueueOutcome::Queued
        );
        outbox
            .step(
                at(now_unix_ms(), 0),
                &unknown,
                &ScriptedTransport::with(vec![result]),
            )
            .await;
    }
    let replay = outbox.rider_outcomes(&rider_id(RIDER_A), now_unix_ms());
    let ids: Vec<_> = replay
        .iter()
        .map(|ev| ev.data["logical_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, ["r-a-1", "r-a-2"]);
    assert_eq!(replay[0].event_type, DIRECT_SEND_DELIVERED_EVENT);
    assert_eq!(replay[1].event_type, DIRECT_SEND_FAILED_EVENT);
    assert_eq!(replay[1].data["reason"], "policy");
    assert!(replay.iter().all(|ev| ev.data["replay"] == true));
    assert!(outbox
        .rider_outcomes(&rider_id("cc"), now_unix_ms())
        .is_empty());
}

#[tokio::test]
async fn direct_send_failed_event_carries_the_additive_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let outbox = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    outbox.emit_events_to(tx);
    outbox.load(now_unix_ms()).await.expect("load");
    assert_eq!(
        outbox
            .enqueue(
                obligation("with-reason", peer, now_unix_ms() + 3_600_000),
                no_record()
            )
            .await,
        EnqueueOutcome::Queued
    );
    outbox
        .step(
            at(now_unix_ms(), 0),
            &unknown,
            &ScriptedTransport::with(vec![Err(DmError::RecipientRejected {
                reason: "policy".to_string(),
            })]),
        )
        .await;
    let ev = rx.try_recv().expect("failed event");
    assert_eq!(ev.event_type, DIRECT_SEND_FAILED_EVENT);
    assert_eq!(ev.data["error"], "recipient_rejected");
    assert_eq!(ev.data["reason"], "policy");
}

#[tokio::test]
async fn rider_outcome_that_ended_before_any_attempt_replays_its_recipient() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let peer_hex = hex::encode(peer.as_bytes());
    let rider_a = rider_id(RIDER_A);
    let outbox = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    outbox.emit_events_to(tx);
    outbox.load(now_unix_ms()).await.expect("load");

    let expiring = rider_obligation(RIDER_A, "no-attempt-expired", peer);
    let deadline = expiring.deliver_until_ms;
    assert_eq!(
        outbox.enqueue(expiring, no_record()).await,
        EnqueueOutcome::Queued
    );
    let transport = ScriptedTransport::with(Vec::new());
    outbox.step(at(deadline, 0), &unknown, &transport).await;
    let cancelled = rider_obligation(RIDER_A, "no-attempt-cancelled", peer);
    let cancelled_rid = cancelled.request_id_bytes().expect("request id");
    assert_eq!(
        outbox.enqueue(cancelled, no_record()).await,
        EnqueueOutcome::Queued
    );
    assert_eq!(
        outbox.cancel(&peer, &cancelled_rid).await,
        CancelOutcome::Cancelled
    );
    assert_eq!(transport.calls(), 0);
    assert!(outbox.terminal().attempts.is_empty());
    let live: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok()).collect();

    let reloaded = outbox_in(&dir);
    reloaded.load(now_unix_ms()).await.expect("reload");
    for outbox in [&outbox, &reloaded] {
        let replay = outbox.rider_outcomes(&rider_a, now_unix_ms());
        let types: Vec<_> = replay.iter().map(|ev| ev.event_type.as_str()).collect();
        assert_eq!(
            types,
            [DIRECT_SEND_EXPIRED_EVENT, DIRECT_SEND_CANCELLED_EVENT]
        );
        assert!(replay.iter().all(|ev| ev.data["agent_id"] == peer_hex));
        let keys = |events: &[crate::server::sse::SseEvent]| -> Vec<_> {
            events.iter().map(outcome_key).collect()
        };
        assert!(keys(&live).iter().all(Option::is_some));
        assert_eq!(keys(&live), keys(&replay));
    }
}

#[tokio::test]
async fn rider_replay_does_not_preempt_the_announcement_of_an_expired_approval() {
    let dir = tempfile::tempdir().expect("tempdir");
    let peer = agent(2);
    let rider_a = rider_id(RIDER_A);
    let outbox = outbox_in(&dir);
    let (tx, mut rx) = tokio::sync::broadcast::channel(16);
    outbox.emit_events_to(tx);
    let (rid, _) = rider_pending_approval(&outbox, RIDER_A, "unannounced", peer).await;
    let expired_at = now_unix_ms() + DIRECT_SEND_PENDING_APPROVAL_KEEP_MS;

    assert!(outbox.rider_outcomes(&rider_a, expired_at).is_empty());
    assert!(
        outbox.terminal().is_pending_id(&rid),
        "a replay read does not expire an approval"
    );
    outbox.terminal().prune(expired_at);
    assert!(!outbox.terminal().is_pending_id(&rid));
    assert!(
        outbox.rider_outcomes(&rider_a, expired_at).is_empty(),
        "an expiry that is not announced yet is left to the live event"
    );

    outbox.announce_expired_approvals(expired_at + 5).await;
    let live = rx.try_recv().expect("live expiry");
    assert_eq!(live.data["reason"], "approval_timeout");
    let replay = outbox.rider_outcomes(&rider_a, expired_at + 5);
    assert_eq!(replay.len(), 1);
    assert_eq!(replay[0].data["reason"], "approval_timeout");
    assert_eq!(outcome_key(&live), outcome_key(&replay[0]));
}

#[test]
fn replayed_delivery_keeps_the_key_of_its_earlier_sync_event() {
    let mut ledger = TerminalLedger::default();
    let id = [7; 16];
    assert!(ledger.note_sync_delivered(id, [1; 32], NOW));
    ledger.record(id, DirectSendTerminal::Delivered, [1; 32], NOW + 50);
    assert_eq!(ledger.pushed_at_ms(&id, &ledger.entries[&id]), NOW);
}

#[test]
fn outcome_keys_are_pruned_with_the_replay_window() {
    let key = |at_ms| {
        (
            DIRECT_SEND_EXPIRED_EVENT.to_string(),
            "aa".to_string(),
            at_ms,
        )
    };
    let mut keys = HashSet::from([key(NOW), key(NOW + 1)]);
    prune_outcome_keys(&mut keys, NOW + DIRECT_SEND_OUTCOMES_KEEP_MS);
    assert_eq!(keys, HashSet::from([key(NOW + 1)]));
}

fn numbered_id(kind: u8, n: usize) -> [u8; 16] {
    let mut id = [kind; 16];
    id[..8].copy_from_slice(&(n as u64).to_be_bytes());
    id
}

#[test]
fn pending_approvals_do_not_use_up_the_metadata_cap_of_ended_sends() {
    const PENDING: usize = 16;
    let mut ledger = TerminalLedger::default();
    let end = |ledger: &mut TerminalLedger, id, outcome, now_ms| {
        ledger.record(id, outcome, [0; 32], now_ms);
        ledger.note_obligation_meta(id, "kept", Some(rider_id(RIDER_A)), now_ms);
    };
    for n in 0..PENDING {
        let pending = DirectSendTerminal::PendingApproval;
        end(&mut ledger, numbered_id(1, n), pending, NOW);
    }
    for n in 0..DIRECT_SEND_OUTCOMES_CAP {
        let at_ms = NOW + 1 + n as u64;
        let delivered = DirectSendTerminal::Delivered;
        end(&mut ledger, numbered_id(2, n), delivered, at_ms);
    }
    let total = PENDING + DIRECT_SEND_OUTCOMES_CAP;
    assert_eq!(ledger.logical_ids.len(), total);
    assert_eq!(ledger.rider_owners.len(), total);

    let newest = numbered_id(3, 0);
    let now_ms = NOW + 1 + DIRECT_SEND_OUTCOMES_CAP as u64;
    end(&mut ledger, newest, DirectSendTerminal::Delivered, now_ms);
    assert_eq!(ledger.rider_owners.len(), total);
    assert!(ledger.rider_owner_of(&newest, now_ms).is_some());
    assert!(ledger.rider_owner_of(&numbered_id(2, 0), now_ms).is_none());
    assert!((0..PENDING).all(|n| {
        let id = numbered_id(1, n);
        ledger.rider_owner_of(&id, now_ms).is_some() && ledger.logical_id_of(&id, now_ms).is_some()
    }));
}

#[tokio::test]
async fn restart_keeps_the_metadata_of_pending_and_ended_sends_at_both_caps() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rider_a = rider_id(RIDER_A);
    let recipient = hex::encode(agent(2).as_bytes());
    let first = outbox_in(&dir);
    first.load(now_unix_ms()).await.expect("create database");
    let now_ms = now_unix_ms();
    let pending_total = DIRECT_SEND_OUTCOMES_CAP + 1;
    let ended_total = DIRECT_SEND_OUTCOMES_CAP - 1;
    {
        let mut conn = rusqlite::Connection::open(first.db_path()).expect("open db");
        let tx = conn.transaction().expect("begin");
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO terminal_outcomes (
                         request_id, status, error, payload_digest, recorded_at_ms, seq, reason,
                         logical_id, sub_agent_id, recipient
                     ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, 'kept', ?7, ?8)",
                )
                .expect("prepare");
            let mut add = |id: [u8; 16], outcome: DirectSendTerminal, at_ms: u64, seq: usize| {
                let (status, _, reason) = outcome.wire();
                insert
                    .execute(rusqlite::params![
                        id.as_slice(),
                        status,
                        [0u8; 32].as_slice(),
                        at_ms as i64,
                        seq as i64,
                        reason,
                        rider_a,
                        recipient,
                    ])
                    .expect("insert");
            };
            for n in 0..pending_total {
                let pending = DirectSendTerminal::PendingApproval;
                add(numbered_id(1, n), pending, now_ms - THREE_DAYS_MS, n);
            }
            for n in 0..ended_total {
                let delivered = DirectSendTerminal::Delivered;
                add(
                    numbered_id(2, n),
                    delivered,
                    now_ms - 60_000,
                    pending_total + n,
                );
            }
        }
        tx.commit().expect("commit");
    }

    let restarted = outbox_in(&dir);
    restarted.load(now_unix_ms()).await.expect("reload");
    let now_ms = now_unix_ms();
    let terminal = restarted.terminal();
    let evicted = numbered_id(1, 0);
    assert!(!terminal.is_pending_id(&evicted));
    assert_eq!(
        terminal.entries[&evicted].expired_reason,
        Some(PENDING_APPROVAL_EVICTED)
    );
    assert!(terminal.is_pending_id(&numbered_id(1, 1)));
    let ids = (0..pending_total)
        .map(|n| numbered_id(1, n))
        .chain((0..ended_total).map(|n| numbered_id(2, n)));
    for id in ids {
        assert_eq!(
            terminal.rider_owner_of(&id, now_ms).as_deref(),
            Some(rider_a.as_str())
        );
        assert_eq!(terminal.logical_id_of(&id, now_ms).as_deref(), Some("kept"));
        assert_eq!(
            terminal.recipient_of(&id).as_deref(),
            Some(recipient.as_str())
        );
    }
}
