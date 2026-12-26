#![cfg(test)]
//! Queued rider DMs: what the sending rider learns, whose ids they use, and
//! what the worker checks again before each attempt.

use super::*;
use crate::server::routes::direct_outbox::{
    AgentDirectSendTransport, DirectSendNow, DirectSendObligation, DirectSendReceipt,
    DirectSendTransport, LedgerReceipt, TransportFuture,
};
use futures::StreamExt as _;
use x0x::contacts::TrustLevel;
use x0x::dm::DmError;

const HOUR_MS: u64 = 60 * 60 * 1_000;

/// A transport whose every attempt ends with the same result.
struct FixedTransport(fn() -> Result<(), DmError>);

impl DirectSendTransport for FixedTransport {
    fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn send(
        &self,
        _recipient: AgentId,
        _payload: Vec<u8>,
        _config: x0x::dm::DmSendConfig,
        _budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        Box::pin(async move { (self.0)() })
    }
}

/// A transport that hands each attempt to the real durable receiver.
struct ReceiverTransport(tokio::sync::Mutex<x0x::dm_inbox::tests::DurableReceiverFixture>);

impl DirectSendTransport for ReceiverTransport {
    fn recipient_blocked(&self, _recipient: AgentId) -> TransportFuture<'_, bool> {
        Box::pin(async { false })
    }

    fn send(
        &self,
        _recipient: AgentId,
        payload: Vec<u8>,
        config: x0x::dm::DmSendConfig,
        _budget: Duration,
    ) -> TransportFuture<'_, Result<(), DmError>> {
        Box::pin(async move {
            let request_id = config.logical_request_id.expect("logical_request_id");
            assert!(self.0.lock().await.deliver(request_id, &payload).await);
            Ok(())
        })
    }
}

fn sub_hex() -> String {
    hex::encode(AgentKeypair::generate().unwrap().agent_id().as_bytes())
}

fn request_id_of(body: &serde_json::Value) -> [u8; 16] {
    hex::decode(body["request_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

async fn read_json(resp: Response) -> (StatusCode, serde_json::Value) {
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

impl Local {
    /// Queue a rider DM at once, with a deadline and no first attempt.
    async fn queue(
        &self,
        rider: &LocalRider,
        daemon: &Remote,
        target_sub: &str,
        logical_id: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        read_json(
            rider_dm_send(
                State(Arc::clone(&self.state)),
                axum::extract::Extension(rider.actor.clone()),
                Json(RiderDmSendRequest {
                    daemon_agent_id: daemon.hex(),
                    target_sub_agent_id: target_sub.to_string(),
                    body: body.to_string(),
                    logical_id: Some(logical_id.to_string()),
                    deliver_until_ms: Some(x0x::dm::now_unix_ms() + HOUR_MS),
                    ..Default::default()
                }),
            )
            .await,
        )
        .await
    }

    /// Queue a rider DM that must be accepted, and return its request id.
    async fn queue_ok(
        &self,
        rider: &LocalRider,
        daemon: &Remote,
        target_sub: &str,
        logical_id: &str,
    ) -> [u8; 16] {
        let (status, body) = self
            .queue(rider, daemon, target_sub, logical_id, "queued body")
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        request_id_of(&body)
    }

    async fn step_at(&self, wall_ms: u64, transport: &dyn DirectSendTransport) {
        let acks = self.state.agent.dm_inflight_acks();
        self.state
            .direct_send_outbox
            .step(
                DirectSendNow {
                    wall_ms,
                    mono_ms: 5_000,
                },
                &|id: &[u8; 16]| LedgerReceipt::of(&acks, id),
                transport,
            )
            .await;
    }

    /// One worker pass through the transport the daemon uses.
    async fn retry(&self) {
        let transport = AgentDirectSendTransport(&self.state);
        self.step_at(x0x::dm::now_unix_ms(), &transport).await;
    }

    async fn held(&self) -> Vec<DirectSendObligation> {
        self.state.direct_send_outbox.snapshot().await
    }

    async fn receipt(&self, daemon: &Remote, request_id: &[u8; 16]) -> DirectSendReceipt {
        let acks = self.state.agent.dm_inflight_acks();
        self.state
            .direct_send_outbox
            .receipt(
                &daemon.id(),
                request_id,
                LedgerReceipt::of(&acks, request_id),
            )
            .await
    }

    /// The send ended as `recipient_rejected` with `reason`.
    async fn assert_rejected(&self, daemon: &Remote, request_id: &[u8; 16], reason: &str) {
        assert!(self.held().await.is_empty(), "{reason} is terminal");
        let receipt = self.receipt(daemon, request_id).await;
        assert_eq!(receipt.status, "failed");
        assert_eq!(receipt.error.as_deref(), Some("recipient_rejected"));
        assert_eq!(receipt.reason.as_deref(), Some(reason));
    }

    /// A daemon of another user that a received `Dm` ShareGrant covers, and
    /// the store that holds the grant.
    async fn granted_daemon(&self) -> (Remote, Arc<x0x::share_grant::ShareGrantStore>) {
        let grantor = UserKeypair::generate().unwrap();
        let remote = Remote::new();
        self.announce(&remote, Some(&grantor)).await;
        self.bind(&remote).await;
        self.set_trust(&remote, TrustLevel::Known).await;
        let now = unix_now_secs();
        let grants = Arc::new(x0x::share_grant::ShareGrantStore::in_memory(
            self.state.agent.agent_id(),
            None,
        ));
        let grant = x0x::share_grant::ShareGrant::sign(
            &grantor,
            [0xa1; 32],
            x0x::share_grant::Grantee::Agent(self.state.agent.agent_id()),
            vec![remote.id()],
            vec![x0x::share_grant::ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        grants.accept(grant, now).await.unwrap();
        self.state
            .agent
            .owner_trust()
            .install_share_grant_store(Arc::clone(&grants));
        (remote, grants)
    }

    async fn events(&self, rider: &LocalRider) -> axum::body::BodyDataStream {
        let resp = rider_events_sse(
            State(Arc::clone(&self.state)),
            axum::extract::Extension(rider.actor.clone()),
            Query(RiderEventsParams::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        resp.into_body().into_data_stream()
    }
}

/// The next `direct_send.*` outcome event, or `None` when `wait` ends first.
/// The rider stream forwards main's `direct_send.*` events (C2: #2842's
/// `dm_outcome` was dropped). Returns the event `data`, with `"type"` added.
async fn next_outcome(
    stream: &mut axum::body::BodyDataStream,
    wait: Duration,
) -> Option<serde_json::Value> {
    tokio::time::timeout(wait, async {
        while let Some(chunk) = stream.next().await {
            let text = String::from_utf8(chunk.unwrap().to_vec()).unwrap();
            if !text.contains("event: direct_send.") {
                continue;
            }
            let raw_id = text
                .lines()
                .find_map(|line| line.strip_prefix("id: "))
                .expect("outcome carries opaque monotonic cursor");
            let (hw, seq) =
                parse_rider_sse_cursor(raw_id).expect("outcome id must parse as opaque r1 cursor");
            assert_eq!(
                hw, 0,
                "an outcome must not move the client's inbox watermark: {text}"
            );
            assert!(seq >= 1, "monotonic cursor seq must be >= 1: {text}");
            let data = text
                .lines()
                .find_map(|line| line.strip_prefix("data: "))
                .expect("outcome data");
            let frame: serde_json::Value = serde_json::from_str(data).unwrap();
            let mut inner = frame["data"].clone();
            inner["type"] = frame["type"].clone();
            return Some(inner);
        }
        None
    })
    .await
    .ok()
    .flatten()
}

const PUSH_WAIT: Duration = Duration::from_secs(5);
const QUIET_WAIT: Duration = Duration::from_millis(300);

#[tokio::test]
async fn rider_dm_outcomes_are_pushed_to_the_sending_rider_only() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let other = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    // As the daemon does at startup: outbox outcome events reach the
    // broadcast stream that /rider/events forwards.
    local
        .state
        .direct_send_outbox
        .emit_events_to(local.state.broadcast_tx.clone());
    local
        .state
        .direct_send_outbox
        .set_local_agent_id(local.hex());
    let mut sender_events = local.events(&sender).await;
    let mut other_events = local.events(&other).await;
    assert!(next_outcome(&mut sender_events, QUIET_WAIT).await.is_none());
    assert!(next_outcome(&mut other_events, QUIET_WAIT).await.is_none());

    let delivered = local.queue_ok(&sender, &studio, &target, "out-ok").await;
    local
        .step_at(x0x::dm::now_unix_ms(), &FixedTransport(|| Ok(())))
        .await;
    let event = next_outcome(&mut sender_events, PUSH_WAIT)
        .await
        .expect("delivered is pushed");
    assert_eq!(event["logical_id"], "out-ok");
    assert_eq!(event["request_id"], hex::encode(delivered));
    assert_eq!(event["status"], "delivered");
    assert_eq!(event["sub_agent_id"], sender.sub_hex);
    assert_eq!(event["agent_id"], studio.hex());
    assert_eq!(event["type"], "direct_send.delivered");
    assert_eq!(event["replay"], false);
    assert!(event.get("error").is_none(), "{event}");

    let failed = local.queue_ok(&sender, &studio, &target, "out-fail").await;
    local
        .step_at(
            x0x::dm::now_unix_ms(),
            &FixedTransport(|| {
                Err(DmError::RecipientRejected {
                    reason: "policy".to_string(),
                })
            }),
        )
        .await;
    let event = next_outcome(&mut sender_events, PUSH_WAIT)
        .await
        .expect("failed is pushed");
    assert_eq!(event["logical_id"], "out-fail");
    assert_eq!(event["type"], "direct_send.failed");
    assert_eq!(event["error"], "recipient_rejected");
    assert_eq!(event["reason"], "policy");
    local.assert_rejected(&studio, &failed, "policy").await;

    local.queue_ok(&sender, &studio, &target, "out-late").await;
    local
        .step_at(
            x0x::dm::now_unix_ms() + 2 * HOUR_MS,
            &FixedTransport(|| Ok(())),
        )
        .await;
    let event = next_outcome(&mut sender_events, PUSH_WAIT)
        .await
        .expect("expired is pushed");
    assert_eq!(event["logical_id"], "out-late");
    assert_eq!(event["type"], "direct_send.expired");

    assert!(
        next_outcome(&mut other_events, QUIET_WAIT).await.is_none(),
        "another rider must not see these outcomes"
    );
    drop(sender_events);
    drop(other_events);

    let mut again = local.events(&sender).await;
    for logical_id in ["out-ok", "out-fail", "out-late"] {
        let event = next_outcome(&mut again, PUSH_WAIT)
            .await
            .expect("outcomes replay on connect");
        assert_eq!(event["logical_id"], logical_id);
        assert_eq!(event["agent_id"], studio.hex());
        assert_eq!(event["replay"], true);
    }
    let mut other_again = local.events(&other).await;
    assert!(next_outcome(&mut other_again, QUIET_WAIT).await.is_none());
}

#[tokio::test]
async fn rider_dm_queued_body_names_only_paths_the_rider_may_use() {
    let local = Local::new().await;
    let mut rider = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    let (_, body) = local.queue(&rider, &studio, &target, "path-1", "a").await;
    assert_eq!(body["events_path"], "/rider/events");
    assert!(body.get("receipt_path").is_none(), "{body}");

    if let ActorContext::Rider { scopes, .. } = &mut rider.actor {
        scopes.retain(|scope| scope == "dm:send");
    }
    let (status, body) = local.queue(&rider, &studio, &target, "path-2", "a").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(body.get("events_path").is_none(), "{body}");
    assert!(body.get("receipt_path").is_none(), "{body}");
}

#[tokio::test]
async fn rider_dm_logical_ids_do_not_meet_the_owners_or_another_riders() {
    let local = Local::new().await;
    let first = local.rider().await;
    let second = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();

    let owner_send: crate::server::routes::direct::DirectSendRequest =
        serde_json::from_value(serde_json::json!({
            "agent_id": studio.hex(),
            "payload": BASE64.encode(b"owner bytes"),
            "logical_id": "shared",
            "deliver_until_ms": x0x::dm::now_unix_ms() + HOUR_MS,
        }))
        .unwrap();
    let (status, owner_body) = read_json(
        crate::server::routes::direct::direct_send(
            State(Arc::clone(&local.state)),
            axum::extract::Extension(ActorContext::Owner { durable: true }),
            Json(owner_send),
        )
        .await
        .into_response(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{owner_body}");

    let (status, first_body) = local
        .queue(&first, &studio, &target, "shared", "first bytes")
        .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "a rider must not learn that the owner used this id: {first_body}"
    );
    let (status, second_body) = local
        .queue(&second, &studio, &target, "shared", "second bytes")
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{second_body}");
    let ids = [&owner_body, &first_body, &second_body].map(request_id_of);
    assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
    assert_eq!(local.held().await.len(), 3);

    let (status, replay) = local
        .queue(&first, &studio, &target, "shared", "first bytes")
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{replay}");
    assert_eq!(replay["request_id"], first_body["request_id"]);
    assert_eq!(local.held().await.len(), 3);
    let (status, conflict) = local
        .queue(&first, &studio, &target, "shared", "other bytes")
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");

    let first_payload = local
        .held()
        .await
        .into_iter()
        .find(|o| o.request_id == first_body["request_id"])
        .unwrap()
        .payload;
    let receiver = ReceiverTransport(tokio::sync::Mutex::new(
        x0x::dm_inbox::tests::DurableReceiverFixture::new().await,
    ));
    for _ in 0..3 {
        local.step_at(x0x::dm::now_unix_ms(), &receiver).await;
    }
    assert!(local.held().await.is_empty());
    let mut receiver = receiver.0.lock().await;
    for id in ids {
        assert_eq!(receiver.committed_records(id).len(), 1);
    }
    assert_eq!(receiver.drain_dispatched().len(), 3);
    assert!(receiver.deliver(ids[1], &first_payload).await, "re-ACKed");
    assert_eq!(receiver.committed_records(ids[1]).len(), 1);
    assert!(
        receiver.drain_dispatched().is_empty(),
        "the receiver keeps one copy of a replayed rider DM"
    );
}

#[tokio::test]
async fn rider_dm_retry_ends_when_the_sender_is_revoked() {
    let local = Local::new().await;
    let studio = local.same_owner_daemon().await;
    let sub = AgentKeypair::generate().unwrap();
    let rider = local.rider_as(&sub).await;
    let request_id = local
        .queue_ok(&rider, &studio, &sub_hex(), "sender-revoked")
        .await;
    let record = x0x::revocation::RevocationRecord::sign(
        x0x::revocation::RevokedSubject::Agent(sub.agent_id()),
        sub.public_key(),
        sub.secret_key(),
        unix_now_secs(),
        None,
    )
    .unwrap();
    assert!(local
        .state
        .agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(record, None)
        .unwrap());
    local.retry().await;
    local
        .assert_rejected(&studio, &request_id, "sender_revoked")
        .await;
}

#[tokio::test]
async fn rider_dm_retry_ends_when_the_rider_is_unenrolled() {
    let local = Local::new().await;
    let studio = local.same_owner_daemon().await;
    let rider = local.rider().await;
    let request_id = local
        .queue_ok(&rider, &studio, &sub_hex(), "sender-removed")
        .await;
    local
        .state
        .rider_tokens
        .lock()
        .await
        .revoke_family(rider.record.effective_family_id(), unix_now_secs())
        .await
        .unwrap();
    local.retry().await;
    local
        .assert_rejected(&studio, &request_id, "sender_token_inactive")
        .await;
}

#[tokio::test]
async fn rider_dm_retry_survives_a_token_refresh() {
    let local = Local::new().await;
    let studio = local.same_owner_daemon().await;
    let rider = local.rider().await;
    local
        .queue_ok(&rider, &studio, &sub_hex(), "sender-refreshed")
        .await;
    let old = &rider.record;
    local
        .state
        .rider_tokens
        .lock()
        .await
        .rotate_family(
            old.effective_family_id(),
            old.token_id,
            old.refresh_seq,
            old.groups.clone(),
            old.scopes.clone(),
            Vec::new(),
            600,
            unix_now_secs() + 3_600,
            old.delegation.clone().unwrap(),
            unix_now_secs(),
        )
        .await
        .unwrap();
    local.retry().await;
    let held = local.held().await;
    assert_eq!(held.len(), 1, "a refreshed token keeps the send");
    assert_eq!(held[0].retry_count, 1, "the worker made its attempt");
}

#[tokio::test]
async fn rider_dm_retry_ends_when_the_target_leaves_the_allow_policy() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let target = local.trusted_daemon(None).await;
    let request_id = local
        .queue_ok(&rider, &target, &sub_hex(), "target-demoted")
        .await;
    local.set_trust(&target, TrustLevel::Known).await;
    local.retry().await;
    local
        .assert_rejected(&target, &request_id, "target_not_allowed")
        .await;
}

#[tokio::test]
async fn rider_dm_retry_ends_when_the_target_sub_agent_is_blocked() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let (target, _grants) = local.granted_daemon().await;
    let target_sub = AgentKeypair::generate().unwrap().agent_id();
    let request_id = local
        .queue_ok(
            &rider,
            &target,
            &hex::encode(target_sub.as_bytes()),
            "target-sub-blocked",
        )
        .await;
    local
        .state
        .contacts
        .write()
        .await
        .set_trust(&target_sub, TrustLevel::Blocked);
    local.retry().await;
    local
        .assert_rejected(&target, &request_id, "target_blocked")
        .await;
}

#[tokio::test]
async fn rider_dm_retry_is_kept_while_trust_evidence_is_busy() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let (target, grants) = local.granted_daemon().await;
    local
        .queue_ok(&rider, &target, &sub_hex(), "evidence-busy")
        .await;

    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&entered);
    let (release, release_rx) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        let held = grants.hold_state_for_testing();
        signal.notify_one();
        let _ = release_rx.recv_timeout(Duration::from_secs(10));
        drop(held);
    });
    entered.notified().await;
    local.retry().await;
    let _ = release.send(());
    writer.join().unwrap();

    let held = local.held().await;
    assert_eq!(held.len(), 1, "busy evidence is retryable");
    assert_eq!(held[0].retry_count, 1);
    assert_eq!(
        held[0].last_error.as_deref(),
        Some("local_gossip_unavailable")
    );
}

#[tokio::test]
async fn rider_dm_retry_is_kept_during_a_revocation_resync() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;
    local
        .queue_ok(&rider, &studio, &sub_hex(), "resync-hold")
        .await;
    *local.state.agent.revocation_set().write().await =
        x0x::revocation::RevocationSet::quarantined_carrier(
            crate::revocation::REVOCATION_CARRIER_V1,
        );
    local.retry().await;
    let held = local.held().await;
    assert_eq!(held.len(), 1);
    assert_eq!(
        held[0].last_error.as_deref(),
        Some("local_gossip_unavailable")
    );
}

#[tokio::test]
async fn rider_dm_retry_is_bound_to_the_admitted_machine() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let request_id = local
        .queue_ok(&rider, &studio, &sub_hex(), "machine-moved")
        .await;
    assert!(local.state.agent.capability_store().insert(
        studio.id(),
        MachineId([0x88; 32]),
        x0x::dm::DmCapabilities::v3_durable_gossip_ready(vec![1; 1184]),
        x0x::dm::now_unix_ms(),
    ));
    local.retry().await;
    assert!(local.held().await.is_empty(), "a moved machine is terminal");
    let receipt = local.receipt(&studio, &request_id).await;
    assert_eq!(receipt.status, "failed");
    assert_eq!(receipt.error.as_deref(), Some("recipient_machine_changed"));
}

impl Local {
    /// `POST /direct/send` as the owner to a rider, queued with a deadline.
    async fn owner_queue(
        &self,
        daemon: &Remote,
        target_sub: Option<&str>,
        logical_id: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let mut req = serde_json::json!({
            "agent_id": daemon.hex(),
            "payload": BASE64.encode(body),
            "logical_id": logical_id,
            "deliver_until_ms": x0x::dm::now_unix_ms() + HOUR_MS,
        });
        if let Some(target_sub) = target_sub {
            req["target_sub_agent_id"] = serde_json::json!(target_sub);
        }
        read_json(
            crate::server::routes::direct::direct_send(
                State(Arc::clone(&self.state)),
                axum::extract::Extension(ActorContext::Owner { durable: true }),
                Json(serde_json::from_value(req).unwrap()),
            )
            .await
            .into_response(),
        )
        .await
    }

    /// End a held send with no attempt, so only its history row knows its bytes.
    async fn leave_only_history(&self, daemon: &Remote, request_id: &[u8; 16]) {
        assert_eq!(
            self.state
                .direct_send_outbox
                .cancel(&daemon.id(), request_id)
                .await,
            crate::server::routes::direct_outbox::CancelOutcome::Cancelled
        );
    }

    fn outbound_rows_to(&self, daemon_hex: &str) -> usize {
        self.state
            .agent
            .history()
            .unwrap()
            .store()
            .query(&HistoryQuery {
                scope: Some(Scope::Dm(daemon_hex.to_string())),
                ..Default::default()
            })
            .unwrap()
            .iter()
            .filter(|row| row.record.direction == x0x::history::Direction::Outbound)
            .count()
    }
}

#[tokio::test]
async fn queued_owner_rider_dm_conflicts_with_a_retained_history_row() {
    let local = Local::new().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    let (status, first) = local
        .owner_queue(&studio, Some(&target), "owner-1", "first")
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    let request_id = request_id_of(&first);
    let first_payload = local.held().await.remove(0).payload;
    local.leave_only_history(&studio, &request_id).await;

    for (target_sub, body) in [(target.as_str(), "other"), (sub_hex().as_str(), "first")] {
        let (status, refused) = local
            .owner_queue(&studio, Some(target_sub), "owner-1", body)
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "idempotency_conflict");
        assert!(local.held().await.is_empty());
    }

    let (status, replay) = local
        .owner_queue(&studio, Some(&target), "owner-1", "first")
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{replay}");
    assert_eq!(local.held().await[0].payload, first_payload);

    let (status, plain) = local.owner_queue(&studio, None, "owner-2", "plain").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{plain}");
    local
        .leave_only_history(&studio, &request_id_of(&plain))
        .await;
    let (status, refused) = local
        .owner_queue(&studio, Some(&target), "owner-2", "plain")
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "idempotency_conflict");
}

/// Queue the held send again with `delegation` from `sub_agent_id`, as if it
/// had been accepted that way.
async fn requeue_with_delegation(
    local: &Local,
    daemon: &Remote,
    request_id: &[u8; 16],
    sub_agent_id: &str,
    delegation: x0x::groups::RiderDelegation,
) {
    let mut held = local.held().await.remove(0);
    local.leave_only_history(daemon, request_id).await;
    let mut envelope: RiderDmEnvelope = serde_json::from_slice(&held.payload).unwrap();
    envelope.rider_provenance.sub_agent_id = sub_agent_id.to_string();
    envelope.rider_provenance.delegation = delegation;
    held.payload = serde_json::to_vec(&envelope).unwrap();
    let acks = local.state.agent.dm_inflight_acks();
    assert_eq!(
        local
            .state
            .direct_send_outbox
            .enqueue(held, LedgerReceipt::of(&acks, request_id))
            .await,
        crate::server::routes::direct_outbox::EnqueueOutcome::Queued
    );
}

#[tokio::test]
async fn rider_dm_retry_ends_when_the_queued_delegation_expired_or_does_not_verify() {
    let local = Local::new().await;
    let studio = local.same_owner_daemon().await;
    let sub = AgentKeypair::generate().unwrap();
    let rider = local.rider_as(&sub).await;
    let now = unix_now_secs();
    let expired = delegation_for(&local.owner, &sub, &local.hex(), now - 3_600);
    let other_daemon = delegation_for(&local.owner, &sub, &studio.hex(), now);
    let other_sub = AgentKeypair::generate().unwrap();
    let other_sub_hex = hex::encode(other_sub.agent_id().as_bytes());
    let other_rider = delegation_for(&local.owner, &other_sub, &local.hex(), now);
    for (logical_id, sub_agent_id, delegation, reason) in [
        ("expired", &rider.sub_hex, expired, "delegation_expired"),
        (
            "other-daemon",
            &rider.sub_hex,
            other_daemon,
            "delegation_invalid",
        ),
        (
            "other-rider",
            &other_sub_hex,
            other_rider,
            "delegation_invalid",
        ),
    ] {
        let request_id = local
            .queue_ok(&rider, &studio, &sub_hex(), logical_id)
            .await;
        requeue_with_delegation(&local, &studio, &request_id, sub_agent_id, delegation).await;
        local.retry().await;
        local.assert_rejected(&studio, &request_id, reason).await;
    }
}

#[tokio::test]
async fn rider_dm_sync_replay_refuses_recorded_bytes_with_an_expired_delegation() {
    let local = Local::new().await;
    let sub = AgentKeypair::generate().unwrap();
    let rider = local.rider_as(&sub).await;
    let me = local.state.agent.agent_id();
    let target = sub_hex();
    let now = unix_now_secs();
    let replay = |logical_id: &'static str| {
        let (local, rider, target) = (&local, &rider, &target);
        async move {
            read_json(
                rider_dm_send(
                    State(Arc::clone(&local.state)),
                    axum::extract::Extension(rider.actor.clone()),
                    Json(RiderDmSendRequest {
                        daemon_agent_id: local.hex(),
                        target_sub_agent_id: target.clone(),
                        body: "recorded".to_string(),
                        logical_id: Some(logical_id.to_string()),
                        ..Default::default()
                    }),
                )
                .await,
            )
            .await
        }
    };
    for (logical_id, signed_at) in [
        ("live", now),
        ("expired", now - 3_600),
        ("expired-delivered", now - 3_600),
    ] {
        let envelope = RiderDmEnvelope {
            version: RIDER_DM_ENVELOPE_VERSION,
            content_type: RIDER_DM_CONTENT_TYPE.to_string(),
            target_sub_agent_id: target.clone(),
            body: "recorded".to_string(),
            rider_provenance: x0x::groups::RiderProvenance {
                sub_agent_id: rider.sub_hex.clone(),
                rider_token_id: rider.record.token_id,
                rider_token_hash: rider.record.token_hash.clone(),
                scope: format!("dm:{target}"),
                delegation: delegation_for(&local.owner, &sub, &local.hex(), signed_at),
            },
            sent_at_ms: Some(1),
        };
        let payload = serde_json::to_vec(&envelope).unwrap();
        let request_id = x0x::dm::DmLogicalId::parse(logical_id)
            .unwrap()
            .rider_request_id(me, sub.agent_id(), me);
        assert!(local
            .state
            .agent
            .record_queued_dm(&me, &payload, request_id)
            .await
            .is_some());
        if logical_id == "expired-delivered" {
            let acks = local.state.agent.dm_inflight_acks();
            let machine = local.state.agent.machine_id();
            let durable = x0x::dm::DM_PROTOCOL_DURABLE_ACK;
            let _rx = acks.register_for_protocol(request_id, durable, me, Some(machine));
            acks.set_payload_digest(&request_id, blake3::hash(&payload).into());
            assert!(acks.resolve_for_protocol(
                &request_id,
                durable,
                me,
                machine,
                x0x::dm::DmAckOutcome::Accepted,
            ));
        }
    }

    let mut wake_rx = local.state.rider_wake_tx.subscribe();
    let (status, body) = replay("expired").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["reason"], "delegation_expired", "{body}");
    assert!(wake_rx.try_recv().is_err());
    assert!(local.held().await.is_empty());

    for logical_id in ["live", "expired-delivered"] {
        let (status, body) = replay(logical_id).await;
        assert_eq!(status, StatusCode::OK, "{logical_id}: {body}");
    }
}

fn with_sent_at(payload: &[u8], sent_at_ms: u64) -> Vec<u8> {
    let mut envelope: RiderDmEnvelope = serde_json::from_slice(payload).unwrap();
    envelope.sent_at_ms = Some(sent_at_ms);
    serde_json::to_vec(&envelope).unwrap()
}

/// Both sends looked the `logical_id` up before either wrote its row, so each
/// carries its own `sent_at_ms`.
#[tokio::test]
async fn rider_dm_that_lost_the_logical_id_race_sends_the_winners_bytes() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let request_id = local.queue_ok(&rider, &studio, &sub_hex(), "raced").await;
    let winner = local.held().await.remove(0);
    let sent_at = serde_json::from_slice::<RiderDmEnvelope>(&winner.payload)
        .unwrap()
        .sent_at_ms
        .unwrap();
    let queue = |payload: Vec<u8>| {
        let mut obligation = winner.clone();
        obligation.payload = payload;
        let acks = local.state.agent.dm_inflight_acks();
        let (local, studio) = (&local, &studio);
        async move {
            crate::server::routes::direct::queue_direct_send_with_history(
                &local.state.agent,
                &local.state.direct_send_outbox,
                studio.id(),
                request_id,
                obligation,
                LedgerReceipt::of(&acks, &request_id),
            )
            .await
            .0
        }
    };

    let loser = with_sent_at(&winner.payload, sent_at + 1);
    assert_eq!(queue(loser.clone()).await, StatusCode::ACCEPTED);
    let mut other: RiderDmEnvelope = serde_json::from_slice(&loser).unwrap();
    other.body = "another body".to_string();
    let other = serde_json::to_vec(&other).unwrap();
    assert_eq!(queue(other.clone()).await, StatusCode::CONFLICT);
    let held = local.held().await;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].payload, winner.payload);

    let me = local.state.agent.agent_id();
    let config = || x0x::dm::DmSendConfig {
        logical_request_id: Some([0x5a; 16]),
        ..rider_dm_send_config()
    };
    for payload in [winner.payload.clone(), loser] {
        local
            .state
            .agent
            .send_direct_with_config(&me, payload, config())
            .await
            .unwrap();
    }
    assert!(matches!(
        local
            .state
            .agent
            .send_direct_with_config(&me, other, config())
            .await,
        Err(DmError::IdempotencyConflict(_))
    ));
    assert_eq!(local.outbound_rows_to(&local.hex()), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_identical_sends_with_one_logical_id_do_not_conflict() {
    let local = Local::new().await;
    let rider = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    let staggered = |i: u64| tokio::time::sleep(Duration::from_millis(i));

    let queued = futures::future::join_all((0..8).map(|i| {
        let (local, rider, studio, target) = (&local, &rider, &studio, &target);
        async move {
            staggered(i).await;
            local
                .queue(rider, studio, target, "same", "same body")
                .await
        }
    }))
    .await;
    for (status, body) in queued {
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    }
    let owner_queued = futures::future::join_all((0..8).map(|i| {
        let (local, studio, target) = (&local, &studio, &target);
        async move {
            staggered(i).await;
            local
                .owner_queue(studio, Some(target), "same", "same body")
                .await
        }
    }))
    .await;
    for (status, body) in owner_queued {
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    }
    assert_eq!(local.held().await.len(), 2, "one for each sender");

    let local_hex = local.hex();
    let delivered = futures::future::join_all((0..8).map(|i| {
        let (local, rider, target, local_hex) = (&local, &rider, &target, &local_hex);
        async move {
            staggered(i).await;
            read_json(
                rider_dm_send(
                    State(Arc::clone(&local.state)),
                    axum::extract::Extension(rider.actor.clone()),
                    Json(RiderDmSendRequest {
                        daemon_agent_id: local_hex.clone(),
                        target_sub_agent_id: target.clone(),
                        body: "same body".to_string(),
                        logical_id: Some("same".to_string()),
                        ..Default::default()
                    }),
                )
                .await,
            )
            .await
        }
    }))
    .await;
    for (status, body) in delivered {
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(local.outbound_rows_to(&local_hex), 1);
}

impl Local {
    /// Wire outbox outcome events to the broadcast stream, as the daemon does.
    fn wire_outcomes(&self) {
        self.state
            .direct_send_outbox
            .emit_events_to(self.state.broadcast_tx.clone());
        self.state.direct_send_outbox.set_local_agent_id(self.hex());
    }

    /// Open `/rider/events` for `rider` without reading it yet.
    async fn open_events(&self, rider: &LocalRider) -> Response {
        let resp = rider_events_sse(
            State(Arc::clone(&self.state)),
            axum::extract::Extension(rider.actor.clone()),
            Query(RiderEventsParams::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        resp
    }

    /// End `logical_id` from `rider` as delivered.
    async fn finish_delivered(
        &self,
        rider: &LocalRider,
        studio: &Remote,
        target: &str,
        logical_id: &str,
    ) {
        self.queue_ok(rider, studio, target, logical_id).await;
        self.step_at(x0x::dm::now_unix_ms(), &FixedTransport(|| Ok(())))
            .await;
    }
}

/// A rider enrolled with `inbox:read` and `dm:read` but not `dm:send`.
async fn rider_without_dm_send(local: &Local, rider: &LocalRider) -> LocalRider {
    let scopes = vec!["inbox:read".to_string(), "dm:read".to_string()];
    let now = unix_now_secs();
    let (_token, record) = local
        .state
        .rider_tokens
        .lock()
        .await
        .issue(
            rider.sub_hex.clone(),
            Vec::new(),
            None,
            600,
            "dd".repeat(32),
            None,
            None,
            now,
            scopes.clone(),
        )
        .await
        .unwrap();
    LocalRider {
        sub_hex: rider.sub_hex.clone(),
        actor: ActorContext::Rider {
            sub_agent_id: rider.sub_hex.clone(),
            token_id: record.token_id,
            token_hash: record.token_hash.clone(),
            groups: Vec::new(),
            scopes,
            stores: Vec::new(),
        },
        record,
    }
}

#[tokio::test]
async fn rider_outcomes_replay_on_reconnect_oldest_first_and_only_to_the_sender() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let other = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    local.wire_outcomes();
    local
        .finish_delivered(&sender, &studio, &target, "rc-1")
        .await;
    local
        .finish_delivered(&sender, &studio, &target, "rc-2")
        .await;

    let mut events = local.events(&sender).await;
    for logical_id in ["rc-1", "rc-2"] {
        let event = next_outcome(&mut events, PUSH_WAIT)
            .await
            .expect("outcome replays on connect");
        assert_eq!(event["logical_id"], logical_id);
        assert_eq!(event["type"], "direct_send.delivered");
        assert_eq!(event["replay"], true);
    }
    assert!(next_outcome(&mut events, QUIET_WAIT).await.is_none());

    // Live outcomes after the replay are marked as not replayed.
    local
        .finish_delivered(&sender, &studio, &target, "rc-3")
        .await;
    let event = next_outcome(&mut events, PUSH_WAIT)
        .await
        .expect("live outcome");
    assert_eq!(event["logical_id"], "rc-3");
    assert_eq!(event["replay"], false);

    let mut other_events = local.events(&other).await;
    assert!(next_outcome(&mut other_events, QUIET_WAIT).await.is_none());
}

#[tokio::test]
async fn rider_outcome_replayed_on_connect_is_not_sent_again_live() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    local.wire_outcomes();

    // The stream subscribes when it opens; the outcome lands before it is
    // first read, so it is both in the replay and queued live.
    let resp = local.open_events(&sender).await;
    local
        .finish_delivered(&sender, &studio, &target, "seam-1")
        .await;
    let mut events = resp.into_body().into_data_stream();
    let event = next_outcome(&mut events, PUSH_WAIT)
        .await
        .expect("outcome across the seam");
    assert_eq!(event["logical_id"], "seam-1");
    assert_eq!(event["replay"], true);
    assert!(
        next_outcome(&mut events, QUIET_WAIT).await.is_none(),
        "the live copy of a replayed outcome is deduplicated"
    );

    local
        .finish_delivered(&sender, &studio, &target, "seam-2")
        .await;
    let event = next_outcome(&mut events, PUSH_WAIT)
        .await
        .expect("later live outcome");
    assert_eq!(event["logical_id"], "seam-2");
    assert_eq!(event["replay"], false);
}

#[tokio::test]
async fn rider_outcomes_replay_after_the_stream_lags() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    local.wire_outcomes();
    let mut events = local.events(&sender).await;
    assert!(next_outcome(&mut events, QUIET_WAIT).await.is_none());

    // The outcome and a burst of noise overflow the stream's buffer before
    // it reads, so it lags and misses the live outcome.
    local
        .finish_delivered(&sender, &studio, &target, "lag-1")
        .await;
    for seq in 0..600u16 {
        let _ = local.state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: "test.noise".to_string(),
            data: serde_json::json!({ "seq": seq }),
        });
    }
    let event = next_outcome(&mut events, PUSH_WAIT)
        .await
        .expect("missed outcome replays after lag");
    assert_eq!(event["logical_id"], "lag-1");
    assert_eq!(event["replay"], true);
    assert!(
        next_outcome(&mut events, QUIET_WAIT).await.is_none(),
        "the replayed outcome is not repeated"
    );
}

#[tokio::test]
async fn rider_outcome_replay_needs_dm_send_on_the_live_token() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    local.wire_outcomes();
    local
        .finish_delivered(&sender, &studio, &target, "gate-1")
        .await;

    let read_only = rider_without_dm_send(&local, &sender).await;
    let mut events = local.events(&read_only).await;
    assert!(
        next_outcome(&mut events, QUIET_WAIT).await.is_none(),
        "a token without dm:send gets no outcome replay"
    );
    local
        .finish_delivered(&sender, &studio, &target, "gate-2")
        .await;
    assert!(
        next_outcome(&mut events, QUIET_WAIT).await.is_none(),
        "a token without dm:send gets no live outcomes"
    );

    let mut events = local.events(&sender).await;
    let event = next_outcome(&mut events, PUSH_WAIT)
        .await
        .expect("dm:send token gets the replay");
    assert_eq!(event["logical_id"], "gate-1");
    assert_eq!(event["replay"], true);
}

#[tokio::test]
async fn rider_lag_replay_does_not_repeat_outcomes_already_sent_live() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    local.wire_outcomes();
    let mut events = local.events(&sender).await;
    assert!(next_outcome(&mut events, QUIET_WAIT).await.is_none());

    // Seen live before the lag.
    local
        .finish_delivered(&sender, &studio, &target, "lagseen-1")
        .await;
    let event = next_outcome(&mut events, PUSH_WAIT)
        .await
        .expect("live outcome");
    assert_eq!(event["logical_id"], "lagseen-1");
    assert_eq!(event["replay"], false);

    // Missed while the stream lags.
    local
        .finish_delivered(&sender, &studio, &target, "lagseen-2")
        .await;
    for seq in 0..600u16 {
        let _ = local.state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: "test.noise".to_string(),
            data: serde_json::json!({ "seq": seq }),
        });
    }
    let event = next_outcome(&mut events, PUSH_WAIT)
        .await
        .expect("missed outcome replays after lag");
    assert_eq!(
        event["logical_id"], "lagseen-2",
        "the outcome already sent live is not replayed after the lag"
    );
    assert_eq!(event["replay"], true);
    assert!(next_outcome(&mut events, QUIET_WAIT).await.is_none());
}

#[tokio::test]
async fn rider_requeued_logical_id_that_expires_again_is_sent_twice_on_one_stream() {
    let local = Local::new().await;
    let sender = local.rider().await;
    let studio = local.same_owner_daemon().await;
    let target = sub_hex();
    local.wire_outcomes();
    let mut events = local.events(&sender).await;
    assert!(next_outcome(&mut events, QUIET_WAIT).await.is_none());

    let mut ended = Vec::new();
    for _ in 0..2 {
        let request_id = local.queue_ok(&sender, &studio, &target, "again").await;
        local
            .step_at(
                x0x::dm::now_unix_ms() + 2 * HOUR_MS,
                &FixedTransport(|| Ok(())),
            )
            .await;
        let event = next_outcome(&mut events, PUSH_WAIT)
            .await
            .expect("every expiry is pushed");
        assert_eq!(event["type"], "direct_send.expired");
        assert_eq!(event["logical_id"], "again");
        assert_eq!(event["request_id"], hex::encode(request_id));
        assert_eq!(event["replay"], false);
        ended.push(event["expired_at_ms"].as_u64().unwrap());
    }
    assert!(ended[0] < ended[1]);

    for seq in 0..600u16 {
        let _ = local.state.broadcast_tx.send(crate::server::sse::SseEvent {
            event_type: "test.noise".to_string(),
            data: serde_json::json!({ "seq": seq }),
        });
    }
    assert!(
        next_outcome(&mut events, QUIET_WAIT).await.is_none(),
        "a lag replay does not repeat the second expiry"
    );
}
