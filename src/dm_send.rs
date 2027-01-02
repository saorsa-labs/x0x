//! Sender-side gossip DM path (phase 4 of `docs/design/dm-over-gossip.md`).

use crate::dm::{
    check_gossip_payload, dm_inbox_topic, millis_since, now_unix_ms, DmAckIngress, DmAckOutcome,
    DmError, DmPath, DmPayloadLimit, DmReceipt, DmSendConfig, DurableSendStages, EnvelopeBuilder,
    InFlightAcks, TimeoutReason, BASELINE_MAX_PAYLOAD_BYTES, DM_PROTOCOL_DURABLE_ACK,
    DM_PROTOCOL_V1, DM_PROTOCOL_V3_KDF,
};
use crate::dm_inbox::{DmInboxService, DM_BUS_TOPIC};
use crate::error::IdentityError;
use crate::gossip::{PubSubManager, SigningContext};
use crate::identity::{AgentId, MachineId, MachineKeypair};

use bytes::Bytes;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast::error::TryRecvError as BroadcastTryRecvError;
use tokio::sync::oneshot::error::TryRecvError;

/// X0X-0041: prefer-newest-connection hint for the gossip-DM retry loop.
///
/// When provided, the retry loop watches for `Replaced` lifecycle events that
/// target the recipient's machine_id and short-circuits the current backoff —
/// the supersede signal indicates the previous attempt's transport state is
/// stale and we should reissue against the new generation immediately rather
/// than waiting for the configured backoff window.
pub struct DmLifecycleHint {
    /// MachineId of the intended recipient (resolved by caller from the
    /// discovery cache or direct-messaging registry).
    pub recipient_machine_id: MachineId,
    /// Receiver for `(machine_id, new_generation)` from
    /// [`crate::direct::DirectMessaging::subscribe_lifecycle_replaced`].
    pub replaced_rx: tokio::sync::broadcast::Receiver<(MachineId, u64)>,
}

pub const DEFAULT_ENVELOPE_LIFETIME_MS: u64 = 120_000;
/// Sleep between publish-only attempts; a stage of an ordinary send's
/// absolute budget ([`crate::dm_evidence::ordinary_send_budget`]).
pub(crate) const PUBLISH_ONLY_REDUNDANT_REPUBLISH_DELAY: Duration = Duration::from_millis(250);
/// #1964: the shortest wait for an ACK on the inbox path before the DM is
/// also published on the whole-mesh compatibility bus. Fleet path RTTs are
/// 250–590 ms, so the old fixed 250 ms broadcast nearly every cross-region DM.
pub(crate) const LEGACY_BUS_FALLBACK_MIN_DELAY: Duration = Duration::from_secs(2);
/// #1964: the longest bus fallback wait, whatever the peer RTT.
pub(crate) const LEGACY_BUS_FALLBACK_MAX_DELAY: Duration = Duration::from_secs(10);
/// #1964: a known RTT is multiplied by this to give the inbox round trip
/// (DM out, ACK back, plus queueing) a fair chance before the bus.
const LEGACY_BUS_FALLBACK_RTT_MULTIPLIER: u64 = 3;
/// The fixed delay used before #1964. Kept as the floor of the per-attempt
/// cap, so a very short attempt budget behaves as it did before.
const LEGACY_BUS_FALLBACK_PRE_1964_DELAY: Duration = Duration::from_millis(250);

/// #1964: how long a send waits for an ACK on the inbox path before it also
/// publishes the DM on the compatibility bus.
///
/// `max(2 s, 3 × RTT)` when the RTT to the recipient machine is known, else
/// 2 s, capped at 10 s. The result is also capped at three quarters of the
/// per-attempt budget (never below the old 250 ms), so the bus copy and its
/// ACK still fit inside the attempt that published it.
pub(crate) fn legacy_bus_fallback_delay(
    peer_rtt_ms: Option<u32>,
    timeout_per_attempt: Duration,
) -> Duration {
    let rtt_based = peer_rtt_ms
        .filter(|rtt| *rtt > 0)
        .map(|rtt| {
            Duration::from_millis(u64::from(rtt).saturating_mul(LEGACY_BUS_FALLBACK_RTT_MULTIPLIER))
        })
        .unwrap_or(Duration::ZERO);
    let wanted = rtt_based
        .max(LEGACY_BUS_FALLBACK_MIN_DELAY)
        .min(LEGACY_BUS_FALLBACK_MAX_DELAY);
    let attempt_cap =
        (timeout_per_attempt.saturating_mul(3) / 4).max(LEGACY_BUS_FALLBACK_PRE_1964_DELAY);
    wanted.min(attempt_cap)
}

/// Stable per-sender context for [`send_via_gossip`].
///
/// Groups the identity/runtime handles that are constant for a given sending
/// agent, separating them from the per-call message parameters. This keeps the
/// two adjacent `AgentId`/`MachineId` self-identity fields off the call site's
/// positional argument list, where they were easy to transpose.
pub struct DmSendContext<'a> {
    /// PlumTree pub/sub manager used to publish the envelope.
    pub pubsub: Arc<PubSubManager>,
    /// Sender signing context (ML-DSA-65 agent key).
    pub signing: &'a SigningContext,
    /// This agent's `AgentId`.
    pub self_agent_id: AgentId,
    /// This agent's `MachineId`.
    pub self_machine_id: MachineId,
    /// This machine's keypair — signs the #213 origin-machine attestation
    /// embedded in every envelope. MUST own `self_machine_id`.
    pub machine_keypair: &'a MachineKeypair,
    /// Shared in-flight ACK registry.
    pub inflight: Arc<InFlightAcks>,
    /// #336 phase 1: filled with inbox publish vs ACK-wait timings.
    pub stages: &'a mut DurableSendStages,
}

/// #336 phase 1: partitions inbox publish vs ACK-wait so a cancelled
/// per-attempt timeout still attributes the remainder to the stage that
/// was running.
struct StageTracker {
    inner: Mutex<StageTrackerInner>,
}

struct StageTrackerInner {
    current: u8,
    started: Instant,
    stages: DurableSendStages,
}

impl StageTracker {
    const PUBLISH: u8 = 0;
    const ACK_WAIT: u8 = 1;

    fn new_publish() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(StageTrackerInner {
                current: Self::PUBLISH,
                started: Instant::now(),
                stages: DurableSendStages::default(),
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StageTrackerInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn flush_locked(inner: &mut StageTrackerInner) {
        let ms = millis_since(inner.started);
        match inner.current {
            Self::ACK_WAIT => {
                inner.stages.ack_wait_ms = inner.stages.ack_wait_ms.saturating_add(ms);
            }
            _ => {
                inner.stages.publish_ms = inner.stages.publish_ms.saturating_add(ms);
            }
        }
        inner.started = Instant::now();
    }

    fn switch(&self, next: u8) {
        let mut inner = self.lock();
        Self::flush_locked(&mut inner);
        inner.current = next;
    }

    fn take(&self) -> DurableSendStages {
        let mut inner = self.lock();
        Self::flush_locked(&mut inner);
        inner.stages
    }
}

/// Merges publish/ack-wait timings into the caller's stage bucket on every
/// return — including `?` and timeout — so a 17s send still names a stage.
struct PublishAckStagesGuard<'a> {
    tracker: Arc<StageTracker>,
    stages: &'a mut DurableSendStages,
}

impl Drop for PublishAckStagesGuard<'_> {
    fn drop(&mut self) {
        let taken = self.tracker.take();
        self.stages.publish_ms = self.stages.publish_ms.saturating_add(taken.publish_ms);
        self.stages.ack_wait_ms = self.stages.ack_wait_ms.saturating_add(taken.ack_wait_ms);
    }
}

/// Select the wire DM protocol version for a gossip-inbox send.
#[must_use]
pub fn negotiated_send_protocol_version(
    require_durable_app_ack: bool,
    peer_max_protocol_version: Option<u16>,
) -> u16 {
    if !require_durable_app_ack {
        DM_PROTOCOL_V1
    } else if peer_max_protocol_version.is_some_and(|v| v >= DM_PROTOCOL_V3_KDF) {
        DM_PROTOCOL_V3_KDF
    } else {
        DM_PROTOCOL_DURABLE_ACK
    }
}

/// Publish a DM envelope on the recipient's gossip inbox topic and await its
/// application ACK.
///
/// `recipient_machine_id` is the machine from the recipient's signed
/// capability advert, when one is cached. Strict (ADR 0030) sends always have
/// it — the gate in `send_direct_with_config_inner` refuses without one — and
/// it pins the ACK waiter so only that daemon can answer.
///
/// This entry point does not know the recipient's `max_envelope_bytes`, so it
/// refuses a payload over [`BASELINE_MAX_PAYLOAD_BYTES`].
pub async fn send_via_gossip(
    ctx: DmSendContext<'_>,
    recipient_agent_id: AgentId,
    recipient_machine_id: Option<MachineId>,
    recipient_kem_public_key: &[u8],
    payload: Vec<u8>,
    config: &DmSendConfig,
    lifecycle_hint: Option<DmLifecycleHint>,
) -> Result<DmReceipt, DmError> {
    send_via_gossip_with_provenance(
        ctx,
        recipient_agent_id,
        recipient_machine_id,
        recipient_kem_public_key,
        None,
        None,
        payload,
        config,
        lifecycle_hint,
        BusFallbackContext::default(),
        None,
    )
    .await
    .map(|(receipt, _ingress)| receipt)
}

/// #1964: what the gossip send needs to time and count its bus fallback.
#[derive(Default)]
pub(crate) struct BusFallbackContext<'a> {
    /// Known transport RTT to the recipient machine, if any.
    pub peer_rtt_ms: Option<u32>,
    /// Where the bus fallback publishes are counted (`/diagnostics/dm`).
    pub diagnostics: Option<&'a crate::direct::DirectMessaging>,
}

/// A live direct connection to a recipient whose verified advert takes durable
/// envelopes on a direct stream. Built only by `Agent::direct_durable_route`.
pub(crate) struct DirectDurableRoute {
    pub transport: Arc<dyn crate::dm_inbox::DirectAckHedge>,
    /// The machine that signed the advert and owns the live connection.
    pub machine: MachineId,
}

/// Offer the envelope on the direct stream and wait briefly for its ACK.
///
/// `Ok(None)` means "use gossip". A successful send is not a receipt: the
/// recipient may have refused or dropped the frame, so only the v2 ACK that
/// resolves `rx` completes the request.
async fn try_direct_durable(
    route: &DirectDurableRoute,
    agent_public_key: &[u8],
    wire: &[u8],
    rx: &mut tokio::sync::oneshot::Receiver<DmAckOutcome>,
    budget: Duration,
    tracker: &StageTracker,
) -> Result<Option<DmAckOutcome>, DmError> {
    let Some(frame) = crate::direct::encode_direct_durable_dm(agent_public_key, wire) else {
        return Ok(None);
    };
    let started = Instant::now();
    let send = route
        .transport
        .send_to_machine(route.machine, Bytes::from(frame));
    let sent = tokio::time::timeout(budget, send).await;
    tracing::debug!(
        target: "dm.trace",
        stage = "direct_durable_offered",
        machine_id = %hex::encode(route.machine.as_bytes()),
        outcome = ?sent,
    );
    if !matches!(sent, Ok(crate::dm_inbox::DirectAckHedgeOutcome::Sent)) {
        return Ok(None);
    }
    tracker.switch(StageTracker::ACK_WAIT);
    let outcome = wait_for_ack_or_backoff(rx, budget.saturating_sub(started.elapsed())).await;
    tracker.switch(StageTracker::PUBLISH);
    outcome
}

/// #461: internal provenance variant. Returns the unchanged public
/// `DmReceipt` PLUS the observed ingress of the winning authenticated ACK
/// (`None` when unstamped — unknown/publish-only). The public struct and
/// all public signatures are unchanged; in-crate callers (the direct-send
/// HTTP route) read the ingress from this tuple.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_via_gossip_with_provenance(
    ctx: DmSendContext<'_>,
    recipient_agent_id: AgentId,
    recipient_machine_id: Option<MachineId>,
    recipient_kem_public_key: &[u8],
    peer_max_protocol_version: Option<u16>,
    peer_max_envelope_bytes: Option<usize>,
    payload: Vec<u8>,
    config: &DmSendConfig,
    lifecycle_hint: Option<DmLifecycleHint>,
    bus_fallback: BusFallbackContext<'_>,
    direct_durable: Option<DirectDurableRoute>,
) -> Result<(DmReceipt, Option<DmAckIngress>), DmError> {
    let DmSendContext {
        pubsub,
        signing,
        self_agent_id,
        self_machine_id,
        machine_keypair,
        inflight,
        stages,
    } = ctx;
    // 413-class rejection, not `EnvelopeConstruction`: the API layer must
    // be able to distinguish an oversized payload from a crypto/build
    // failure (issue #188).
    check_gossip_payload(&payload, peer_max_envelope_bytes)?;
    if recipient_kem_public_key.is_empty() {
        return Err(DmError::RecipientKeyUnavailable(
            "recipient has no published KEM public key".to_string(),
        ));
    }

    let tracker = StageTracker::new_publish();
    let _stage_guard = PublishAckStagesGuard {
        tracker: Arc::clone(&tracker),
        stages,
    };

    // A caller that owns a durable obligation supplies its own id so a retry
    // is the same logical request across restarts (ADR 0030 §5).
    let request_id = config.logical_request_id.unwrap_or_else(fresh_request_id);
    // The negotiated version is a promise about the receipt, not a wire-layout
    // change: v1 and v2 envelopes are byte-identical apart from this field.
    // Only a caller that demanded durable semantics — and therefore passed the
    // capability gate — stamps v2.
    let protocol_version =
        negotiated_send_protocol_version(config.require_durable_app_ack, peer_max_protocol_version);

    // #1109: a durable receipt names the bytes it proves delivered.
    let payload_digest: Option<[u8; 32]> =
        (protocol_version >= DM_PROTOCOL_DURABLE_ACK).then(|| blake3::hash(&payload).into());
    let created = now_unix_ms();
    let expires = created.saturating_add(DEFAULT_ENVELOPE_LIFETIME_MS);
    let envelope = EnvelopeBuilder::build_payload_envelope_with_version_ref(
        protocol_version,
        request_id,
        &self_agent_id,
        &self_machine_id,
        machine_keypair,
        &recipient_agent_id,
        recipient_kem_public_key,
        created,
        expires,
        &payload,
        |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
    )?;
    let mut bus_payload_kind: Option<crate::direct::DmBusPayloadKind> = None;
    let wire = envelope.to_wire_bytes().map_err(map_identity_err)?;
    let topic = DmInboxService::inbox_topic_name(&recipient_agent_id);
    let topic_id = dm_inbox_topic(&recipient_agent_id);
    // #1455: record the resolved recipient machine as this inbox's owner
    // before the first publish. A Leaf's bounded EAGER set is chosen without
    // a subscription signal, so on a plane with bystanders the only EAGER
    // inbox frame can go to a peer that refuses unsubscribed pass-through;
    // the owner pin keeps the actual subscriber inside that set. A `None`
    // here (machine unresolved) keeps the stock eager choice.
    if let Some(owner) = recipient_machine_id {
        pubsub.note_dm_inbox_owner(topic_id, owner);
    }

    tracing::debug!(
        target: "dm.trace",
        stage = "path_chosen",
        request_id = %hex::encode(request_id),
        recipient = %hex::encode(recipient_agent_id.as_bytes()),
        path = "gossip_inbox",
        timeout_ms = config.timeout_per_attempt.as_millis() as u64,
    );
    tracing::debug!(
        target: "dm.trace",
        stage = "wire_encoded",
        request_id = %hex::encode(request_id),
        recipient = %hex::encode(recipient_agent_id.as_bytes()),
        bytes = wire.len(),
    );

    let (mut rx, ack_ingress_cell) = inflight.register_for_protocol_with_provenance(
        request_id,
        protocol_version,
        recipient_agent_id,
        recipient_machine_id,
    );
    if let Some(digest) = payload_digest {
        inflight.set_payload_digest(&request_id, digest);
    }
    let mut guard = InFlightGuard::new(Arc::clone(&inflight), request_id);

    // X0X-0041: split the lifecycle hint into the per-peer match key and the
    // mutable receiver so we can both filter events and short-circuit the
    // backoff on a `Replaced` for the target peer.
    let mut lifecycle_hint = lifecycle_hint;

    let bus_fallback_delay =
        legacy_bus_fallback_delay(bus_fallback.peer_rtt_ms, config.timeout_per_attempt);
    let bus_diagnostics = bus_fallback.diagnostics;
    // At most a quarter of the attempt, so a silent direct stream leaves the gossip
    // publish most of its usual ACK wait.
    let direct_budget = bus_fallback_delay.min(config.timeout_per_attempt / 4);
    let mut direct_durable = direct_durable;

    let start = Instant::now();
    for attempt in 0..=config.max_retries {
        if attempt > 0 {
            match rx.try_recv() {
                Ok(outcome) => {
                    tracing::debug!(
                        target: "dm.trace",
                        stage = "outbound_send_returned_ok",
                        request_id = %hex::encode(request_id),
                        recipient = %hex::encode(recipient_agent_id.as_bytes()),
                        attempt = attempt.saturating_sub(1),
                        ack_observed = "before_retry",
                    );
                    guard.mark_resolved();
                    return ack_outcome_to_receipt(
                        outcome,
                        &ack_ingress_cell,
                        request_id,
                        attempt.saturating_sub(1),
                    );
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Closed) => {
                    return Err(DmError::PublishFailed(
                        "in-flight ACK registry replaced our waiter".to_string(),
                    ));
                }
            }
        }

        tracker.switch(StageTracker::PUBLISH);
        let hold_back_pre_paced =
            config.upload_class == crate::network::upload_cap::UploadClass::HoldBack;
        if hold_back_pre_paced {
            pubsub
                .pace_upload(
                    crate::network::upload_cap::UploadClass::HoldBack,
                    u64::try_from(wire.len()).unwrap_or(u64::MAX),
                )
                .await;
        }
        // The per-attempt budget covers both the local PlumTree publish and
        // the remote ACK wait.  Under PubSub back-pressure, `publish()` can be
        // the slow leg; bounding only the ACK wait let HTTP handlers exceed
        // their curl/user-visible deadline without returning a structured
        // `DmError::Timeout`.
        let attempt_tracker = Arc::clone(&tracker);
        let direct_offer = direct_durable.take();
        let attempt_result = tokio::time::timeout(config.timeout_per_attempt, async {
            if let Some(route) = &direct_offer {
                let acked = try_direct_durable(
                    route,
                    &signing.public_key_bytes,
                    &wire,
                    &mut rx,
                    direct_budget,
                    &attempt_tracker,
                )
                .await?;
                if acked.is_some() {
                    return Ok(acked);
                }
            }
            let primary_publish = pubsub
                .publish_topic_id_with_class(
                    topic.clone(),
                    topic_id,
                    Bytes::from(wire.clone()),
                    config.upload_class,
                    hold_back_pre_paced,
                )
                .await;
            let primary_publish_ok = match primary_publish {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!(
                        target: "dm.trace",
                        stage = "primary_inbox_publish_failed",
                        request_id = %hex::encode(request_id),
                        recipient = %crate::logging::LogAgentId::from(&recipient_agent_id),
                        attempt,
                        error = %e,
                    );
                    false
                }
            };

            if !config.require_gossip_ack {
                if !primary_publish_ok {
                    return Err(DmError::LocalGossipUnavailable(
                        "primary inbox publish failed".to_string(),
                    ));
                }
                return Ok(None);
            }

            attempt_tracker.switch(StageTracker::ACK_WAIT);
            if primary_publish_ok {
                if let Some(outcome) = wait_for_ack_or_backoff(&mut rx, bus_fallback_delay).await? {
                    return Ok(Some(outcome));
                }
            }

            // #2487: a node that opted out of the bus never publishes on it;
            // the inbox publish is the whole send.
            if pubsub.skip_legacy_dm_bus() {
                if !primary_publish_ok {
                    return Err(DmError::LocalGossipUnavailable(
                        "primary inbox publish failed".to_string(),
                    ));
                }
            } else {
                tracing::debug!(
                    target: "dm.trace",
                    stage = "legacy_bus_fallback_publish",
                    request_id = %hex::encode(request_id),
                    recipient = %hex::encode(recipient_agent_id.as_bytes()),
                    attempt,
                    primary_publish_ok,
                    bus_fallback_delay_ms = bus_fallback_delay.as_millis() as u64,
                    bus_topic = DM_BUS_TOPIC,
                );
                if let Some(diagnostics) = bus_diagnostics {
                    diagnostics.record_bus_fallback_publish(if primary_publish_ok {
                        crate::direct::BusFallbackReason::NoAckInTime
                    } else {
                        crate::direct::BusFallbackReason::PrimaryPublishFailed
                    });
                }
                attempt_tracker.switch(StageTracker::PUBLISH);
                let bus_topic_id =
                    saorsa_gossip_types::TopicId::from_entity(DM_BUS_TOPIC.as_bytes());
                match pubsub
                    .publish_topic_id_with_class(
                        DM_BUS_TOPIC.to_string(),
                        bus_topic_id,
                        Bytes::from(wire.clone()),
                        config.upload_class,
                        hold_back_pre_paced,
                    )
                    .await
                {
                    Ok(()) => {
                        if let Some(diagnostics) = bus_diagnostics {
                            let kind = *bus_payload_kind.get_or_insert_with(|| {
                                crate::direct::classify_dm_bus_payload_kind(&payload)
                            });
                            diagnostics.record_dm_bus_local_sent(
                                kind,
                                u64::try_from(wire.len()).unwrap_or(u64::MAX),
                            );
                        }
                    }
                    Err(e) => {
                        if primary_publish_ok {
                            tracing::warn!(
                                target: "dm.trace",
                                stage = "legacy_bus_fallback_publish_failed",
                                request_id = %hex::encode(request_id),
                                recipient = %crate::logging::LogAgentId::from(&recipient_agent_id),
                                attempt,
                                error = %e,
                            );
                        } else {
                            return Err(DmError::LocalGossipUnavailable(e.to_string()));
                        }
                    }
                }
            }
            attempt_tracker.switch(StageTracker::ACK_WAIT);
            (&mut rx).await.map(Some).map_err(|_| {
                DmError::PublishFailed("in-flight ACK registry replaced our waiter".to_string())
            })
        })
        .await;

        match attempt_result {
            Ok(Ok(Some(outcome))) => {
                tracing::debug!(
                    target: "dm.trace",
                    stage = "outbound_send_returned_ok",
                    request_id = %hex::encode(request_id),
                    recipient = %hex::encode(recipient_agent_id.as_bytes()),
                    attempt,
                );
                guard.mark_resolved();
                return ack_outcome_to_receipt(outcome, &ack_ingress_cell, request_id, attempt);
            }
            Ok(Ok(None)) => {
                tracing::debug!(
                    target: "dm.trace",
                    stage = "outbound_send_publish_only_attempt",
                    request_id = %hex::encode(request_id),
                    recipient = %hex::encode(recipient_agent_id.as_bytes()),
                    attempt,
                    ack_required = false,
                );
                if attempt < config.max_retries {
                    tokio::time::sleep(PUBLISH_ONLY_REDUNDANT_REPUBLISH_DELAY).await;
                    continue;
                }
                tracing::debug!(
                    target: "dm.trace",
                    stage = "outbound_send_returned_ok",
                    request_id = %hex::encode(request_id),
                    recipient = %hex::encode(recipient_agent_id.as_bytes()),
                    retries_used = attempt,
                    ack_required = false,
                );
                return Ok((gossip_publish_receipt(request_id, attempt), None));
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                tracker.switch(StageTracker::ACK_WAIT);
                if attempt < config.max_retries {
                    let delay = config.backoff.delay(config.timeout_per_attempt, attempt);
                    let wait_outcome = wait_for_ack_or_backoff_or_replaced(
                        &mut rx,
                        delay,
                        lifecycle_hint.as_mut(),
                    )
                    .await?;
                    match wait_outcome {
                        BackoffWait::Ack(outcome) => {
                            tracing::debug!(
                                target: "dm.trace",
                                stage = "outbound_send_returned_ok",
                                request_id = %hex::encode(request_id),
                                recipient = %hex::encode(recipient_agent_id.as_bytes()),
                                attempt,
                                ack_observed = "during_backoff",
                            );
                            guard.mark_resolved();
                            return ack_outcome_to_receipt(
                                outcome,
                                &ack_ingress_cell,
                                request_id,
                                attempt,
                            );
                        }
                        BackoffWait::ReplacedShortCircuit { new_generation } => {
                            tracing::debug!(
                                target: "dm.trace",
                                stage = "outbound_send_replaced_short_circuit",
                                request_id = %hex::encode(request_id),
                                recipient = %hex::encode(recipient_agent_id.as_bytes()),
                                attempt,
                                new_generation,
                                "X0X-0041: prefer-newest, abandon backoff and reissue against new generation",
                            );
                        }
                        BackoffWait::Elapsed => {}
                    }
                }
            }
        }
    }

    if let Ok(outcome) = rx.try_recv() {
        tracing::debug!(
            target: "dm.trace",
            stage = "outbound_send_returned_ok",
            request_id = %hex::encode(request_id),
            recipient = %hex::encode(recipient_agent_id.as_bytes()),
            attempt = config.max_retries,
            ack_observed = "before_timeout",
        );
        guard.mark_resolved();
        return ack_outcome_to_receipt(outcome, &ack_ingress_cell, request_id, config.max_retries);
    }

    Err(DmError::Timeout {
        retries: config.max_retries,
        elapsed: start.elapsed(),
        reason: TimeoutReason::AckTimeout,
        stages: None,
    })
}

struct InFlightGuard {
    inflight: Arc<InFlightAcks>,
    request_id: [u8; 16],
    resolved: bool,
}

impl InFlightGuard {
    fn new(inflight: Arc<InFlightAcks>, request_id: [u8; 16]) -> Self {
        Self {
            inflight,
            request_id,
            resolved: false,
        }
    }

    fn mark_resolved(&mut self) {
        self.resolved = true;
    }
}

async fn wait_for_ack_or_backoff(
    rx: &mut tokio::sync::oneshot::Receiver<DmAckOutcome>,
    delay: Duration,
) -> Result<Option<DmAckOutcome>, DmError> {
    if delay.is_zero() {
        return Ok(None);
    }
    match tokio::time::timeout(delay, rx).await {
        Ok(Ok(outcome)) => Ok(Some(outcome)),
        Ok(Err(_)) => Err(DmError::PublishFailed(
            "in-flight ACK registry replaced our waiter".to_string(),
        )),
        Err(_) => Ok(None),
    }
}

/// X0X-0041: outcome of the prefer-newest-aware backoff wait.
#[derive(Debug)]
enum BackoffWait {
    /// The recipient ACKed during the backoff window.
    Ack(DmAckOutcome),
    /// A `Replaced` event for the target peer fired during the backoff —
    /// short-circuit and reissue against the new generation.
    ReplacedShortCircuit {
        /// new generation reported by ant-quic
        new_generation: u64,
    },
    /// Backoff window elapsed without ACK or supersede signal.
    Elapsed,
}

/// X0X-0041: backoff wait that races ACK delivery, the configured backoff
/// timer, and a supersede event for the target peer.
async fn wait_for_ack_or_backoff_or_replaced(
    rx: &mut tokio::sync::oneshot::Receiver<DmAckOutcome>,
    delay: Duration,
    lifecycle_hint: Option<&mut DmLifecycleHint>,
) -> Result<BackoffWait, DmError> {
    if delay.is_zero() {
        return Ok(BackoffWait::Elapsed);
    }
    let Some(hint) = lifecycle_hint else {
        // No hint → fall back to the legacy two-arm wait.
        return match wait_for_ack_or_backoff(rx, delay).await? {
            Some(outcome) => Ok(BackoffWait::Ack(outcome)),
            None => Ok(BackoffWait::Elapsed),
        };
    };
    let target_machine = hint.recipient_machine_id;
    let replaced_rx = &mut hint.replaced_rx;

    let deadline = tokio::time::Instant::now() + delay;
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Ok(BackoffWait::Elapsed);
        }
        tokio::select! {
            biased;
            ack = &mut *rx => {
                return match ack {
                    Ok(outcome) => Ok(BackoffWait::Ack(outcome)),
                    Err(_) => Err(DmError::PublishFailed(
                        "in-flight ACK registry replaced our waiter".to_string(),
                    )),
                };
            }
            replaced = replaced_rx.recv() => {
                match replaced {
                    Ok((machine, gen)) if machine == target_machine => {
                        return Ok(BackoffWait::ReplacedShortCircuit { new_generation: gen });
                    }
                    Ok(_) => {
                        // Event for a different peer — keep waiting.
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        // Replaced channel lag on a noisy node — drain any
                        // outstanding events for the target peer before
                        // resuming the wait.
                        loop {
                            match replaced_rx.try_recv() {
                                Ok((machine, gen)) if machine == target_machine => {
                                    return Ok(BackoffWait::ReplacedShortCircuit { new_generation: gen });
                                }
                                Ok(_) => continue,
                                Err(BroadcastTryRecvError::Empty)
                                | Err(BroadcastTryRecvError::Closed)
                                | Err(BroadcastTryRecvError::Lagged(_)) => break,
                            }
                        }
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        // Channel closed — fall back to the simple delay.
                        match tokio::time::timeout_at(deadline, &mut *rx).await {
                            Ok(Ok(outcome)) => return Ok(BackoffWait::Ack(outcome)),
                            Ok(Err(_)) => return Err(DmError::PublishFailed(
                                "in-flight ACK registry replaced our waiter".to_string(),
                            )),
                            Err(_) => return Ok(BackoffWait::Elapsed),
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Ok(BackoffWait::Elapsed);
            }
        }
    }
}

fn ack_outcome_to_receipt(
    outcome: DmAckOutcome,
    ack_ingress_cell: &crate::dm::ProvenanceCell,
    request_id: [u8; 16],
    retries_used: u8,
) -> Result<(DmReceipt, Option<DmAckIngress>), DmError> {
    // #461: observed ingress of the winning ACK, or None when unstamped
    // (unknown/publish-only). Never fabricated.
    let observed_ingress = ack_ingress_cell.lock().ok().and_then(|cell| *cell);
    match outcome {
        DmAckOutcome::Accepted => Ok((
            DmReceipt {
                request_id,
                accepted_at: Instant::now(),
                retries_used,
                // `path` keeps reporting the send STRATEGY (unchanged public
                // semantics); observed ingress rides the internal provenance
                // tuple (#461) — the public struct is unchanged.
                path: DmPath::GossipInbox,
            },
            observed_ingress,
        )),
        DmAckOutcome::RejectedByPolicy { reason } => Err(DmError::RecipientRejected { reason }),
        // ADR 0030 §2: the recipient refused to issue the durable receipt,
        // but nothing about the trust relationship failed. Surfacing this as
        // `RecipientRejected` would tell a product UI "peer blocked you" when
        // the actionable truth is "you cannot have a durable receipt for this
        // logical request" — the same condition the send-side gate reports.
        DmAckOutcome::AckSemanticsUnavailable { reason } => {
            Err(DmError::AckSemanticsUnavailable(reason))
        }
        // ADR 0030 slice 4: distinct from the line above precisely because the
        // caller's next move differs — a fresh logical id, not a retry.
        DmAckOutcome::IdempotencyConflict { reason } => Err(DmError::IdempotencyConflict(reason)),
        DmAckOutcome::PayloadRefused { code } => Err(DmError::RecipientRefusedPayload { code }),
    }
}

fn gossip_publish_receipt(request_id: [u8; 16], retries_used: u8) -> DmReceipt {
    DmReceipt {
        request_id,
        accepted_at: Instant::now(),
        retries_used,
        path: DmPath::GossipInbox,
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if !self.resolved {
            // #1109: a durable waiter leaves a tombstone, so an ACK that
            // arrives after this send gave up is still recorded.
            self.inflight.abandon(&self.request_id);
        }
    }
}

/// The lifetime of an envelope published by [`publish_inbox_envelope_once`].
pub(crate) const ADMITTED_INBOX_ENVELOPE_LIFETIME_MS: u64 = 30_000;

/// Seal `payload` to the recipient's KEM key and publish it ONCE on the
/// recipient's gossip inbox: no ACK wait, no retry, no bus copy, no relay.
/// `seam` runs immediately before the envelope is sealed; `false` writes
/// nothing and returns `Ok(false)`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_inbox_envelope_once(
    pubsub: &PubSubManager,
    signing: &SigningContext,
    self_agent_id: AgentId,
    self_machine_id: MachineId,
    machine_keypair: &MachineKeypair,
    recipient_agent_id: AgentId,
    recipient_machine_id: MachineId,
    recipient_kem_public_key: &[u8],
    payload: &[u8],
    seam: impl FnOnce() -> bool,
) -> Result<bool, DmError> {
    if payload.len() > BASELINE_MAX_PAYLOAD_BYTES {
        return Err(DmError::PayloadTooLarge {
            len: payload.len(),
            max: BASELINE_MAX_PAYLOAD_BYTES,
            limit: DmPayloadLimit::TypedCarrier,
        });
    }
    if recipient_kem_public_key.is_empty() {
        return Err(DmError::RecipientKeyUnavailable(
            "recipient has no published KEM public key".to_string(),
        ));
    }
    if !seam() {
        return Ok(false);
    }
    let created = now_unix_ms();
    let envelope = EnvelopeBuilder::build_payload_envelope_with_version_ref(
        DM_PROTOCOL_V1,
        fresh_request_id(),
        &self_agent_id,
        &self_machine_id,
        machine_keypair,
        &recipient_agent_id,
        recipient_kem_public_key,
        created,
        created.saturating_add(ADMITTED_INBOX_ENVELOPE_LIFETIME_MS),
        payload,
        |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
    )?;
    let wire = envelope.to_wire_bytes().map_err(map_identity_err)?;
    let topic_id = dm_inbox_topic(&recipient_agent_id);
    pubsub.note_dm_inbox_owner(topic_id, recipient_machine_id);
    pubsub
        .publish_topic_id_with_class(
            DmInboxService::inbox_topic_name(&recipient_agent_id),
            topic_id,
            Bytes::from(wire),
            crate::network::upload_cap::UploadClass::BriefWait,
            false,
        )
        .await
        .map_err(|e| DmError::LocalGossipUnavailable(format!("inbox publish failed: {e}")))?;
    Ok(true)
}

pub(crate) fn fresh_request_id() -> [u8; 16] {
    use rand::RngCore;
    let mut rid = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut rid);
    rid
}

fn map_identity_err(e: IdentityError) -> DmError {
    DmError::EnvelopeConstruction(e.to_string())
}

#[must_use]
pub fn raw_quic_receipt() -> DmReceipt {
    raw_quic_receipt_for_path(DmPath::RawQuic)
}

#[must_use]
pub fn loopback_receipt() -> DmReceipt {
    receipt_for_path(DmPath::Loopback)
}

#[must_use]
pub fn raw_quic_receipt_for_path(path: DmPath) -> DmReceipt {
    receipt_for_path(path)
}

fn receipt_for_path(path: DmPath) -> DmReceipt {
    DmReceipt {
        request_id: fresh_request_id(),
        accepted_at: Instant::now(),
        retries_used: 0,
        path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #1964 delay rule. RED before #1964: the delay was a fixed 250 ms,
    /// below the 250–590 ms fleet RTTs, so every row here failed.
    #[test]
    fn legacy_bus_fallback_delay_waits_for_the_direct_path() {
        let default_attempt = crate::dm::dm_attempt_timeout(None);
        let roomy = Duration::from_secs(30);
        // Unknown RTT: the 2 s floor.
        assert_eq!(
            legacy_bus_fallback_delay(None, roomy),
            LEGACY_BUS_FALLBACK_MIN_DELAY
        );
        assert_eq!(
            legacy_bus_fallback_delay(Some(0), roomy),
            LEGACY_BUS_FALLBACK_MIN_DELAY
        );
        // Fast and measured fleet RTTs: still the 2 s floor.
        assert_eq!(
            legacy_bus_fallback_delay(Some(250), roomy),
            LEGACY_BUS_FALLBACK_MIN_DELAY
        );
        // A slow peer: 3 x RTT.
        assert_eq!(
            legacy_bus_fallback_delay(Some(1_000), roomy),
            Duration::from_secs(3)
        );
        // A very slow peer: the 10 s cap.
        assert_eq!(
            legacy_bus_fallback_delay(Some(9_000), roomy),
            LEGACY_BUS_FALLBACK_MAX_DELAY
        );
        assert_eq!(
            legacy_bus_fallback_delay(Some(u32::MAX), roomy),
            LEGACY_BUS_FALLBACK_MAX_DELAY
        );
        // The default 4 s attempt: the bus still fires inside the attempt.
        assert_eq!(
            legacy_bus_fallback_delay(Some(250), default_attempt),
            LEGACY_BUS_FALLBACK_MIN_DELAY
        );
        assert_eq!(
            legacy_bus_fallback_delay(Some(2_000), default_attempt),
            default_attempt * 3 / 4
        );
        // A short attempt: three quarters of it, never below the old 250 ms.
        assert_eq!(
            legacy_bus_fallback_delay(None, Duration::from_secs(2)),
            Duration::from_millis(1_500)
        );
        assert_eq!(
            legacy_bus_fallback_delay(None, Duration::from_millis(10)),
            Duration::from_millis(250)
        );
    }

    #[tokio::test]
    async fn backoff_wait_zero_delay_returns_none_without_consuming_ack() {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        tx.send(DmAckOutcome::Accepted).expect("send ack");

        let outcome = wait_for_ack_or_backoff(&mut rx, Duration::ZERO)
            .await
            .expect("zero-delay wait should not fail");

        assert_eq!(outcome, None);
        assert_eq!(
            rx.try_recv().expect("ack still pending"),
            DmAckOutcome::Accepted
        );
    }

    #[tokio::test]
    async fn backoff_wait_errors_when_ack_sender_dropped() {
        let (tx, mut rx) = tokio::sync::oneshot::channel::<DmAckOutcome>();
        drop(tx);

        let err = wait_for_ack_or_backoff(&mut rx, Duration::from_secs(1))
            .await
            .expect_err("closed waiter should be a publish failure");

        assert!(matches!(err, DmError::PublishFailed(_)));
    }

    #[tokio::test]
    async fn backoff_wait_returns_late_ack_before_retry() {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = tx.send(DmAckOutcome::Accepted);
        });

        let outcome = wait_for_ack_or_backoff(&mut rx, Duration::from_secs(1))
            .await
            .expect("backoff wait should not fail");

        assert_eq!(outcome, Some(DmAckOutcome::Accepted));
    }

    #[tokio::test]
    async fn backoff_wait_times_out_without_ack() {
        let (_tx, mut rx) = tokio::sync::oneshot::channel();

        let outcome = wait_for_ack_or_backoff(&mut rx, Duration::from_millis(1))
            .await
            .expect("backoff timeout is not an error");

        assert_eq!(outcome, None);
    }

    #[tokio::test]
    async fn x0x_0041_zero_delay_returns_elapsed_even_with_hint() {
        let (_ack_tx, mut rx) = tokio::sync::oneshot::channel::<DmAckOutcome>();
        let (_replaced_tx, replaced_rx) = tokio::sync::broadcast::channel::<(MachineId, u64)>(1);
        let mut hint = DmLifecycleHint {
            recipient_machine_id: MachineId([0x44; 32]),
            replaced_rx,
        };

        let outcome = wait_for_ack_or_backoff_or_replaced(&mut rx, Duration::ZERO, Some(&mut hint))
            .await
            .expect("zero-delay wait should not fail");

        assert!(matches!(outcome, BackoffWait::Elapsed));
    }

    /// X0X-0041: a `Replaced` event for the target peer fires during the
    /// backoff window — the wait short-circuits with
    /// `BackoffWait::ReplacedShortCircuit` rather than waiting for the full
    /// backoff or returning `Elapsed`.
    #[tokio::test]
    async fn x0x_0041_backoff_short_circuits_on_replaced_for_target() {
        let (_ack_tx, mut rx) = tokio::sync::oneshot::channel::<DmAckOutcome>();
        let (replaced_tx, replaced_rx) = tokio::sync::broadcast::channel::<(MachineId, u64)>(8);
        let target = MachineId([0x77; 32]);
        let mut hint = DmLifecycleHint {
            recipient_machine_id: target,
            replaced_rx,
        };

        // Fire the supersede mid-wait.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = replaced_tx.send((target, 42));
        });

        let start = Instant::now();
        let outcome =
            wait_for_ack_or_backoff_or_replaced(&mut rx, Duration::from_secs(2), Some(&mut hint))
                .await
                .expect("wait should not error");

        match outcome {
            BackoffWait::ReplacedShortCircuit { new_generation } => {
                assert_eq!(new_generation, 42);
            }
            other => panic!("expected short-circuit, got {other:?}"),
        }
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "short-circuit must land in well under the 2s backoff (took {:?})",
            start.elapsed()
        );
    }

    /// X0X-0041: a `Replaced` event for an UNRELATED peer must NOT short-
    /// circuit the backoff. Verifies the peer-id filter inside the wait helper.
    #[tokio::test]
    async fn x0x_0041_replaced_for_other_peer_does_not_short_circuit() {
        let (_ack_tx, mut rx) = tokio::sync::oneshot::channel::<DmAckOutcome>();
        let (replaced_tx, replaced_rx) = tokio::sync::broadcast::channel::<(MachineId, u64)>(8);
        let target = MachineId([0x11; 32]);
        let other = MachineId([0xEE; 32]);
        let mut hint = DmLifecycleHint {
            recipient_machine_id: target,
            replaced_rx,
        };
        // Fire supersede for a different peer mid-wait.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let _ = replaced_tx.send((other, 99));
        });

        let outcome = wait_for_ack_or_backoff_or_replaced(
            &mut rx,
            Duration::from_millis(80),
            Some(&mut hint),
        )
        .await
        .expect("wait should not error");

        assert!(matches!(outcome, BackoffWait::Elapsed));
    }

    #[tokio::test]
    async fn x0x_0041_closed_replaced_channel_falls_back_to_ack_wait() {
        let (ack_tx, mut rx) = tokio::sync::oneshot::channel();
        let (replaced_tx, replaced_rx) = tokio::sync::broadcast::channel::<(MachineId, u64)>(1);
        drop(replaced_tx);
        let mut hint = DmLifecycleHint {
            recipient_machine_id: MachineId([0x55; 32]),
            replaced_rx,
        };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = ack_tx.send(DmAckOutcome::Accepted);
        });

        let outcome =
            wait_for_ack_or_backoff_or_replaced(&mut rx, Duration::from_secs(1), Some(&mut hint))
                .await
                .expect("closed replaced channel should fall back to ack wait");

        assert!(matches!(outcome, BackoffWait::Ack(DmAckOutcome::Accepted)));
    }

    #[tokio::test]
    async fn x0x_0041_lagged_replaced_channel_drains_target_event() {
        let (_ack_tx, mut rx) = tokio::sync::oneshot::channel::<DmAckOutcome>();
        let (replaced_tx, replaced_rx) = tokio::sync::broadcast::channel::<(MachineId, u64)>(1);
        let target = MachineId([0x66; 32]);
        let mut hint = DmLifecycleHint {
            recipient_machine_id: target,
            replaced_rx,
        };
        let _ = replaced_tx.send((MachineId([0x67; 32]), 1));
        let _ = replaced_tx.send((target, 7));

        let outcome =
            wait_for_ack_or_backoff_or_replaced(&mut rx, Duration::from_secs(1), Some(&mut hint))
                .await
                .expect("lagged channel should drain target event");

        match outcome {
            BackoffWait::ReplacedShortCircuit { new_generation } => assert_eq!(new_generation, 7),
            other => panic!("expected replacement short-circuit, got {other:?}"),
        }
    }

    /// X0X-0041: a late ACK during the backoff still wins over a same-peer
    /// supersede when the ACK fires first.
    #[tokio::test]
    async fn x0x_0041_late_ack_wins_when_first() {
        let (ack_tx, mut rx) = tokio::sync::oneshot::channel();
        let (_replaced_tx, replaced_rx) = tokio::sync::broadcast::channel::<(MachineId, u64)>(8);
        let target = MachineId([0x33; 32]);
        let mut hint = DmLifecycleHint {
            recipient_machine_id: target,
            replaced_rx,
        };

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = ack_tx.send(DmAckOutcome::Accepted);
        });

        let outcome =
            wait_for_ack_or_backoff_or_replaced(&mut rx, Duration::from_secs(1), Some(&mut hint))
                .await
                .expect("wait should not error");

        assert!(matches!(outcome, BackoffWait::Ack(DmAckOutcome::Accepted)));
    }

    #[test]
    fn inflight_guard_drop_cancels_unresolved_waiter() {
        let inflight = Arc::new(InFlightAcks::new());
        let request_id = [0x88; 16];
        let _rx = inflight.register(request_id, AgentId([0x77; 32]), None);
        assert_eq!(inflight.outstanding(), 1);
        {
            let _guard = InFlightGuard::new(Arc::clone(&inflight), request_id);
        }
        assert_eq!(inflight.outstanding(), 0);
    }

    /// #1109: dropping the guard of an unresolved durable send (budget spent
    /// or the send future dropped by an outer deadline) leaves a tombstone,
    /// so a late v2 ACK is recorded instead of discarded.
    #[test]
    fn issue1109_inflight_guard_drop_keeps_a_durable_tombstone() {
        let inflight = Arc::new(InFlightAcks::new());
        let request_id = [0x8a; 16];
        let recipient = AgentId([0x77; 32]);
        let machine = crate::identity::MachineId([0x78; 32]);
        let _rx = inflight.register_for_protocol(
            request_id,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            recipient,
            Some(machine),
        );
        {
            let _guard = InFlightGuard::new(Arc::clone(&inflight), request_id);
        }
        assert_eq!(inflight.outstanding(), 0);
        assert!(!inflight.resolve_for_protocol(
            &request_id,
            crate::dm::DM_PROTOCOL_DURABLE_ACK,
            recipient,
            machine,
            DmAckOutcome::Accepted,
        ));
        assert_eq!(
            inflight.receipt_status(&request_id),
            crate::dm::DmReceiptStatus::DeliveredLate
        );
    }

    #[test]
    fn inflight_guard_mark_resolved_preserves_waiter_on_drop() {
        let inflight = Arc::new(InFlightAcks::new());
        let request_id = [0x89; 16];
        let _rx = inflight.register(request_id, AgentId([0x77; 32]), None);
        let mut guard = InFlightGuard::new(Arc::clone(&inflight), request_id);
        guard.mark_resolved();
        drop(guard);
        assert_eq!(inflight.outstanding(), 1);
        inflight.cancel(&request_id);
    }

    #[test]
    fn fresh_request_id_generates_unique_ids() {
        let id1 = fresh_request_id();
        let id2 = fresh_request_id();
        assert_ne!(id1, id2, "two request IDs should be different");
        assert_eq!(id1.len(), 16);
        assert_eq!(id2.len(), 16);
    }

    #[test]
    fn map_identity_err_converts_to_dm_error() {
        let identity_err = IdentityError::KeyGeneration("test error".to_string());
        let dm_err = map_identity_err(identity_err);
        assert!(dm_err.to_string().contains("test error"));
    }

    #[test]
    fn raw_quic_receipt_has_correct_path() {
        let receipt = raw_quic_receipt();
        assert_eq!(receipt.path, DmPath::RawQuic);
        assert_eq!(receipt.retries_used, 0);
    }

    #[test]
    fn loopback_receipt_has_correct_path() {
        let receipt = loopback_receipt();
        assert_eq!(receipt.path, DmPath::Loopback);
        assert_eq!(receipt.retries_used, 0);
    }

    #[test]
    fn raw_quic_receipt_for_path_uses_given_path() {
        let receipt = raw_quic_receipt_for_path(DmPath::GossipInbox);
        assert_eq!(receipt.path, DmPath::GossipInbox);
    }

    #[test]
    fn receipt_for_path_creates_valid_receipt() {
        let receipt = receipt_for_path(DmPath::RawQuic);
        assert_eq!(receipt.path, DmPath::RawQuic);
        assert_eq!(receipt.retries_used, 0);
        // request_id should be 16 bytes
        assert_eq!(receipt.request_id.len(), 16);
    }

    #[test]
    fn ack_outcome_to_receipt_converts_accepted() {
        let outcome = DmAckOutcome::Accepted;
        let request_id = [1u8; 16];
        let receipt = ack_outcome_to_receipt(
            outcome,
            &std::sync::Arc::new(std::sync::Mutex::new(None)),
            request_id,
            2,
        )
        .unwrap();
        assert_eq!(receipt.0.request_id, request_id);
        assert_eq!(receipt.0.retries_used, 2);
        assert_eq!(receipt.0.path, DmPath::GossipInbox);
        // Unstamped cell: unknown ingress must not be fabricated.
        assert_eq!(receipt.1, None);
    }

    #[test]
    fn gossip_publish_receipt_uses_gossip_path() {
        let request_id = [3u8; 16];
        let receipt = gossip_publish_receipt(request_id, 1);
        assert_eq!(receipt.request_id, request_id);
        assert_eq!(receipt.retries_used, 1);
        assert_eq!(receipt.path, DmPath::GossipInbox);
    }

    #[test]
    fn ack_outcome_to_receipt_rejected_returns_error() {
        let outcome = DmAckOutcome::RejectedByPolicy {
            reason: "not trusted".to_string(),
        };
        let result = ack_outcome_to_receipt(
            outcome,
            &std::sync::Arc::new(std::sync::Mutex::new(None)),
            [2u8; 16],
            1,
        );
        assert!(result.is_err(), "rejected should return error");
        let err = result.unwrap_err();
        assert!(
            format!("{:?}", err).contains("not trusted"),
            "error should contain reason"
        );
    }

    #[derive(Clone, Default)]
    struct BusFallbackWitness(Arc<Mutex<usize>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for BusFallbackWitness {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Stage(bool);
            impl tracing::field::Visit for Stage {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "stage" && value == "legacy_bus_fallback_publish" {
                        self.0 = true;
                    }
                }
                fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
            }
            let mut stage = Stage(false);
            event.record(&mut stage);
            if stage.0 {
                *self.0.lock().unwrap_or_else(|e| e.into_inner()) += 1;
            }
        }
    }

    /// Answers a direct durable frame as `reply` says: `Some` resolves the
    /// waiter as the returning ACK would, `None` is a frame that was sent and
    /// then dropped by the recipient.
    struct ScriptedDirect {
        inflight: Arc<InFlightAcks>,
        recipient: AgentId,
        reply: Option<DmAckOutcome>,
        offered: Mutex<Vec<[u8; 16]>>,
    }

    #[async_trait::async_trait]
    impl crate::dm_inbox::DirectAckHedge for ScriptedDirect {
        async fn hedge(&self, _: AgentId, _: Bytes) -> crate::dm_inbox::DirectAckHedgeOutcome {
            crate::dm_inbox::DirectAckHedgeOutcome::SkippedNoDirect
        }

        async fn send_to_machine(
            &self,
            machine: MachineId,
            frame: Bytes,
        ) -> crate::dm_inbox::DirectAckHedgeOutcome {
            let (_, wire) = crate::direct::decode_direct_durable_dm(&frame).expect("frame");
            let envelope = crate::dm::DmEnvelope::from_wire_bytes(wire).expect("envelope");
            self.offered
                .lock()
                .expect("offered")
                .push(envelope.request_id);
            if let Some(reply) = &self.reply {
                self.inflight.resolve_for_ingress(
                    &envelope.request_id,
                    envelope.protocol_version,
                    self.recipient,
                    machine,
                    reply.clone(),
                    DmAckIngress::DirectTyped,
                );
            }
            crate::dm_inbox::DirectAckHedgeOutcome::Sent
        }
    }

    /// Runs one durable send with a live direct route. Returns the result,
    /// the request ids offered directly, and those published on gossip.
    async fn durable_send_with_direct(
        reply: Option<DmAckOutcome>,
    ) -> (
        Result<(DmReceipt, Option<DmAckIngress>), DmError>,
        Vec<[u8; 16]>,
        Vec<[u8; 16]>,
    ) {
        let node = Arc::new(
            crate::network::NetworkNode::new(
                crate::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..crate::network::NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .expect("loopback node"),
        );
        let signing = crate::gossip::pubsub::test_support::signing_context();
        let pubsub = Arc::new(PubSubManager::new(node, Arc::clone(&signing)).expect("pubsub"));
        pubsub.set_skip_legacy_dm_bus(true);
        let recipient = AgentId([0x03; 32]);
        let recipient_machine = MachineId([0x04; 32]);
        let mut inbox = pubsub
            .subscribe_topic_id(
                DmInboxService::inbox_topic_name(&recipient),
                dm_inbox_topic(&recipient),
            )
            .await;
        let machine = MachineKeypair::generate().expect("machine key");
        let kem = crate::groups::kem_envelope::AgentKemKeypair::generate().expect("kem");
        let inflight = Arc::new(InFlightAcks::new());
        let direct = Arc::new(ScriptedDirect {
            inflight: Arc::clone(&inflight),
            recipient,
            reply,
            offered: Mutex::new(Vec::new()),
        });
        let mut stages = DurableSendStages::default();
        let config = DmSendConfig {
            max_retries: 0,
            timeout_per_attempt: Duration::from_millis(1_200),
            require_durable_app_ack: true,
            ..DmSendConfig::default()
        };
        let result = send_via_gossip_with_provenance(
            DmSendContext {
                pubsub,
                signing: &signing,
                self_agent_id: signing.agent_id,
                self_machine_id: machine.machine_id(),
                machine_keypair: &machine,
                inflight,
                stages: &mut stages,
            },
            recipient,
            Some(recipient_machine),
            &kem.public_bytes,
            None,
            None,
            b"durable".to_vec(),
            &config,
            None,
            BusFallbackContext::default(),
            Some(DirectDurableRoute {
                transport: Arc::clone(&direct) as Arc<dyn crate::dm_inbox::DirectAckHedge>,
                machine: recipient_machine,
            }),
        )
        .await;
        let mut published = Vec::new();
        while let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_millis(200), inbox.recv()).await
        {
            let envelope =
                crate::dm::DmEnvelope::from_wire_bytes(&message.payload).expect("envelope");
            published.push(envelope.request_id);
        }
        let offered = direct.offered.lock().expect("offered").clone();
        (result, offered, published)
    }

    #[tokio::test]
    async fn a_direct_durable_ack_completes_the_send_without_gossip() {
        let (result, offered, published) =
            durable_send_with_direct(Some(DmAckOutcome::Accepted)).await;
        let (receipt, ingress) = result.expect("the v2 ACK completes the send");
        assert_eq!(offered, [receipt.request_id]);
        assert_eq!(ingress, Some(DmAckIngress::DirectTyped));
        assert!(published.is_empty(), "no gossip publish is needed");
    }

    /// The transport reported the frame sent. That is not a receipt.
    #[tokio::test]
    async fn a_silent_direct_stream_retries_the_same_request_over_gossip() {
        let (result, offered, published) = durable_send_with_direct(None).await;
        assert!(matches!(result, Err(DmError::Timeout { .. })), "{result:?}");
        assert_eq!(offered.len(), 1);
        assert_eq!(published, offered);
    }

    async fn bus_fallback_publishes(
        skip_legacy_dm_bus: bool,
    ) -> (usize, Result<DmReceipt, DmError>) {
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::layer::SubscriberExt;
        let node = Arc::new(
            crate::network::NetworkNode::new(
                crate::network::NetworkConfig {
                    bind_addr: Some("127.0.0.1:0".parse().expect("loopback")),
                    bootstrap_nodes: Vec::new(),
                    mdns_enabled: false,
                    port_mapping_enabled: false,
                    ..crate::network::NetworkConfig::default()
                },
                None,
                None,
            )
            .await
            .expect("loopback node"),
        );
        let signing = crate::gossip::pubsub::test_support::signing_context();
        let pubsub = Arc::new(PubSubManager::new(node, Arc::clone(&signing)).expect("pubsub"));
        pubsub.set_skip_legacy_dm_bus(skip_legacy_dm_bus);
        let machine = MachineKeypair::generate().expect("machine key");
        let kem = crate::groups::kem_envelope::AgentKemKeypair::generate().expect("kem");
        let mut stages = DurableSendStages::default();
        let config = DmSendConfig {
            max_retries: 0,
            timeout_per_attempt: Duration::from_millis(800),
            ..DmSendConfig::default()
        };
        let witness = BusFallbackWitness::default();
        let result = send_via_gossip(
            DmSendContext {
                pubsub,
                signing: &signing,
                self_agent_id: signing.agent_id,
                self_machine_id: machine.machine_id(),
                machine_keypair: &machine,
                inflight: Arc::new(InFlightAcks::new()),
                stages: &mut stages,
            },
            AgentId([0x03; 32]),
            None,
            &kem.public_bytes,
            b"no ack will come".to_vec(),
            &config,
            None,
        )
        .with_subscriber(tracing_subscriber::registry().with(witness.clone()))
        .await;
        let count = *witness.0.lock().unwrap_or_else(|e| e.into_inner());
        (count, result)
    }

    /// #2487: a node with `skip_legacy_dm_bus` never falls back to the bus;
    /// a default node still does once the inbox ACK wait lapses.
    #[tokio::test]
    async fn issue2487_skip_legacy_dm_bus_sender_never_publishes_on_the_bus() {
        let (skipped, skipped_result) = bus_fallback_publishes(true).await;
        assert_eq!(
            skipped, 0,
            "skip-node published on the bus: {skipped_result:?}"
        );
        assert!(
            matches!(skipped_result, Err(DmError::Timeout { .. })),
            "the send ran to its ACK wait: {skipped_result:?}"
        );

        let (default, default_result) = bus_fallback_publishes(false).await;
        assert_eq!(default, 1, "default node bus fallback: {default_result:?}");
    }

    #[test]
    fn dm_lifecycle_hint_struct_is_send() {
        // Verify DmLifecycleHint can be sent between threads
        fn assert_send<T: Send>() {}
        assert_send::<DmLifecycleHint>();
    }

    #[test]
    fn default_send_config_requires_gossip_ack() {
        assert!(DmSendConfig::default().require_gossip_ack);
    }

    /// #336 phase 1: a cancelled attempt must still attribute remaining
    /// time to the stage that was running, so the three timers can sum to
    /// wall time.
    #[test]
    fn stage_tracker_partitions_publish_and_ack_wait() {
        let tracker = StageTracker::new_publish();
        std::thread::sleep(Duration::from_millis(20));
        tracker.switch(StageTracker::ACK_WAIT);
        std::thread::sleep(Duration::from_millis(30));
        let stages = tracker.take();
        assert!(
            stages.publish_ms >= 15,
            "publish stage must capture its wall slice: {stages:?}"
        );
        assert!(
            stages.ack_wait_ms >= 25,
            "ack-wait stage must capture its wall slice: {stages:?}"
        );
        assert!(
            stages.sum_ms() >= 40,
            "named stages must cover the slept wall: {stages:?}"
        );
    }

    #[test]
    fn d6_negotiation_table() {
        assert_eq!(
            negotiated_send_protocol_version(true, Some(DM_PROTOCOL_V3_KDF)),
            DM_PROTOCOL_V3_KDF
        );
        assert_eq!(
            negotiated_send_protocol_version(true, Some(DM_PROTOCOL_V3_KDF + 1)),
            DM_PROTOCOL_V3_KDF
        );
        assert_eq!(
            negotiated_send_protocol_version(true, Some(DM_PROTOCOL_DURABLE_ACK)),
            DM_PROTOCOL_DURABLE_ACK
        );
        assert_eq!(
            negotiated_send_protocol_version(true, None),
            DM_PROTOCOL_DURABLE_ACK
        );
        assert_eq!(
            negotiated_send_protocol_version(false, Some(DM_PROTOCOL_V3_KDF)),
            DM_PROTOCOL_V1
        );
        assert_eq!(
            negotiated_send_protocol_version(false, Some(DM_PROTOCOL_DURABLE_ACK)),
            DM_PROTOCOL_V1
        );
        assert_eq!(
            negotiated_send_protocol_version(false, Some(DM_PROTOCOL_V1)),
            DM_PROTOCOL_V1
        );
        assert_eq!(
            negotiated_send_protocol_version(false, None),
            DM_PROTOCOL_V1
        );
    }

    #[test]
    fn d6_negotiated_envelope_uses_matching_key_schedule() {
        use crate::dm::{decrypt_envelope_payload, decrypt_payload};
        use crate::groups::kem_envelope::AgentKemKeypair;
        use crate::identity::AgentKeypair;

        let sender = AgentKeypair::generate().expect("sender");
        let machine = MachineKeypair::generate().expect("machine");
        let recipient = AgentKeypair::generate().expect("recipient").agent_id();
        let recipient_kem = AgentKemKeypair::generate().expect("recipient kem");
        let signing = SigningContext::from_keypair(&sender);
        let now = now_unix_ms();

        for (strict, peer_max, expected_version) in [
            (true, Some(DM_PROTOCOL_V3_KDF), DM_PROTOCOL_V3_KDF),
            (true, Some(DM_PROTOCOL_DURABLE_ACK), DM_PROTOCOL_DURABLE_ACK),
            (false, Some(DM_PROTOCOL_V3_KDF), DM_PROTOCOL_V1),
            (false, Some(DM_PROTOCOL_V1), DM_PROTOCOL_V1),
        ] {
            let version = negotiated_send_protocol_version(strict, peer_max);
            assert_eq!(version, expected_version);
            let env = EnvelopeBuilder::build_payload_envelope_with_version(
                version,
                [expected_version as u8; 16],
                &sender.agent_id(),
                &machine.machine_id(),
                &machine,
                &recipient,
                &recipient_kem.public_bytes,
                now,
                now + 60_000,
                b"negotiated payload".to_vec(),
                |bytes| signing.sign(bytes).map_err(|e| e.to_string()),
            )
            .expect("build envelope");
            assert_eq!(env.protocol_version, expected_version);
            let pt = decrypt_envelope_payload(&recipient_kem, &env).expect("decrypt");
            assert_eq!(pt.payload, b"negotiated payload");

            let crate::dm::DmBody::Payload(ref payload) = env.body else {
                panic!("expected payload");
            };
            let legacy_res = decrypt_payload(&recipient_kem, payload, &env.aead_aad());
            if expected_version >= DM_PROTOCOL_V3_KDF {
                assert!(legacy_res.is_err(), "v3 must not use raw shared secret");
            } else {
                assert!(legacy_res.is_ok(), "v1/v2 must stay legacy-compatible");
            }
        }
    }
}
