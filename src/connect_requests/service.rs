//! Contact requests on a running agent: sending and receiving
//! [`ConnectRequest`] and [`ConnectAccept`] frames around the queue.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rand::RngCore;

use super::{
    verified_card, AcceptError, ConnectAccept, ConnectRequest, ConnectRequestError,
    ConnectRequestQueue, OutboundError, OutboundKnock, OwedReply, PendingConnectRequest,
    QueueOutcome, StoreError, CONNECT_ACCEPT_DM_PREFIX, CONNECT_REQUEST_DM_PREFIX,
};
use crate::contacts::{DmAllowError, MachineRecord};
use crate::dm::{CapabilityRegistry, DmError, DmSendConfig};
use crate::dm_inbox::{DmTypedPayload, DmTypedPayloadCompletion};
use crate::groups::card::AgentCard;
use crate::identity::{AgentId, MachineId, UserId};
use crate::owner_trust::{NonblockingEval, OwnerCertificate};
use crate::{Agent, DiscoveredAgent};

/// Owed replies sent in one pass of [`Agent::send_owed_connect_replies`].
const MAX_REPLIES_PER_PASS: usize = 16;
/// Attempts to read a sender's owner certificate while the evidence is busy.
const OWNER_LOOKUP_ATTEMPTS: u32 = 3;
const OWNER_LOOKUP_RETRY: Duration = Duration::from_millis(100);

/// Why a contact-request operation did nothing. Never shown to the remote peer.
#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    #[error("contact requests are not enabled on this agent")]
    NotInstalled,
    #[error("the contact-request queue is unavailable")]
    QueueUnavailable,
    #[error("an agent cannot send a contact request to itself")]
    ToSelf,
    #[error("the agent is blocked or revoked")]
    Blocked,
    #[error("this machine may not sign for the agent")]
    MayNotSign,
    #[error("unsupported_by_peer: {0}")]
    UnsupportedByPeer(DmError),
    /// The envelope's sender is not the agent the frame speaks for.
    #[error("the frame was sent by another agent")]
    SenderMismatch,
    #[error("the agent's owner certificate does not hold")]
    InvalidOwner,
    #[error("the owner evidence is busy")]
    OwnerUnknown,
    #[error(transparent)]
    Invalid(#[from] ConnectRequestError),
    #[error(transparent)]
    Accept(#[from] AcceptError),
    #[error(transparent)]
    Outbound(#[from] OutboundError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("cannot save the contacts file: {0}")]
    Contacts(std::io::Error),
    #[error(transparent)]
    Send(DmError),
}

impl From<DmAllowError> for ConnectError {
    fn from(error: DmAllowError) -> Self {
        match error {
            DmAllowError::Blocked => Self::Blocked,
            DmAllowError::Storage(error) => Self::Contacts(error),
        }
    }
}

/// What became of a received knock. For local logs and tests only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnockOutcome {
    /// The queue decided.
    Queue(QueueOutcome),
    /// The envelope's sender is not `from_agent_id`.
    DroppedSpoofedSender,
    /// The sender has an owner certificate that does not hold.
    DroppedInvalidOwner,
}

/// What became of a received accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectAcceptOutcome {
    /// The accepter is now a contact whose direct messages are allowed.
    Connected(AgentId),
    /// The knock was used up before. Nothing changed.
    AlreadyUsed,
}

/// The queue of a running agent. Queue calls run on the blocking pool.
#[derive(Debug)]
pub struct ConnectRequests {
    queue: Arc<Mutex<ConnectRequestQueue>>,
    /// Held across a change that touches both the contacts and the queue, so two
    /// accepts cannot interleave.
    decisions: tokio::sync::Mutex<()>,
    reply_due: tokio::sync::Notify,
}

impl ConnectRequests {
    #[must_use]
    pub fn new(queue: ConnectRequestQueue) -> Self {
        Self {
            queue: Arc::new(Mutex::new(queue)),
            decisions: tokio::sync::Mutex::new(()),
            reply_due: tokio::sync::Notify::new(),
        }
    }

    /// Completes when an accept has just recorded an owed reply.
    pub async fn reply_due(&self) {
        self.reply_due.notified().await;
    }

    /// Runs `f` on the queue, off the async runtime.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError::QueueUnavailable`] if an earlier call panicked or
    /// the runtime is shutting down.
    pub async fn with_queue<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut ConnectRequestQueue) -> R + Send + 'static,
    ) -> Result<R, ConnectError> {
        let queue = Arc::clone(&self.queue);
        crate::history::run_blocking(move || {
            let mut queue = queue.lock().map_err(|_| ConnectError::QueueUnavailable)?;
            Ok(f(&mut queue))
        })
        .await
        .map_err(|_| ConnectError::QueueUnavailable)?
    }
}

/// How both connect frames are sent: by gossip only, because the raw transport
/// acknowledges what it receives.
fn send_config() -> DmSendConfig {
    DmSendConfig {
        require_gossip: true,
        prefer_raw_quic_if_connected: false,
        dial_for_raw_quic: false,
        raw_quic_receive_ack_timeout: None,
        ..DmSendConfig::default()
    }
}

fn knock_send_config() -> DmSendConfig {
    DmSendConfig {
        max_retries: 0,
        require_gossip_ack: false,
        require_durable_app_ack: false,
        ..send_config()
    }
}

/// Whether `error` proves that no frame left this node.
fn was_never_sent(error: &DmError) -> bool {
    matches!(
        error,
        DmError::RecipientUpgradeRequired { .. }
            | DmError::RecipientCapabilityPending { .. }
            | DmError::RecipientCapabilityUnavailable { .. }
            | DmError::RecipientUndiscovered(_)
            | DmError::RecipientMachineChanged { .. }
            | DmError::RecipientKeyUnavailable(_)
            | DmError::RecipientKeyInvalid(_)
            | DmError::RecipientPairingDenied { .. }
            | DmError::RecipientMachineRevoked { .. }
            | DmError::EnvelopeConstruction(_)
            | DmError::PayloadTooLarge { .. }
    )
}

fn machine_of(card: &AgentCard) -> Option<MachineId> {
    let bytes: [u8; 32] = hex::decode(&card.machine_id).ok()?.try_into().ok()?;
    (bytes != [0; 32]).then_some(MachineId(bytes))
}

impl Agent {
    /// Install the contact-request queue. Without one, every contact-request call
    /// fails with [`ConnectError::NotInstalled`].
    pub fn set_connect_requests(&self, service: Arc<ConnectRequests>) {
        *self
            .connect_requests
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(service);
    }

    /// The installed contact-request queue.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError::NotInstalled`] without one.
    pub fn connect_requests(&self) -> Result<Arc<ConnectRequests>, ConnectError> {
        self.connect_requests
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or(ConnectError::NotInstalled)
    }

    /// Sends a knock to `to`. `card_link` is this agent's signed card as a compact
    /// v3 link. Success means it was handed to the mesh; the recipient never
    /// answers it, so nothing more is known until an accept arrives. Returns the
    /// `request_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError::UnsupportedByPeer`] without a current verified
    /// advert that `to` takes contact requests, and [`ConnectError::Blocked`] if
    /// this node blocks it.
    pub async fn send_connect_request(
        &self,
        to: AgentId,
        to_user: Option<UserId>,
        card_link: String,
        note: Option<&str>,
    ) -> Result<[u8; 32], ConnectError> {
        let service = self.connect_requests()?;
        if to == self.agent_id() {
            return Err(ConnectError::ToSelf);
        }
        if self.is_connect_peer_denied(&to).await {
            return Err(ConnectError::Blocked);
        }
        self.require_connect_signing().await?;
        self.require_connect_capability(&to, CONNECT_REQUEST_DM_PREFIX)
            .await?;

        let mut request_id = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut request_id);
        let request = ConnectRequest::sign_new(
            self.identity().agent_keypair(),
            request_id,
            to,
            to_user,
            card_link,
            note,
            now_secs(),
        )?;
        let payload = request.to_dm_payload()?;
        service
            .with_queue(move |queue| queue.record_outbound(&request, now_secs()))
            .await??;
        let sent = self
            .send_direct_with_config(&to, payload, knock_send_config())
            .await;
        if let Err(error) = sent {
            if was_never_sent(&error) {
                service
                    .with_queue(move |queue| queue.forget_outbound(&to, &request_id, now_secs()))
                    .await??;
            }
            return Err(ConnectError::Send(error));
        }
        Ok(request_id)
    }

    /// Takes a knock from the DM inbox into the pending queue, or drops it. It
    /// never answers the sender and never dials an address from the card.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError`] if the knock could not be judged or stored. It is
    /// then dropped as well.
    pub async fn handle_connect_request_delivery(
        &self,
        typed: DmTypedPayload,
    ) -> Result<KnockOutcome, ConnectError> {
        let service = self.connect_requests()?;
        let request = ConnectRequest::from_dm_payload(&typed.payload)?;
        let sender = typed.sender;
        if request.from_agent_id != sender.0 {
            return Ok(KnockOutcome::DroppedSpoofedSender);
        }
        if self.is_connect_peer_denied(&sender).await {
            return Ok(KnockOutcome::Queue(QueueOutcome::DroppedBlocked));
        }
        let verified_owner = match self
            .connect_owner_certificate(&sender, &typed.machine_id)
            .await?
        {
            OwnerCertificate::Valid(owner) => Some(owner),
            OwnerCertificate::Missing => None,
            OwnerCertificate::Invalid => return Ok(KnockOutcome::DroppedInvalidOwner),
        };
        if let Some(owner) = verified_owner {
            if self.owner_trust().is_user_blocked_in_lineage(&owner).await {
                return Ok(KnockOutcome::Queue(QueueOutcome::DroppedBlocked));
            }
        }
        let recipient = self.agent_id();
        let local_owner = self.user_id();
        // Held until the knock is stored: a block then waits, and its purge finds
        // the knock.
        let contacts = Arc::clone(&self.contact_store).read_owned().await;
        let outcome = service
            .with_queue(move |queue| {
                queue.ingest_decoded(
                    request,
                    recipient,
                    local_owner,
                    verified_owner,
                    |agent| contacts.is_blocked(agent) || contacts.is_revoked(agent),
                    now_secs(),
                )
            })
            .await??;
        Ok(KnockOutcome::Queue(outcome))
    }

    /// Accepts the pending knock `request_id` from `sender`, as the local user's
    /// explicit decision: the sender becomes at most a `Known` contact whose
    /// direct messages are allowed, and is owed a [`ConnectAccept`].
    ///
    /// The contact is saved before the queue records the accept, so the peer never
    /// learns of an accept that its first message would contradict. If the queue
    /// cannot record it, the contact change is undone.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError::Accept`] if that knock is not pending, and
    /// [`ConnectError::Blocked`] if the sender was blocked or revoked meanwhile.
    pub async fn accept_connect_request(
        &self,
        sender: AgentId,
        request_id: [u8; 32],
    ) -> Result<PendingConnectRequest, ConnectError> {
        let service = self.connect_requests()?;
        let _decision = service.decisions.lock().await;
        let pending = service
            .with_queue(move |queue| queue.pending(&sender, &request_id, now_secs()).cloned())
            .await??;
        if self.is_connect_peer_denied(&sender).await {
            return Err(ConnectError::Blocked);
        }
        let card = verified_card(&pending.request.card_link, &sender.0)?;

        let admission = self.contact_store.write().await.admit_from_card(
            &sender,
            &card,
            pending.verified_owner,
        )?;
        let accepted = service
            .with_queue(move |queue| queue.accept(&sender, &request_id, now_secs()))
            .await
            .and_then(|accepted| Ok(accepted?));
        let accepted = match accepted {
            Ok(accepted) => accepted,
            Err(error) => {
                self.undo_connect_admission(admission).await;
                return Err(error);
            }
        };
        self.learn_card_capabilities(sender, &card);
        self.pin_accepted_card(sender, &card).await;
        self.seed_contact_name(&sender).await;
        service.reply_due.notify_one();
        Ok(accepted)
    }

    /// Rejects the pending knock from `sender` without telling it.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError::Accept`] with [`AcceptError::NotPending`] if nothing
    /// is pending from `sender`, and [`ConnectError::Store`] if the rejection could
    /// not be stored.
    pub async fn reject_connect_request(&self, sender: AgentId) -> Result<(), ConnectError> {
        let service = self.connect_requests()?;
        let _decision = service.decisions.lock().await;
        service
            .with_queue(move |queue| -> Result<(), ConnectError> {
                let now = now_secs();
                if !queue
                    .list(now)
                    .iter()
                    .any(|p| p.request.from_agent_id == sender.0)
                {
                    return Err(AcceptError::NotPending.into());
                }
                Ok(queue.reject(&sender, now)?)
            })
            .await?
    }

    /// Takes an accept from the DM inbox. Only one that answers a live knock of
    /// this node has an effect, once: the accepter becomes at most a `Known`
    /// contact whose direct messages are allowed. The accepter's v2 ACK is
    /// released only on success, or for a repeat.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError`] if the accept is not valid or could not be stored.
    /// Nothing changed then, and the knock stays live.
    pub async fn handle_connect_accept_delivery(
        &self,
        typed: DmTypedPayload,
    ) -> Result<ConnectAcceptOutcome, ConnectError> {
        let outcome = self
            .apply_connect_accept(&typed.payload, typed.sender, &typed.machine_id)
            .await;
        if let (Ok(outcome), Some(completion)) = (&outcome, typed.completion) {
            let _ = completion.send(Ok(match outcome {
                ConnectAcceptOutcome::Connected(_) => DmTypedPayloadCompletion::Inserted,
                ConnectAcceptOutcome::AlreadyUsed => DmTypedPayloadCompletion::Duplicate,
            }));
        }
        outcome
    }

    async fn apply_connect_accept(
        &self,
        payload: &[u8],
        sender: AgentId,
        machine_id: &MachineId,
    ) -> Result<ConnectAcceptOutcome, ConnectError> {
        let service = self.connect_requests()?;
        let accept = ConnectAccept::from_dm_payload(payload)?;
        if accept.accepter_agent_id != sender.0 {
            return Err(ConnectError::SenderMismatch);
        }
        let _decision = service.decisions.lock().await;
        if self.is_connect_peer_denied(&sender).await {
            return Err(ConnectError::Blocked);
        }
        let request_id = accept.request_id;
        // Looked up before the signature check, so an accept nobody asked for
        // costs no verification.
        let knock: OutboundKnock = service
            .with_queue(move |queue| {
                let knock = queue.outbound_knock(&sender, &request_id, now_secs());
                knock.cloned()
            })
            .await?
            .ok_or(OutboundError::NoMatch)?;
        let card = accept.verify(self.agent_id(), &knock, now_secs())?;
        if knock.consumed_at.is_some() {
            return Ok(ConnectAcceptOutcome::AlreadyUsed);
        }
        let owner = match knock.to_user_id {
            Some(owner) => Some(owner),
            None => match self.connect_owner_certificate(&sender, machine_id).await? {
                OwnerCertificate::Valid(owner) => Some(owner),
                OwnerCertificate::Missing => None,
                OwnerCertificate::Invalid => return Err(ConnectError::InvalidOwner),
            },
        };

        let admission = self
            .contact_store
            .write()
            .await
            .admit_from_card(&sender, &card, owner)?;
        let consumed = service
            .with_queue(move |queue| queue.consume_outbound(&sender, &request_id, now_secs()))
            .await
            .and_then(|consumed| Ok(consumed?));
        if let Err(error) = consumed {
            self.undo_connect_admission(admission).await;
            return Err(error);
        }
        self.learn_card_capabilities(sender, &card);
        self.seed_contact_name(&sender).await;
        Ok(ConnectAcceptOutcome::Connected(sender))
    }

    /// Sends the owed replies that are due. `card_link` is this agent's signed
    /// card as a compact v3 link. Returns how many replies were settled.
    ///
    /// A reply is settled by the peer's v2 ACK. A peer without durable ACK support
    /// gets it again until it expires; the repeat changes nothing there.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError`] if the queue failed or this machine may not sign.
    pub async fn send_owed_connect_replies(&self, card_link: &str) -> Result<usize, ConnectError> {
        let service = self.connect_requests()?;
        self.require_connect_signing().await?;
        let mut settled = 0;
        for owed in due_replies(&service).await? {
            if self.is_connect_peer_blocked(&owed.to_agent_id).await {
                self.purge_connect_requests(owed.to_agent_id).await?;
                continue;
            }
            if self
                .revocation_set
                .read()
                .await
                .revocation_resync_required()
            {
                continue;
            }
            if self.send_owed_reply(&service, &owed, card_link).await? {
                settled += 1;
            }
        }
        Ok(settled)
    }

    /// Whether an owed reply is due now.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError`] if the queue is unavailable.
    pub async fn has_due_connect_replies(&self) -> Result<bool, ConnectError> {
        let service = self.connect_requests()?;
        Ok(!due_replies(&service).await?.is_empty())
    }

    async fn send_owed_reply(
        &self,
        service: &ConnectRequests,
        owed: &OwedReply,
        card_link: &str,
    ) -> Result<bool, ConnectError> {
        let (to, request_id) = (owed.to_agent_id, owed.request_id);
        // The reply may have been purged or have expired since the pass began.
        let still_owed = service
            .with_queue(move |queue| queue.record_reply_attempt(&to, &request_id, now_secs()))
            .await??;
        if !still_owed {
            return Ok(false);
        }
        let accept = match ConnectAccept::sign_new(
            self.identity().agent_keypair(),
            owed,
            card_link.to_string(),
            now_secs(),
        ) {
            Err(ConnectRequestError::Expired) => return Ok(false),
            accept => accept?,
        };
        let payload = accept.to_dm_payload()?;
        if let Err(error) = self
            .require_connect_capability(&to, CONNECT_ACCEPT_DM_PREFIX)
            .await
        {
            tracing::debug!(%error, "contact-request accept held");
            return Ok(false);
        }
        let durable = DmSendConfig {
            require_durable_app_ack: true,
            ..send_config()
        };
        match self
            .send_direct_with_config(&to, payload.clone(), durable)
            .await
        {
            Ok(_) => {
                service
                    .with_queue(move |queue| queue.settle_reply(&to, &request_id, now_secs()))
                    .await??;
                return Ok(true);
            }
            Err(DmError::AckSemanticsUnavailable(_)) => {
                let sent = self
                    .send_direct_with_config(&to, payload, knock_send_config())
                    .await;
                if let Err(error) = sent {
                    tracing::debug!(%error, "contact-request accept not sent");
                }
            }
            Err(error) => tracing::debug!(%error, "contact-request accept not confirmed"),
        }
        Ok(false)
    }

    /// Forgets the pending knock from `agent`, the knocks sent to it and the
    /// replies owed to it. Call it after a block or a revocation is stored.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError`] if the purge could not be stored.
    pub async fn purge_connect_requests(&self, agent: AgentId) -> Result<(), ConnectError> {
        Ok(self
            .connect_requests()?
            .with_queue(move |queue| queue.purge_agent(&agent, now_secs()))
            .await??)
    }

    /// Deletes what expired, and purges every agent that is blocked or revoked
    /// now. The latter covers a revocation learned from the mesh. Call it
    /// periodically.
    ///
    /// # Errors
    ///
    /// Returns [`ConnectError`] if a change could not be stored.
    pub async fn sweep_connect_requests(&self) -> Result<(), ConnectError> {
        let peers = self
            .connect_requests()?
            .with_queue(|queue| queue.prune_expired(now_secs()).map(|()| queue.peers()))
            .await??;
        for peer in peers {
            if self.is_connect_peer_blocked(&peer).await {
                self.purge_connect_requests(peer).await?;
            }
        }
        Ok(())
    }

    /// Whether `agent` is blocked, or its key is known to be revoked.
    async fn is_connect_peer_blocked(&self, agent: &AgentId) -> bool {
        {
            let contacts = self.contact_store.read().await;
            if contacts.is_blocked(agent) || contacts.is_revoked(agent) {
                return true;
            }
        }
        self.revocation_set.read().await.is_agent_revoked(agent)
    }

    /// As [`Self::is_connect_peer_blocked`], and true while the revocations are
    /// not known. Such a state passes, so it must not purge anything.
    async fn is_connect_peer_denied(&self, agent: &AgentId) -> bool {
        self.revocation_set
            .read()
            .await
            .revocation_resync_required()
            || self.is_connect_peer_blocked(agent).await
    }

    async fn require_connect_signing(&self) -> Result<(), ConnectError> {
        if self.signing_gate_allows(&self.agent_id()).await {
            Ok(())
        } else {
            Err(ConnectError::MayNotSign)
        }
    }

    /// Checks that `to` has a current verified advert for contact requests, and
    /// asks for a fresh one once if it has not.
    async fn require_connect_capability(
        &self,
        to: &AgentId,
        prefix: &[u8],
    ) -> Result<(), ConnectError> {
        let capabilities = self.capability_store();
        if capabilities.require_payload_capability(to, prefix).is_ok() {
            return Ok(());
        }
        self.refresh_application_capability(*to, CapabilityRegistry::CONNECT_REQUEST_V1)
            .await;
        capabilities
            .require_payload_capability(to, prefix)
            .map_err(ConnectError::UnsupportedByPeer)
    }

    async fn connect_owner_certificate(
        &self,
        agent: &AgentId,
        machine: &MachineId,
    ) -> Result<OwnerCertificate, ConnectError> {
        for attempt in 0..OWNER_LOOKUP_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(OWNER_LOOKUP_RETRY).await;
            }
            let certificate = self
                .owner_trust()
                .try_owner_certificate(
                    &self.identity_discovery_cache,
                    &self.revocation_set,
                    agent,
                    machine,
                )
                .await;
            if let NonblockingEval::Done(certificate) = certificate {
                return Ok(certificate);
            }
        }
        Err(ConnectError::OwnerUnknown)
    }

    async fn undo_connect_admission(&self, admission: crate::contacts::CardAdmission) {
        let agent_id = admission.agent_id();
        let (undone, still_contact) = {
            let mut store = self.contact_store.write().await;
            let undone = store.undo_admission(admission);
            let still_contact = store.contains(&agent_id) && !store.is_revoked(&agent_id);
            (undone, still_contact)
        };
        if let Err(error) = undone {
            tracing::warn!(%error, "cannot save the undone contact of a failed accept");
        }
        if !still_contact {
            self.contact_name_cache.remove(&agent_id).await;
        }
    }

    fn learn_card_capabilities(&self, agent: AgentId, card: &AgentCard) {
        let (Some(machine), Some(capabilities)) = (machine_of(card), &card.dm_capabilities) else {
            return;
        };
        if capabilities.gossip_inbox && !capabilities.kem_public_key.is_empty() {
            self.capability_store().insert_from_card(
                agent,
                machine,
                capabilities.clone(),
                card.created_at.saturating_mul(1_000),
            );
        }
    }

    /// Pins the machine and addresses of a card the local user approved (ADR
    /// 0115). A received accept must not do this: no local user saw that card.
    async fn pin_accepted_card(&self, agent_id: AgentId, card: &AgentCard) {
        let Some(machine_id) = machine_of(card) else {
            return;
        };
        let now = now_secs();
        self.pin_card_binding(DiscoveredAgent {
            self_name: None,
            agent_id,
            machine_id,
            user_id: None,
            addresses: card
                .addresses
                .iter()
                .filter_map(|address| address.parse().ok())
                .collect(),
            // The card may be days old, and must not displace a later announcement.
            announced_at: card.created_at.min(now),
            last_seen: now,
            machine_public_key: Vec::new(),
            nat_type: None,
            can_receive_direct: None,
            is_relay: None,
            is_coordinator: None,
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            cert_not_after: None,
            agent_certificate: None,
            agent_public_key: Vec::new(),
            cert_digest: None,
        })
        .await;
        let mut contacts = self.contact_store.write().await;
        if contacts.contains(&agent_id) {
            contacts.add_machine(&agent_id, MachineRecord::new(machine_id, None));
        }
    }
}

async fn due_replies(service: &ConnectRequests) -> Result<Vec<OwedReply>, ConnectError> {
    service
        .with_queue(|queue| {
            let now = now_secs();
            let owed = queue.owed_replies(now).into_iter();
            let due = owed.filter(|reply| reply.due_at() <= now);
            due.take(MAX_REPLIES_PER_PASS).cloned().collect()
        })
        .await
}

fn now_secs() -> u64 {
    crate::dm::now_unix_ms() / 1_000
}

#[cfg(test)]
mod tests {
    use super::super::tests::{make_card_link, make_req};
    use super::super::{MAX_PENDING_UNVERIFIED, OWED_REPLY_TTL_SECS};
    use super::*;
    use crate::contacts::{Contact, IdentityType, TrustLevel};
    use crate::dm::DmCapabilities;
    use crate::identity::{AgentCertificate, AgentKeypair, UserKeypair};
    use tokio::sync::oneshot;

    struct Node {
        agent: Agent,
        _dir: tempfile::TempDir,
    }

    fn keypair() -> AgentKeypair {
        AgentKeypair::generate().expect("keypair")
    }

    fn typed(sender: AgentId, payload: Vec<u8>) -> DmTypedPayload {
        DmTypedPayload {
            sender,
            machine_id: MachineId([7; 32]),
            payload,
            verified: true,
            trust_decision: None,
            received_at_unix_ms: 0,
            request_id: [0; 16],
            completion: None,
        }
    }

    impl Node {
        async fn with_queue(queue: ConnectRequestQueue) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let agent = Agent::builder()
                .with_identity_dir(dir.path())
                .with_machine_key(dir.path().join("machine.key"))
                .with_agent_key(keypair())
                .with_agent_cert_path(dir.path().join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.path().join("contacts.json"))
                .build()
                .await
                .expect("agent");
            agent.set_connect_requests(Arc::new(ConnectRequests::new(queue)));
            Self { agent, _dir: dir }
        }

        async fn new() -> Self {
            Self::with_queue(ConnectRequestQueue::new(true)).await
        }

        async fn queue<R: Send + 'static>(
            &self,
            f: impl FnOnce(&mut ConnectRequestQueue) -> R + Send + 'static,
        ) -> R {
            let service = self.agent.connect_requests().expect("installed");
            service.with_queue(f).await.expect("queue")
        }

        async fn pending_count(&self) -> usize {
            self.queue(|q| q.list(now_secs()).len()).await
        }

        fn knock(&self, from: &AgentKeypair, id: u8) -> ConnectRequest {
            make_req(from, self.agent.agent_id(), None, None, id, now_secs())
        }

        async fn receive(&self, from: AgentId, knock: &ConnectRequest) -> KnockOutcome {
            let payload = knock.to_dm_payload().expect("payload");
            self.agent
                .handle_connect_request_delivery(typed(from, payload))
                .await
                .expect("handled")
        }

        /// Records a knock from this node to `to`.
        async fn knocked(
            &self,
            to: &AgentKeypair,
            id: u8,
            to_user: Option<UserId>,
        ) -> OutboundKnock {
            let own = self.agent.identity().agent_keypair();
            let request = make_req(own, to.agent_id(), to_user, None, id, now_secs());
            self.queue(move |q| {
                q.record_outbound(&request, now_secs()).expect("record");
                let knocks = q.outbound(now_secs());
                let mut found = knocks.into_iter().filter(|k| k.request_id == [id; 32]);
                found.next().expect("recorded").clone()
            })
            .await
        }

        async fn receive_accept(
            &self,
            from: AgentId,
            accept: &ConnectAccept,
        ) -> (
            Result<ConnectAcceptOutcome, ConnectError>,
            Option<DmTypedPayloadCompletion>,
        ) {
            let (tx, mut rx) = oneshot::channel();
            let mut delivery = typed(from, accept.to_dm_payload().expect("payload"));
            delivery.completion = Some(tx);
            let outcome = self.agent.handle_connect_accept_delivery(delivery).await;
            (
                outcome,
                rx.try_recv().ok().map(|done| done.expect("completed")),
            )
        }

        async fn contact(&self, agent: &AgentKeypair) -> Option<Contact> {
            let contacts = self.agent.contacts().read().await;
            contacts.get(&agent.agent_id()).cloned()
        }

        async fn allowed_owner(&self, agent: &AgentKeypair) -> Option<Option<UserId>> {
            let contacts = self.agent.contacts().read().await;
            contacts
                .dm_allow(&agent.agent_id())
                .map(|allow| allow.owner)
        }

        async fn set_trust(&self, agent: &AgentKeypair, trust: TrustLevel) {
            let mut contacts = self.agent.contacts().write().await;
            contacts.set_trust(&agent.agent_id(), trust);
        }

        async fn show_certificate(&self, agent: &AgentKeypair, certificate: AgentCertificate) {
            let mut seen = crate::discovered_agent_fixture(7, now_secs(), &[], None);
            seen.agent_id = agent.agent_id();
            seen.agent_certificate = Some(certificate);
            let cache = self.agent.identity_discovery_cache();
            cache.write().await.insert(agent.agent_id(), seen);
        }
    }

    fn reply(
        from: &AgentKeypair,
        knock: &OutboundKnock,
        initiator: AgentId,
        now: u64,
    ) -> ConnectAccept {
        let owed = OwedReply {
            to_agent_id: initiator,
            request_id: knock.request_id,
            knock_digest: knock.knock_digest,
            accepted_at: now,
            expires_at: now + OWED_REPLY_TTL_SECS,
            attempts: 0,
            last_attempt_at: None,
        };
        ConnectAccept::sign_new(from, &owed, make_card_link(from, now, true), now).expect("sign")
    }

    #[tokio::test]
    async fn queued_knock_touches_neither_contacts_nor_routing() {
        let node = Node::new().await;
        let peer = keypair();
        let outcome = node.receive(peer.agent_id(), &node.knock(&peer, 1)).await;
        assert_eq!(outcome, KnockOutcome::Queue(QueueOutcome::Queued));
        assert_eq!(node.pending_count().await, 1);
        assert!(node.contact(&peer).await.is_none());
        let discovered = node.agent.identity_discovery_cache();
        assert!(!discovered.read().await.contains_key(&peer.agent_id()));
        let capabilities = node.agent.capability_store();
        assert!(capabilities.lookup_binding(&peer.agent_id()).is_none());
    }

    #[tokio::test]
    async fn knock_relayed_by_another_agent_is_dropped() {
        let node = Node::new().await;
        let (victim, relay) = (keypair(), keypair());
        let outcome = node
            .receive(relay.agent_id(), &node.knock(&victim, 1))
            .await;
        assert_eq!(outcome, KnockOutcome::DroppedSpoofedSender);
        assert_eq!(node.pending_count().await, 0);
    }

    #[tokio::test]
    async fn owner_certificate_decides_the_tier_or_drops_the_knock() {
        let node = Node::new().await;
        let owner = UserKeypair::generate().expect("owner");
        let (certified, forged) = (keypair(), keypair());
        let certificate = AgentCertificate::issue(&owner, &certified).expect("certificate");
        node.show_certificate(&certified, certificate.clone()).await;
        node.show_certificate(&forged, certificate).await;

        let knock = node.knock(&certified, 1);
        assert_eq!(
            node.receive(certified.agent_id(), &knock).await,
            KnockOutcome::Queue(QueueOutcome::Queued)
        );
        let knock = node.knock(&forged, 1);
        assert_eq!(
            node.receive(forged.agent_id(), &knock).await,
            KnockOutcome::DroppedInvalidOwner
        );
        let owners: Vec<_> = node
            .queue(|q| {
                let listed = q.list(now_secs()).into_iter();
                listed.map(|p| p.verified_owner).collect()
            })
            .await;
        assert_eq!(owners, [Some(owner.user_id())]);
    }

    #[tokio::test]
    async fn knock_is_dropped_when_blocked_rejected_disabled_or_full() {
        let node = Node::new().await;
        let blocked = keypair();
        node.set_trust(&blocked, TrustLevel::Blocked).await;
        assert_eq!(
            node.receive(blocked.agent_id(), &node.knock(&blocked, 1))
                .await,
            KnockOutcome::Queue(QueueOutcome::DroppedBlocked)
        );

        let rejected = keypair();
        node.receive(rejected.agent_id(), &node.knock(&rejected, 1))
            .await;
        node.agent
            .reject_connect_request(rejected.agent_id())
            .await
            .expect("reject");
        assert_eq!(
            node.receive(rejected.agent_id(), &node.knock(&rejected, 2))
                .await,
            KnockOutcome::Queue(QueueOutcome::DroppedSuppressed)
        );

        for _ in 0..MAX_PENDING_UNVERIFIED {
            let peer = keypair();
            node.receive(peer.agent_id(), &node.knock(&peer, 1)).await;
        }
        let late = keypair();
        assert_eq!(
            node.receive(late.agent_id(), &node.knock(&late, 1)).await,
            KnockOutcome::Queue(QueueOutcome::DroppedQueueFull)
        );

        let strict = Node::with_queue(ConnectRequestQueue::new(false)).await;
        assert_eq!(
            strict
                .receive(late.agent_id(), &strict.knock(&late, 1))
                .await,
            KnockOutcome::Queue(QueueOutcome::DroppedUnverifiedDisabled)
        );
    }

    #[tokio::test]
    async fn accepting_a_knock_allows_dms_and_owes_a_reply() {
        let node = Node::new().await;
        let peer = keypair();
        node.receive(peer.agent_id(), &node.knock(&peer, 1)).await;
        let wrong_id = node
            .agent
            .accept_connect_request(peer.agent_id(), [2; 32])
            .await;
        assert!(matches!(
            wrong_id,
            Err(ConnectError::Accept(AcceptError::RequestIdMismatch { .. }))
        ));
        assert!(node.contact(&peer).await.is_none());

        node.agent
            .accept_connect_request(peer.agent_id(), [1; 32])
            .await
            .expect("accept");
        let contact = node.contact(&peer).await.expect("contact");
        assert_eq!(contact.trust_level, TrustLevel::Known);
        assert_eq!(contact.label.as_deref(), Some("Alice"));
        assert_eq!(contact.machines.len(), 1, "the approved card is pinned");
        assert_eq!(node.allowed_owner(&peer).await, Some(None));
        assert_eq!(node.pending_count().await, 0);
        assert!(node.agent.has_due_connect_replies().await.expect("due"));
    }

    #[tokio::test]
    async fn reply_purged_during_a_pass_is_not_sent() {
        let node = Node::new().await;
        let peer = keypair();
        node.receive(peer.agent_id(), &node.knock(&peer, 1)).await;
        node.agent
            .accept_connect_request(peer.agent_id(), [1; 32])
            .await
            .expect("accept");
        let attempt = || {
            let to = peer.agent_id();
            node.queue(move |q| q.record_reply_attempt(&to, &[1; 32], now_secs()))
        };
        assert!(attempt().await.expect("recorded"));
        node.agent
            .purge_connect_requests(peer.agent_id())
            .await
            .expect("purge");
        assert!(!attempt().await.expect("nothing to record"));
    }

    #[tokio::test]
    async fn accept_that_cannot_be_recorded_leaves_no_contact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(super::super::CONNECT_REQUESTS_DB_FILE);
        let queue = ConnectRequestQueue::open(&path, true, now_secs()).expect("open");
        let node = Node::with_queue(queue).await;
        let peer = keypair();
        node.receive(peer.agent_id(), &node.knock(&peer, 1)).await;
        super::super::store::tests::break_writes(&path, "owed_replies", "INSERT");

        let accepted = node
            .agent
            .accept_connect_request(peer.agent_id(), [1; 32])
            .await;
        assert!(matches!(
            accepted,
            Err(ConnectError::Accept(AcceptError::Store(_)))
        ));
        assert!(node.contact(&peer).await.is_none());
        assert_eq!(node.allowed_owner(&peer).await, None);
        assert_eq!(node.pending_count().await, 1);
    }

    #[tokio::test]
    async fn sender_blocked_after_its_knock_cannot_be_accepted_and_is_swept() {
        let node = Node::new().await;
        let peer = keypair();
        node.receive(peer.agent_id(), &node.knock(&peer, 1)).await;
        node.set_trust(&peer, TrustLevel::Blocked).await;
        let accepted = node
            .agent
            .accept_connect_request(peer.agent_id(), [1; 32])
            .await;
        assert!(matches!(accepted, Err(ConnectError::Blocked)));
        node.agent.sweep_connect_requests().await.expect("sweep");
        assert_eq!(node.pending_count().await, 0);
    }

    #[tokio::test]
    async fn received_accept_connects_once_and_uses_up_every_knock() {
        let node = Node::new().await;
        let me = node.agent.agent_id();
        let peer = keypair();
        let first = node.knocked(&peer, 1, None).await;
        let second = node.knocked(&peer, 2, None).await;
        let accept = reply(&peer, &first, me, now_secs());

        let (outcome, completion) = node.receive_accept(peer.agent_id(), &accept).await;
        assert_eq!(
            outcome.expect("connected"),
            ConnectAcceptOutcome::Connected(peer.agent_id())
        );
        assert_eq!(completion, Some(DmTypedPayloadCompletion::Inserted));
        let contact = node.contact(&peer).await.expect("contact");
        assert_eq!(contact.trust_level, TrustLevel::Known);
        assert!(contact.machines.is_empty(), "a received card is not pinned");
        assert_eq!(node.allowed_owner(&peer).await, Some(None));
        let discovered = node.agent.identity_discovery_cache();
        assert!(!discovered.read().await.contains_key(&peer.agent_id()));

        let mut contacts = node.agent.contacts().write().await;
        contacts.remove(&peer.agent_id());
        drop(contacts);
        for repeat in [accept, reply(&peer, &second, me, now_secs())] {
            let (outcome, completion) = node.receive_accept(peer.agent_id(), &repeat).await;
            assert_eq!(outcome.expect("repeat"), ConnectAcceptOutcome::AlreadyUsed);
            assert_eq!(completion, Some(DmTypedPayloadCompletion::Duplicate));
        }
        assert!(
            node.contact(&peer).await.is_none(),
            "access is not restored"
        );
    }

    #[tokio::test]
    async fn accepts_that_do_not_answer_a_live_knock_are_refused_without_an_ack() {
        let node = Node::new().await;
        let me = node.agent.agent_id();
        let (peer, stranger) = (keypair(), keypair());
        let knock = node.knocked(&peer, 1, None).await;
        let now = now_secs();

        let valid = reply(&peer, &knock, me, now);
        let mut expired = valid.clone();
        expired.created_at = now - 20;
        expired.expires_at = now - 10;
        let mut other_knock = knock.clone();
        other_knock.request_id = [9; 32];
        let cases = [
            (stranger.agent_id(), valid.clone()),
            (stranger.agent_id(), reply(&stranger, &knock, me, now)),
            (peer.agent_id(), reply(&peer, &other_knock, me, now)),
            (peer.agent_id(), expired),
        ];
        for (index, (sender, accept)) in cases.into_iter().enumerate() {
            let (outcome, completion) = node.receive_accept(sender, &accept).await;
            assert!(outcome.is_err(), "case {index}");
            assert_eq!(completion, None, "case {index}");
        }
        assert!(node.contact(&peer).await.is_none());
        assert!(node.contact(&stranger).await.is_none());

        // None of them used the knock up.
        let (outcome, _) = node.receive_accept(peer.agent_id(), &valid).await;
        assert!(matches!(outcome, Ok(ConnectAcceptOutcome::Connected(_))));
    }

    #[tokio::test]
    async fn accept_after_a_block_or_purge_restores_nothing() {
        let node = Node::new().await;
        let me = node.agent.agent_id();
        let peer = keypair();
        let knock = node.knocked(&peer, 1, None).await;
        let accept = reply(&peer, &knock, me, now_secs());
        node.set_trust(&peer, TrustLevel::Blocked).await;
        let (outcome, _) = node.receive_accept(peer.agent_id(), &accept).await;
        assert!(matches!(outcome, Err(ConnectError::Blocked)));

        node.agent
            .purge_connect_requests(peer.agent_id())
            .await
            .expect("purge");
        node.set_trust(&peer, TrustLevel::Unknown).await;
        let (outcome, _) = node.receive_accept(peer.agent_id(), &accept).await;
        assert!(matches!(
            outcome,
            Err(ConnectError::Outbound(OutboundError::NoMatch))
        ));
        assert_eq!(node.allowed_owner(&peer).await, None);
    }

    #[tokio::test]
    async fn accept_keeps_trust_newer_card_data_and_the_named_owner() {
        let node = Node::new().await;
        let peer = keypair();
        let owner = UserId([5; 32]);
        let newer = DmCapabilities::v1_gossip_ready(vec![9; 1184]);
        {
            let mut contacts = node.agent.contacts().write().await;
            contacts.set_card_time(&peer.agent_id(), now_secs() + 60);
            contacts.add(Contact {
                agent_id: peer.agent_id(),
                trust_level: TrustLevel::Trusted,
                label: Some("Newer name".to_string()),
                added_at: 1,
                last_seen: None,
                identity_type: IdentityType::Trusted,
                machines: Vec::new(),
                dm_capabilities: Some(newer.clone()),
            });
        }
        let knock = node.knocked(&peer, 1, Some(owner)).await;
        let accept = reply(&peer, &knock, node.agent.agent_id(), now_secs());
        let (outcome, _) = node.receive_accept(peer.agent_id(), &accept).await;
        outcome.expect("connected");
        let contact = node.contact(&peer).await.expect("contact");
        assert_eq!(contact.trust_level, TrustLevel::Trusted);
        assert_eq!(contact.label.as_deref(), Some("Newer name"));
        assert_eq!(contact.dm_capabilities, Some(newer));
        assert_eq!(node.allowed_owner(&peer).await, Some(Some(owner)));
    }

    #[tokio::test]
    async fn knock_is_refused_for_a_peer_that_does_not_advertise_bit_31() {
        let node = Node::new().await;
        let peer = keypair();
        let to = peer.agent_id();
        let link = make_card_link(node.agent.identity().agent_keypair(), now_secs(), true);
        let send = || {
            node.agent
                .send_connect_request(to, None, link.clone(), None)
        };
        assert!(matches!(
            send().await,
            Err(ConnectError::UnsupportedByPeer(
                DmError::RecipientCapabilityUnavailable {
                    capability: "connect_request_v1"
                }
            ))
        ));

        let mut v068 = DmCapabilities::v2_durable_gossip_ready(vec![42; 1184]);
        v068.application_registry = CapabilityRegistry {
            version: 1,
            bits: (1 << 30) - 1,
        };
        let capabilities = node.agent.capability_store();
        let now_ms = crate::dm::now_unix_ms();
        assert!(capabilities.insert(to, MachineId([7; 32]), v068, now_ms));
        assert!(matches!(
            send().await,
            Err(ConnectError::UnsupportedByPeer(
                DmError::RecipientUpgradeRequired {
                    capability: "connect_request_v1"
                }
            ))
        ));
        assert!(node.queue(|q| q.outbound(now_secs()).is_empty()).await);
    }

    #[test]
    fn knocks_ask_for_no_acknowledgement_and_use_gossip_only() {
        let config = knock_send_config();
        assert!(!config.require_gossip_ack && !config.require_durable_app_ack);
        assert!(config.require_gossip && !config.prefer_raw_quic_if_connected);
        assert!(!config.dial_for_raw_quic);
        assert_eq!(config.raw_quic_receive_ack_timeout, None);
        assert_eq!(config.max_retries, 0);
    }

    #[test]
    fn owed_reply_backs_off_to_six_hours() {
        let mut owed = OwedReply {
            to_agent_id: AgentId([1; 32]),
            request_id: [1; 32],
            knock_digest: [1; 32],
            accepted_at: 100,
            expires_at: 1_000_000,
            attempts: 0,
            last_attempt_at: None,
        };
        assert_eq!(owed.due_at(), 100);
        owed.last_attempt_at = Some(1_000);
        for (attempts, wait) in [
            (1, 60),
            (2, 120),
            (5, 960),
            (12, 21_600),
            (u32::MAX, 21_600),
        ] {
            owed.attempts = attempts;
            assert_eq!(owed.due_at(), 1_000 + wait, "{attempts} attempts");
        }
    }

    #[tokio::test]
    async fn owed_reply_waits_without_purging_while_revocation_resync_is_required() {
        let node = Node::new().await;
        let peer = keypair();
        let knock = node.knock(&peer, 9);
        assert_eq!(
            node.receive(peer.agent_id(), &knock).await,
            KnockOutcome::Queue(QueueOutcome::Queued)
        );
        node.agent
            .accept_connect_request(peer.agent_id(), knock.request_id)
            .await
            .expect("accept");
        node.agent
            .revocation_set
            .write()
            .await
            .hold_carrier_until_reconciled(1);

        let card_link = make_card_link(node.agent.identity().agent_keypair(), now_secs(), true);
        let settled = node
            .agent
            .send_owed_connect_replies(&card_link)
            .await
            .expect("resync waits without failing");
        assert_eq!(settled, 0);
        let remaining_attempts: Vec<u32> = node
            .queue(|q| {
                q.owed_replies(now_secs())
                    .into_iter()
                    .map(|r| r.attempts)
                    .collect()
            })
            .await;
        assert_eq!(
            remaining_attempts,
            vec![0],
            "transient revocation resync must defer the reply without purging or attempting it"
        );
    }

    #[tokio::test]
    async fn blocked_human_knock_is_silently_dropped_without_queuing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let owner = UserKeypair::generate().expect("local owner");
        let (owner_pk, owner_sk) = owner.to_bytes();
        let owner_copy = UserKeypair::from_bytes(&owner_pk, &owner_sk).expect("owner copy");
        let agent = Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(keypair())
            .with_agent_cert_path(dir.path().join("agent.cert"))
            .with_user_key(owner_copy)
            .with_peer_cache_disabled()
            .with_contact_store_path(dir.path().join("contacts.json"))
            .build()
            .await
            .expect("agent");
        agent.set_connect_requests(Arc::new(ConnectRequests::new(ConnectRequestQueue::new(
            true,
        ))));
        let devices = Arc::new(
            crate::owner_sync::OwnerSyncStore::load(&dir.path().join("sync"))
                .await
                .expect("owner sync store"),
        );
        agent.install_owner_device_store(Arc::clone(&devices));
        let node = Node { agent, _dir: dir };

        let blocked_human = UserKeypair::generate().expect("blocked human");
        devices
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Blocked {
                    user_id: blocked_human.user_id().0,
                    label: Some("Spam".into()),
                    blocked_at_ms: 0,
                },
                &owner,
                node.agent.machine_id(),
            )
            .await
            .expect("mint block");

        let peer = keypair();
        let cert = AgentCertificate::issue(&blocked_human, &peer).expect("cert");
        node.show_certificate(&peer, cert).await;

        let knock = make_req(
            &peer,
            node.agent.agent_id(),
            None,
            Some("please connect"),
            1,
            now_secs(),
        );
        let (tx, mut rx) = oneshot::channel();
        let mut delivery = typed(peer.agent_id(), knock.to_dm_payload().expect("payload"));
        delivery.completion = Some(tx);
        let outcome = node
            .agent
            .handle_connect_request_delivery(delivery)
            .await
            .expect("handled");
        assert_eq!(outcome, KnockOutcome::Queue(QueueOutcome::DroppedBlocked));
        assert_eq!(node.pending_count().await, 0);
        assert!(
            matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Closed)),
            "blocked human knock must not send an ACK or completion"
        );

        // Removing the human block lets a subsequent knock queue normally.
        devices
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Removed {
                    user_id: blocked_human.user_id().0,
                    deleted_at_ms: 0,
                },
                &owner,
                node.agent.machine_id(),
            )
            .await
            .expect("mint removed");
        let knock2 = make_req(
            &peer,
            node.agent.agent_id(),
            None,
            Some("after unblock"),
            2,
            now_secs(),
        );
        assert_eq!(
            node.receive(peer.agent_id(), &knock2).await,
            KnockOutcome::Queue(QueueOutcome::Queued)
        );
        assert_eq!(node.pending_count().await, 1);
    }

    #[tokio::test]
    async fn blocked_ancestor_successor_knock_is_silently_dropped_without_queuing() {
        use x0x_identity::user_key_link::{NextKeyCommitment, UserKeyLink};

        let dir = tempfile::tempdir().expect("tempdir");
        let owner = UserKeypair::generate().expect("local owner");
        let (owner_pk, owner_sk) = owner.to_bytes();
        let owner_copy = UserKeypair::from_bytes(&owner_pk, &owner_sk).expect("owner copy");
        let agent = Agent::builder()
            .with_identity_dir(dir.path())
            .with_machine_key(dir.path().join("machine.key"))
            .with_agent_key(keypair())
            .with_agent_cert_path(dir.path().join("agent.cert"))
            .with_user_key(owner_copy)
            .with_peer_cache_disabled()
            .with_contact_store_path(dir.path().join("contacts.json"))
            .build()
            .await
            .expect("agent");
        agent.set_connect_requests(Arc::new(ConnectRequests::new(ConnectRequestQueue::new(
            true,
        ))));
        let devices = Arc::new(
            crate::owner_sync::OwnerSyncStore::load(&dir.path().join("sync"))
                .await
                .expect("owner sync store"),
        );
        agent.install_owner_device_store(Arc::clone(&devices));

        let blocked_ancestor = UserKeypair::generate().expect("blocked ancestor");
        let successor = UserKeypair::generate().expect("successor");
        let succession_path = dir.path().join(crate::succession::USER_SUCCESSION_FILE);
        let mut succession_store = crate::succession::SuccessionStore::new();
        let commitment =
            NextKeyCommitment::issue(&blocked_ancestor, successor.public_key().as_bytes(), 1, 100)
                .expect("commitment");
        assert!(succession_store
            .record_commitment(&succession_path, commitment)
            .expect("commit"));
        let link = UserKeyLink::issue(&blocked_ancestor, &successor, 2, 200).expect("link");
        assert!(succession_store
            .record_link(&succession_path, link, 1_000)
            .expect("link"));
        agent.install_succession_store(Arc::new(std::sync::RwLock::new(succession_store)));

        let node = Node { agent, _dir: dir };

        devices
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Blocked {
                    user_id: blocked_ancestor.user_id().0,
                    label: Some("Spam".into()),
                    blocked_at_ms: 0,
                },
                &owner,
                node.agent.machine_id(),
            )
            .await
            .expect("mint block");
        // Even an explicit Allowed on the successor cannot launder the ancestor's block.
        devices
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Allowed {
                    user_id: successor.user_id().0,
                    label: Some("Rotated".into()),
                    allowed_at_ms: 0,
                },
                &owner,
                node.agent.machine_id(),
            )
            .await
            .expect("mint allow on successor");

        let peer = keypair();
        let cert = AgentCertificate::issue(&successor, &peer).expect("cert");
        node.show_certificate(&peer, cert).await;

        let knock = make_req(
            &peer,
            node.agent.agent_id(),
            None,
            Some("knock from rotated key"),
            1,
            now_secs(),
        );
        let (tx, mut rx) = oneshot::channel();
        let mut delivery = typed(peer.agent_id(), knock.to_dm_payload().expect("payload"));
        delivery.completion = Some(tx);
        let outcome = node
            .agent
            .handle_connect_request_delivery(delivery)
            .await
            .expect("handled");
        assert_eq!(outcome, KnockOutcome::Queue(QueueOutcome::DroppedBlocked));
        assert_eq!(node.pending_count().await, 0);
        assert!(
            matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Closed)),
            "blocked ancestor's successor knock must not send an ACK or completion"
        );

        // Removing the ancestor block lets a subsequent knock queue normally.
        devices
            .mint_user_trust(
                &crate::user_trust::UserTrustState::Removed {
                    user_id: blocked_ancestor.user_id().0,
                    deleted_at_ms: 0,
                },
                &owner,
                node.agent.machine_id(),
            )
            .await
            .expect("mint removed");
        let knock2 = make_req(
            &peer,
            node.agent.agent_id(),
            None,
            Some("after unblock"),
            2,
            now_secs(),
        );
        assert_eq!(
            node.receive(peer.agent_id(), &knock2).await,
            KnockOutcome::Queue(QueueOutcome::Queued)
        );
        assert_eq!(node.pending_count().await, 1);
    }
}
