//! Daemon wiring for private per-peer certificate disclosure (#2477 Slice 2).

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use x0x_identity::cert_disclosure::CERT_DISCLOSURE_V1_PREFIX;

use crate as x0x;
use x0x::disclosure::{
    AuthorizedDisclosure, DisclosurePolicyAction, DisclosureStore, InboundDisclosureOutcome,
    ReservedDisclosure,
};
use x0x::dm_inbox::DmTypedPayload;
use x0x::identity::{AgentId, UserId};

use super::state::AppState;

/// Outcome of an outbound [`try_send_authorized_disclosure`] attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutboundDisclosureAttempt {
    Sent,
    SkippedSelf,
    SkippedBlocked,
    SkippedRevoked,
    SkippedCapability,
    SkippedUnauthorizedOrInFlight,
    Cancelled,
    Failed,
}

fn disclosure_send_config() -> x0x::dm::DmSendConfig {
    x0x::dm::DmSendConfig {
        require_gossip: true,
        require_gossip_ack: true,
        require_durable_app_ack: true,
        prefer_raw_quic_if_connected: false,
        dial_for_raw_quic: false,
        raw_quic_receive_ack_timeout: None,
        ..x0x::dm::DmSendConfig::default()
    }
}

/// Spawn the background listener that consumes inbound
/// `CERT_DISCLOSURE_V1_PREFIX` typed DMs until daemon shutdown.
pub(super) fn spawn(
    state: &Arc<AppState>,
    rx: mpsc::Receiver<DmTypedPayload>,
) -> (&'static str, JoinHandle<()>) {
    (
        "cert_disclosure_listener",
        tokio::spawn(run_inbound(Arc::clone(state), rx)),
    )
}

async fn run_inbound(state: Arc<AppState>, mut rx: mpsc::Receiver<DmTypedPayload>) {
    loop {
        let typed = tokio::select! {
            biased;
            () = state.shutdown_started.cancelled() => break,
            typed = rx.recv() => typed,
        };
        let Some(typed) = typed else { break };
        let _ = handle_typed_disclosure(&state, typed).await;
    }
}

/// Process one inbound `CERT_DISCLOSURE_V1_PREFIX` typed DM through
/// [`AppState::disclosure_runtime`]. Fail-closed: never discloses without an
/// explicit `Allow` policy; queues a prompt on first contact under
/// `DisclosureDefault::Ask`.
pub(super) async fn handle_typed_disclosure(
    state: &Arc<AppState>,
    typed: DmTypedPayload,
) -> InboundDisclosureOutcome {
    let sender = typed.sender;
    let machine_id = typed.machine_id;
    let sender_blocked = {
        let contacts = state.agent.contact_store();
        let guard = contacts.read().await;
        guard.is_blocked(&sender)
    };
    let sender_revoked = {
        let rev_arc = state.agent.revocation_set();
        let rev = rev_arc.read().await;
        rev.revocation_resync_required()
            || rev.is_agent_revoked(&sender)
            || rev.is_machine_revoked(&machine_id)
            || rev.is_binding_revoked(&sender, &machine_id)
    };

    let outcome = state.disclosure_runtime.handle_inbound_payload(
        state.agent.agent_id(),
        typed,
        sender_blocked,
        sender_revoked,
        DisclosureStore::now_ms(),
    );

    match &outcome {
        InboundDisclosureOutcome::Accepted {
            disclosure,
            inserted,
            policy_action,
        } => {
            tracing::debug!(
                sender = %hex::encode(disclosure.sender),
                user_id = %hex::encode(disclosure.user_id),
                inserted,
                ?policy_action,
                "inbound certificate disclosure accepted"
            );
            if *policy_action == DisclosurePolicyAction::Allow {
                let send_state = Arc::clone(state);
                let peer = AgentId(disclosure.sender);
                let peer_user = Some(UserId(disclosure.user_id));
                tokio::spawn(async move {
                    let attempt =
                        try_send_authorized_disclosure(&send_state, peer, peer_user).await;
                    tracing::debug!(
                        peer = %hex::encode(peer.0),
                        ?attempt,
                        "reciprocal certificate disclosure finished"
                    );
                });
            }
        }
        InboundDisclosureOutcome::Rejected(reason) => {
            tracing::debug!(
                sender = %hex::encode(sender.0),
                reason = reason.as_str(),
                "inbound certificate disclosure rejected"
            );
        }
    }

    outcome
}

/// Send our signed `CertDisclosureV1` to `peer` over durable gossip DM only
/// when:
/// 1. `peer` is not self, not blocked, and neither `peer` nor its capability
///    binding is revoked (nor is revocation resync required);
/// 2. `peer` advertises capability bit 29 (`CERT_DISCLOSURE_V1`), preserving
///    backward compatibility with older peers;
/// 3. an explicit `Allow` policy matches in `disclosure_store`;
/// 4. a local user certificate is bound and an in-flight reservation for
///    `(peer, cert_digest)` is acquired (promoted only on `Ok(_)`).
pub(super) async fn try_send_authorized_disclosure(
    state: &Arc<AppState>,
    peer: AgentId,
    peer_user: Option<UserId>,
) -> OutboundDisclosureAttempt {
    if peer == state.agent.agent_id() {
        return OutboundDisclosureAttempt::SkippedSelf;
    }

    let peer_blocked = {
        let contacts = state.agent.contact_store();
        let guard = contacts.read().await;
        guard.is_blocked(&peer)
    };
    if peer_blocked {
        tracing::debug!(
            peer = %hex::encode(peer.0),
            "skipping outbound certificate disclosure: recipient is blocked"
        );
        return OutboundDisclosureAttempt::SkippedBlocked;
    }

    let bound_machine = state
        .agent
        .capability_store()
        .lookup_binding(&peer)
        .map(|binding| binding.machine_id);
    let peer_revoked = {
        let rev_arc = state.agent.revocation_set();
        let rev = rev_arc.read().await;
        rev.revocation_resync_required()
            || rev.is_agent_revoked(&peer)
            || bound_machine
                .is_some_and(|m| rev.is_machine_revoked(&m) || rev.is_binding_revoked(&peer, &m))
    };
    if peer_revoked {
        tracing::debug!(
            peer = %hex::encode(peer.0),
            "skipping outbound certificate disclosure: recipient or binding is revoked"
        );
        return OutboundDisclosureAttempt::SkippedRevoked;
    }

    if let Err(err) = state
        .agent
        .capability_store()
        .require_payload_capability(&peer, CERT_DISCLOSURE_V1_PREFIX)
    {
        tracing::debug!(
            peer = %hex::encode(peer.0),
            %err,
            "skipping outbound certificate disclosure: recipient lacks capability bit 29"
        );
        return OutboundDisclosureAttempt::SkippedCapability;
    }

    let ReservedDisclosure {
        disclosure: AuthorizedDisclosure { payload, .. },
        guard,
    } = match state
        .disclosure_runtime
        .reserve_and_build_authorized_disclosure(
            state.agent.identity(),
            &peer,
            peer_user.as_ref(),
            DisclosureStore::now_ms(),
        ) {
        Ok(Some(reserved)) => reserved,
        Ok(None) => return OutboundDisclosureAttempt::SkippedUnauthorizedOrInFlight,
        Err(err) => {
            tracing::warn!(
                peer = %hex::encode(peer.0),
                %err,
                "failed to build outbound certificate disclosure"
            );
            return OutboundDisclosureAttempt::Failed;
        }
    };

    tokio::select! {
        biased;
        () = state.shutdown_started.cancelled() => {
            drop(guard);
            OutboundDisclosureAttempt::Cancelled
        }
        res = state.agent.send_direct_with_config(
            &peer,
            payload,
            disclosure_send_config(),
        ) => {
            match res {
                Ok(_) => {
                    guard.commit();
                    tracing::debug!(
                        peer = %hex::encode(peer.0),
                        "outbound certificate disclosure sent"
                    );
                    OutboundDisclosureAttempt::Sent
                }
                Err(err) => {
                    drop(guard);
                    tracing::debug!(
                        peer = %hex::encode(peer.0),
                        %err,
                        "outbound certificate disclosure not sent"
                    );
                    OutboundDisclosureAttempt::Failed
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::routes::named_groups::tests::secure_endpoint_test_state_at;
    use tokio::sync::oneshot;
    use x0x::disclosure::{
        DisclosureDecision, DisclosurePromptStatus, DisclosureTarget, InboundDisclosureReject,
    };
    use x0x::dm_inbox::DmTypedPayloadCompletion;
    use x0x::identity::{AgentCertificate, AgentKeypair, MachineId, UserKeypair};
    use x0x::trust::TrustDecision;
    use x0x_identity::cert_disclosure::sign_disclosure;

    async fn test_state(dir: &std::path::Path) -> Arc<AppState> {
        let user = UserKeypair::generate().expect("user");
        let agent_kp = AgentKeypair::generate().expect("agent");
        let agent = Arc::new(
            x0x::Agent::builder()
                .with_identity_dir(dir)
                .with_machine_key(dir.join("machine.key"))
                .with_agent_key(agent_kp)
                .with_user_key(user)
                .with_agent_cert_path(dir.join("agent.cert"))
                .with_peer_cache_disabled()
                .with_contact_store_path(dir.join("contacts.json"))
                .build()
                .await
                .expect("agent"),
        );
        secure_endpoint_test_state_at(dir, agent)
            .await
            .expect("state")
    }

    fn signed_peer_disclosure(
        audience: AgentId,
        now_ms: u64,
    ) -> (AgentKeypair, UserKeypair, Vec<u8>) {
        let user = UserKeypair::generate().expect("peer user");
        let agent = AgentKeypair::generate().expect("peer agent");
        let cert = AgentCertificate::issue(&user, &agent)
            .expect("peer cert")
            .to_storage_bytes()
            .expect("cert bytes");
        let payload = sign_disclosure(&agent, user.user_id().0, cert, audience.0, now_ms)
            .expect("sign disclosure");
        (agent, user, payload)
    }

    fn insert_bit29_advert(state: &AppState, peer: AgentId, machine: MachineId, now_ms: u64) {
        let mut caps = x0x::dm::DmCapabilities::v2_durable_gossip_ready(vec![7; 1184]);
        caps.application_registry =
            x0x::dm::CapabilityRegistry::advertised([CERT_DISCLOSURE_V1_PREFIX]);
        state
            .agent
            .capability_store()
            .insert(peer, machine, caps, now_ms);
    }

    #[test]
    fn disclosure_send_config_is_gossip_only_durable() {
        let cfg = disclosure_send_config();
        assert!(cfg.require_gossip);
        assert!(cfg.require_gossip_ack);
        assert!(cfg.require_durable_app_ack);
        assert!(!cfg.prefer_raw_quic_if_connected);
        assert!(!cfg.dial_for_raw_quic);
        assert!(cfg.raw_quic_receive_ack_timeout.is_none());
    }

    #[tokio::test]
    async fn handle_typed_disclosure_queues_prompt_on_first_contact_and_completes_durable_ack() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = test_state(dir.path()).await;
        let now = DisclosureStore::now_ms();
        let (peer_agent, peer_user, payload) = signed_peer_disclosure(state.agent.agent_id(), now);

        let (done_tx, done_rx) = oneshot::channel();
        let typed = DmTypedPayload {
            sender: peer_agent.agent_id(),
            machine_id: MachineId([0x41; 32]),
            payload,
            verified: true,
            trust_decision: Some(TrustDecision::Unknown),
            received_at_unix_ms: now,
            request_id: [0x11; 16],
            completion: Some(done_tx),
        };

        let outcome = handle_typed_disclosure(&state, typed).await;
        assert!(matches!(
            outcome,
            InboundDisclosureOutcome::Accepted {
                inserted: true,
                policy_action: DisclosurePolicyAction::PromptQueued { .. },
                ..
            }
        ));
        assert_eq!(
            done_rx.await.expect("completion"),
            Ok(DmTypedPayloadCompletion::Inserted)
        );
        let stored = state
            .disclosure_runtime
            .verified_disclosure_for(&peer_agent.agent_id())
            .expect("peer cert stored");
        assert_eq!(stored.user_id, peer_user.user_id().0);

        let prompts = state
            .disclosure_store
            .list_prompts(false, None, 64, now)
            .expect("prompts");
        assert_eq!(prompts.len(), 1);
        assert_eq!(prompts[0].status, DisclosurePromptStatus::Pending);
        assert_eq!(
            prompts[0].peer_user_id.as_deref(),
            Some(hex::encode(peer_user.user_id().0).as_str())
        );

        // Fail-closed: no outbound disclosure was sent or authorized.
        assert!(state
            .disclosure_runtime
            .build_authorized_disclosure(
                state.agent.identity(),
                &peer_agent.agent_id(),
                Some(&peer_user.user_id()),
                now,
            )
            .expect("build")
            .is_none());
    }

    #[tokio::test]
    async fn handle_typed_disclosure_rejects_blocked_and_revoked_senders_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = test_state(dir.path()).await;
        let now = DisclosureStore::now_ms();
        let (peer_agent, peer_user, payload) = signed_peer_disclosure(state.agent.agent_id(), now);

        // Block peer in contact store -> rejected before verification/prompting.
        {
            let contacts = state.agent.contact_store();
            let mut guard = contacts.write().await;
            guard.set_trust(&peer_agent.agent_id(), x0x::contacts::TrustLevel::Blocked);
        }
        let (done_tx, done_rx) = oneshot::channel();
        let outcome = handle_typed_disclosure(
            &state,
            DmTypedPayload {
                sender: peer_agent.agent_id(),
                machine_id: MachineId([0x42; 32]),
                payload,
                verified: true,
                trust_decision: Some(TrustDecision::Unknown),
                received_at_unix_ms: now,
                request_id: [0x12; 16],
                completion: Some(done_tx),
            },
        )
        .await;
        assert_eq!(
            outcome,
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::Blocked)
        );
        assert!(done_rx.await.expect("completion").is_err());
        assert!(state
            .disclosure_runtime
            .verified_disclosure_for(&peer_agent.agent_id())
            .is_none());
        assert!(state
            .disclosure_store
            .list_prompts(true, None, 64, now)
            .expect("prompts")
            .is_empty());

        // Revoked peer -> rejected fail-closed.
        let (rev_agent, _rev_user, rev_payload) =
            signed_peer_disclosure(state.agent.agent_id(), now);
        {
            let record = x0x::revocation::RevocationRecord::sign(
                x0x::revocation::RevokedSubject::Agent(rev_agent.agent_id()),
                rev_agent.public_key(),
                rev_agent.secret_key(),
                now / 1_000,
                None,
            )
            .expect("sign revocation");
            let rev_arc = state.agent.revocation_set();
            let mut rev = rev_arc.write().await;
            rev.verify_and_insert(record, None)
                .expect("insert revocation");
        }
        let (rev_tx, rev_rx) = oneshot::channel();
        let rev_outcome = handle_typed_disclosure(
            &state,
            DmTypedPayload {
                sender: rev_agent.agent_id(),
                machine_id: MachineId([0x43; 32]),
                payload: rev_payload,
                verified: true,
                trust_decision: Some(TrustDecision::Unknown),
                received_at_unix_ms: now,
                request_id: [0x13; 16],
                completion: Some(rev_tx),
            },
        )
        .await;
        assert_eq!(
            rev_outcome,
            InboundDisclosureOutcome::Rejected(InboundDisclosureReject::VerifyFailed(
                x0x_identity::cert_disclosure::DisclosureError::Revoked
            ))
        );
        assert!(rev_rx.await.expect("completion").is_err());

        // Outbound send to an older peer lacking bit 29 is refused before signing/sending.
        state
            .disclosure_store
            .upsert_policy(
                DisclosureTarget::PeerUser(hex::encode(peer_user.user_id().0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow");
        let older_peer = AgentId([0x99; 32]);
        let mut legacy_caps = x0x::dm::DmCapabilities::v2_durable_gossip_ready(vec![7; 1184]);
        legacy_caps.application_registry = x0x::dm::CapabilityRegistry::current();
        state
            .agent
            .capability_store()
            .insert(older_peer, MachineId([0x98; 32]), legacy_caps, now);
        let attempt =
            try_send_authorized_disclosure(&state, older_peer, Some(peer_user.user_id())).await;
        assert_eq!(attempt, OutboundDisclosureAttempt::SkippedCapability);
        let cert_digest = *blake3::hash(
            &state
                .agent
                .agent_certificate()
                .expect("cert")
                .to_storage_bytes()
                .expect("bytes"),
        )
        .as_bytes();
        assert!(!state
            .disclosure_runtime
            .has_already_disclosed_cert(&older_peer, &cert_digest));
    }

    #[tokio::test]
    async fn outbound_disclosure_refuses_self_blocked_and_revoked_even_with_allow_policy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let state = test_state(dir.path()).await;
        let now = DisclosureStore::now_ms();
        let self_id = state.agent.agent_id();

        // 1. Self-loopback with explicit Allow + bit 29 advert -> SkippedSelf.
        state
            .disclosure_store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(self_id.0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow self");
        insert_bit29_advert(&state, self_id, MachineId([0x50; 32]), now);
        assert_eq!(
            try_send_authorized_disclosure(&state, self_id, None).await,
            OutboundDisclosureAttempt::SkippedSelf
        );

        // 2. Blocked peer with explicit Allow + bit 29 advert -> SkippedBlocked.
        let blocked_peer = AgentId([0x51; 32]);
        state
            .disclosure_store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(blocked_peer.0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow blocked");
        insert_bit29_advert(&state, blocked_peer, MachineId([0x52; 32]), now);
        {
            let contacts = state.agent.contact_store();
            let mut guard = contacts.write().await;
            guard.set_trust(&blocked_peer, x0x::contacts::TrustLevel::Blocked);
        }
        assert_eq!(
            try_send_authorized_disclosure(&state, blocked_peer, None).await,
            OutboundDisclosureAttempt::SkippedBlocked
        );

        // 3. Revoked agent with explicit Allow + bit 29 advert -> SkippedRevoked.
        let rev_agent = AgentKeypair::generate().expect("rev agent");
        state
            .disclosure_store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(rev_agent.agent_id().0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow rev agent");
        insert_bit29_advert(&state, rev_agent.agent_id(), MachineId([0x53; 32]), now);
        {
            let record = x0x::revocation::RevocationRecord::sign(
                x0x::revocation::RevokedSubject::Agent(rev_agent.agent_id()),
                rev_agent.public_key(),
                rev_agent.secret_key(),
                now / 1_000,
                None,
            )
            .expect("sign agent revocation");
            let rev_arc = state.agent.revocation_set();
            let mut rev = rev_arc.write().await;
            rev.verify_and_insert(record, None)
                .expect("insert agent revocation");
        }
        assert_eq!(
            try_send_authorized_disclosure(&state, rev_agent.agent_id(), None).await,
            OutboundDisclosureAttempt::SkippedRevoked
        );

        // 4. Peer whose capability-bound machine is revoked -> SkippedRevoked.
        let peer_with_rev_machine = AgentId([0x54; 32]);
        let rev_machine = x0x::identity::MachineKeypair::generate().expect("rev machine");
        state
            .disclosure_store
            .upsert_policy(
                DisclosureTarget::PeerAgent(hex::encode(peer_with_rev_machine.0)),
                DisclosureDecision::Allow,
                now,
            )
            .expect("allow peer with rev machine");
        insert_bit29_advert(&state, peer_with_rev_machine, rev_machine.machine_id(), now);
        {
            let record = x0x::revocation::RevocationRecord::sign(
                x0x::revocation::RevokedSubject::Machine(rev_machine.machine_id()),
                rev_machine.public_key(),
                rev_machine.secret_key(),
                now / 1_000,
                None,
            )
            .expect("sign machine revocation");
            let rev_arc = state.agent.revocation_set();
            let mut rev = rev_arc.write().await;
            rev.verify_and_insert(record, None)
                .expect("insert machine revocation");
        }
        assert_eq!(
            try_send_authorized_disclosure(&state, peer_with_rev_machine, None).await,
            OutboundDisclosureAttempt::SkippedRevoked
        );
    }
}
