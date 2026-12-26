//! #2473: agent-facing pubsub subscriptions deliver messages from trusted
//! publishers only, unless the subscriber opts out with
//! `publishers = "anyone"`.
//!
//! "Agent-facing" means the daemon surfaces an agent or a harness reads:
//! `POST /subscribe` (the SSE `/events` stream and the history rows that
//! subscription records), WebSocket `subscribe` (live frames and history
//! backfill), the CLI `x0x subscribe`, and webhook `topic:` sources.
//! Internal subscriptions made through [`crate::Agent::subscribe`] (release
//! and upgrade topics, group discovery and metadata, public group messages,
//! identity announcements, the DM bus and its shards) are not filtered.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::standing_cache::{Evaluated, StandingCache};
use super::state::AppState;
use crate::contacts::TrustLevel;
use crate::identity::AgentId;
use crate::owner_trust::NonblockingEval;
use crate::trust::TrustDecision;

/// How long a trusted-publisher check waits for a busy evidence store
/// before it fails closed.
pub(super) const EVIDENCE_WAIT: Duration = Duration::from_millis(1500);
/// Poll interval while the evidence store is busy.
pub(super) const EVIDENCE_POLL: Duration = Duration::from_millis(50);

/// Which publishers an agent-facing topic subscription accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PublisherPolicy {
    /// Deliver only messages from trusted publishers (the default):
    /// the local agent itself, `Trusted` contacts, agents of the same
    /// owner, and holders of an active share grant.
    #[default]
    TrustedOnly,
    /// Deliver messages from any verified publisher that is not blocked
    /// or revoked (the behaviour before #2473).
    Anyone,
}

impl PublisherPolicy {
    /// Parse a CLI or query value. Accepts `trusted-only`, `trusted_only`
    /// and `anyone`.
    ///
    /// Test-only: production parsing goes through serde (REST/WS) or the
    /// CLI's own check, which must not reach into the server module.
    #[cfg(test)]
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "trusted-only" | "trusted_only" => Some(Self::TrustedOnly),
            "anyone" => Some(Self::Anyone),
            _ => None,
        }
    }

    /// Wire name of this policy.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::TrustedOnly => "trusted_only",
            Self::Anyone => "anyone",
        }
    }
}

/// Whether a live gossip message may be delivered to a subscription with
/// `policy`.
pub(super) async fn live_publisher_allowed(
    state: &AppState,
    policy: PublisherPolicy,
    msg: &crate::gossip::PubSubMessage,
) -> bool {
    if policy == PublisherPolicy::Anyone {
        return true;
    }
    let Some(sender) = msg.sender.as_ref().filter(|_| msg.verified) else {
        tracing::debug!(
            topic = %msg.topic,
            "dropping unverified pubsub message for a trusted-only subscription"
        );
        return false;
    };
    publisher_is_trusted(state, sender).await
}

/// Whether a stored topic-history row authored by `author_hex` may be
/// replayed to a subscription with `policy`.
///
/// A row without an author has no publisher to trust, so a trusted-only
/// subscription does not replay it.
pub(super) async fn stored_publisher_allowed(
    state: &AppState,
    policy: PublisherPolicy,
    author_hex: Option<&str>,
) -> bool {
    if policy == PublisherPolicy::Anyone {
        return true;
    }
    let Some(author) = author_hex.and_then(|hex| super::parse_agent_id_hex(hex).ok()) else {
        return false;
    };
    publisher_is_trusted(state, &author).await
}

/// [`stored_publisher_allowed`] for rows replayed as one page: a publisher's
/// answer is reused through `cache`. Live frames must not use this, so that a
/// revocation takes effect on the next frame.
pub(super) async fn page_publisher_allowed(
    state: &AppState,
    policy: PublisherPolicy,
    author_hex: Option<&str>,
    cache: &mut StandingCache,
) -> bool {
    if policy == PublisherPolicy::Anyone {
        return true;
    }
    let Some(author) = author_hex.and_then(|hex| super::parse_agent_id_hex(hex).ok()) else {
        return false;
    };
    cache.publisher_is_trusted(state, &author).await
}

/// The shared trusted-publisher check for REST/SSE, WebSocket and webhook
/// topic forwarders.
///
/// Accepts, in order:
/// 1. the local agent itself;
/// 2. a `Trusted` contact, unless it is pinned and no authority store names
///    a pinned machine for it, or the machine an authority store names is
///    revoked, has a revoked binding to it, or is not one of its pinned
///    machines;
/// 3. the sender judged on the DM allow ladder
///    ([`crate::Agent::dm_allow_decision_nonblocking`]) for the machine an
///    authority store names for it
///    ([`crate::owner_trust::OwnerTrust::try_authority_machine`]): a pinned
///    contact, an agent of the same owner, or an active share-grant holder.
///
/// A local DM-allow record does not make a trusted publisher: it covers direct
/// messages only (#2877).
///
/// Everything else is refused (fail closed), including a sender whose
/// machine no authority store names and an evidence store that stays busy.
/// Revoked and `Blocked` senders are already refused by gossip delivery;
/// they are refused here again so stored rows get the same answer.
///
/// #2472 (per-human allow) is still open. When it lands, its decision
/// belongs in step 3, beside the DM allow ladder.
pub(super) async fn publisher_is_trusted(state: &AppState, sender: &AgentId) -> bool {
    evaluate_publisher_trust(state, sender).await.into_inner()
}

/// [`publisher_is_trusted`], telling a refusal caused by busy evidence or a
/// pending revocation resync ([`Evaluated::Transient`]) from a definitive one.
pub(super) async fn evaluate_publisher_trust(
    state: &AppState,
    sender: &AgentId,
) -> Evaluated<bool> {
    if *sender == state.agent.agent_id() {
        return Evaluated::Definitive(true);
    }
    {
        let revoked = state.agent.revocation_set();
        let revoked = revoked.read().await;
        if revoked.revocation_resync_required() {
            return Evaluated::Transient(false);
        }
        if revoked.is_agent_revoked(sender) {
            return Evaluated::Definitive(false);
        }
    }
    let trusted_contact = {
        let contacts = state.contacts.read().await;
        if contacts.is_revoked(sender) {
            return Evaluated::Definitive(false);
        }
        match contacts.trust_level(sender) {
            TrustLevel::Blocked => return Evaluated::Definitive(false),
            TrustLevel::Trusted => true,
            TrustLevel::Known | TrustLevel::Unknown => false,
        }
    };

    let owner_trust = state.agent.owner_trust();
    let deadline = tokio::time::Instant::now() + EVIDENCE_WAIT;
    loop {
        let machine = match owner_trust.try_authority_machine(sender).await {
            NonblockingEval::Done(machine) => Some(machine),
            NonblockingEval::Busy => None,
        };
        if let Some(machine) = machine {
            if trusted_contact {
                // A Trusted contact is accepted by #2473 even when no
                // authority store names its machine, unless the contact is
                // pinned. When a machine is known, it must not be revoked,
                // its binding to the sender must not be revoked, and a
                // pinned contact must be speaking from a pinned machine
                // (src/trust.rs rules 2-3).
                let Some(machine) = machine else {
                    return Evaluated::Definitive(!contact_is_pinned(state, sender).await);
                };
                {
                    let revoked = state.agent.revocation_set();
                    let revoked = revoked.read().await;
                    if revoked.is_machine_revoked(&machine)
                        || revoked.is_binding_revoked(sender, &machine)
                    {
                        return Evaluated::Definitive(false);
                    }
                }
                return Evaluated::Definitive(pinned_machine_ok(state, sender, &machine).await);
            }
            // No authority store names a machine for this sender, and it is
            // not a Trusted contact: refuse.
            let Some(machine) = machine else {
                return Evaluated::Definitive(false);
            };
            let admission = state
                .agent
                .dm_allow_decision_nonblocking(sender, &machine)
                .await;
            if !admission.evidence_busy {
                return Evaluated::Definitive(admission.beyond_dm() == TrustDecision::Accept);
            }
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            tracing::debug!(
                sender = %hex::encode(sender.as_bytes()),
                "trusted-publisher check: evidence store busy past the wait; refusing"
            );
            return Evaluated::Transient(false);
        }
        tokio::time::sleep(EVIDENCE_POLL.min(deadline.saturating_duration_since(now))).await;
    }
}

/// Whether `sender`'s contact is pinned to specific machines
/// (`IdentityType::Pinned`).
async fn contact_is_pinned(state: &AppState, sender: &AgentId) -> bool {
    let contacts = state.contacts.read().await;
    contacts
        .get(sender)
        .is_some_and(|c| c.identity_type == crate::contacts::IdentityType::Pinned)
}

/// Whether a pinned `sender` may speak from `machine`: always true for an
/// unpinned contact, and for a pinned contact only when `machine` is one of
/// its pinned machine records (`src/trust.rs` rules 2-3).
async fn pinned_machine_ok(
    state: &AppState,
    sender: &AgentId,
    machine: &crate::identity::MachineId,
) -> bool {
    let contacts = state.contacts.read().await;
    let Some(contact) = contacts.get(sender) else {
        return true;
    };
    contact.identity_type != crate::contacts::IdentityType::Pinned
        || contact
            .machines
            .iter()
            .any(|rec| rec.machine_id == *machine && rec.pinned)
}

#[cfg(test)]
mod tests {
    //! #2473: the trusted-publisher check and the policy parsing.
    //!
    //! One daemon state with an owner, an owner device set and no network.
    //! A remote publisher exists only as its keys: what it announced is put
    //! into the discovery cache, as in the #2471 owner-policy tests.

    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use bytes::Bytes;

    use super::*;
    use crate::identity::{AgentCertificate, AgentKeypair, MachineKeypair, UserKeypair};
    use crate::server::state::AppState;

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn clone_user(user: &UserKeypair) -> UserKeypair {
        let (public, secret) = user.to_bytes();
        UserKeypair::from_bytes(&public, &secret).unwrap()
    }

    struct Local {
        state: Arc<AppState>,
        _dir: tempfile::TempDir,
        owner: UserKeypair,
        devices: Arc<crate::owner_sync::OwnerSyncStore>,
    }

    struct Remote {
        daemon: AgentKeypair,
        machine_kp: MachineKeypair,
        machine: crate::identity::MachineId,
    }

    impl Remote {
        fn new() -> Self {
            let machine_kp = MachineKeypair::generate().unwrap();
            Self {
                daemon: AgentKeypair::generate().unwrap(),
                machine: machine_kp.machine_id(),
                machine_kp,
            }
        }

        fn id(&self) -> AgentId {
            self.daemon.agent_id()
        }
    }

    impl Local {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let data_dir = dir.path();
            let owner = UserKeypair::generate().unwrap();
            let agent = Arc::new(
                crate::Agent::builder()
                    .with_identity_dir(data_dir)
                    .with_machine_key(data_dir.join("machine.key"))
                    .with_agent_key(AgentKeypair::generate().unwrap())
                    .with_agent_cert_path(data_dir.join("agent.cert"))
                    .with_user_key(clone_user(&owner))
                    .with_peer_cache_disabled()
                    .with_contact_store_path(data_dir.join("contacts.json"))
                    .build()
                    .await
                    .unwrap(),
            );
            let state = crate::server::routes::named_groups::tests::secure_endpoint_test_state_at(
                data_dir, agent,
            )
            .await
            .unwrap();
            let devices = Arc::new(
                crate::owner_sync::OwnerSyncStore::load(&data_dir.join("devices"))
                    .await
                    .unwrap(),
            );
            state.agent.install_owner_device_store(Arc::clone(&devices));
            Self {
                state,
                _dir: dir,
                owner,
                devices,
            }
        }

        async fn announce(&self, remote: &Remote, cert_owner: Option<&UserKeypair>) {
            let cert =
                cert_owner.map(|user| AgentCertificate::issue(user, &remote.daemon).unwrap());
            let user_id = cert_owner.map(UserKeypair::user_id);
            let now = now_secs();
            let mut seen = crate::discovered_agent_fixture(0, now, &[], user_id);
            seen.agent_id = remote.id();
            seen.machine_id = remote.machine;
            seen.agent_public_key = remote.daemon.public_key().as_bytes().to_vec();
            seen.agent_certificate = cert;
            self.state
                .agent
                .identity_discovery_cache()
                .write()
                .await
                .insert(remote.id(), seen);
        }

        async fn bind(&self, remote: &Remote) {
            crate::dm_inbox::record_authenticated_machine_binding(
                &self.state.agent.authenticated_machine_bindings(),
                remote.id(),
                remote.machine,
                now_secs(),
            )
            .await;
        }

        async fn enroll(&self, remote: &Remote) {
            self.devices
                .enroll(
                    crate::owner_sync::OwnerEnrollment::sign(
                        remote.machine,
                        &self.owner,
                        now_secs().saturating_mul(1_000),
                        None,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
        }

        async fn set_trust(&self, remote: &Remote, level: TrustLevel) {
            self.state
                .contacts
                .write()
                .await
                .set_trust(&remote.id(), level);
        }

        async fn trusted(&self, sender: &AgentId) -> bool {
            publisher_is_trusted(&self.state, sender).await
        }

        /// Record `machine` for the remote's contact and pin it.
        async fn pin(&self, remote: &Remote, machine: crate::identity::MachineId) {
            let mut contacts = self.state.contacts.write().await;
            contacts.add_machine(
                &remote.id(),
                crate::contacts::MachineRecord::new(machine, None),
            );
            assert!(contacts.pin_machine(&remote.id(), &machine));
        }

        /// Insert a machine self-revocation for the remote's machine.
        async fn revoke_machine(&self, remote: &Remote) {
            let record = crate::revocation::RevocationRecord::sign(
                crate::revocation::RevokedSubject::Machine(remote.machine),
                remote.machine_kp.public_key(),
                remote.machine_kp.secret_key(),
                now_secs(),
                None,
            )
            .unwrap();
            self.state
                .agent
                .revocation_set()
                .write()
                .await
                .verify_and_insert(record, None)
                .unwrap();
        }

        /// Insert a binding tombstone, issued by `cert_owner`, for the
        /// remote's (agent, machine) pairing. The remote must have been
        /// announced with a certificate from `cert_owner`.
        async fn revoke_binding(&self, remote: &Remote, cert_owner: &UserKeypair) {
            let record = crate::revocation::RevocationRecord::sign(
                crate::revocation::RevokedSubject::AgentMachineBinding(
                    crate::revocation::AgentMachineBinding {
                        agent: remote.id(),
                        machine: remote.machine,
                        move_epoch: 1,
                    },
                ),
                cert_owner.public_key(),
                cert_owner.secret_key(),
                now_secs(),
                None,
            )
            .unwrap();
            let cert = AgentCertificate::issue(cert_owner, &remote.daemon).unwrap();
            self.state
                .agent
                .revocation_set()
                .write()
                .await
                .verify_and_insert(record, Some(&cert))
                .unwrap();
        }
    }

    fn live(sender: Option<AgentId>, verified: bool) -> crate::gossip::PubSubMessage {
        crate::gossip::PubSubMessage {
            topic: "issue2473.unit".to_string(),
            payload: Bytes::from_static(b"hello"),
            sender,
            sender_public_key: None,
            verified,
            trust_level: None,
            raw_envelope: None,
        }
    }

    #[test]
    fn policy_parse_accepts_documented_spellings_only() {
        for value in [
            "trusted-only",
            "trusted_only",
            " Trusted_Only ",
            "TRUSTED-ONLY",
        ] {
            assert_eq!(
                PublisherPolicy::parse(value),
                Some(PublisherPolicy::TrustedOnly),
                "{value}"
            );
        }
        for value in ["anyone", "Anyone "] {
            assert_eq!(
                PublisherPolicy::parse(value),
                Some(PublisherPolicy::Anyone),
                "{value}"
            );
        }
        for value in ["", "all", "trusted", "none"] {
            assert_eq!(PublisherPolicy::parse(value), None, "{value}");
        }
        assert_eq!(PublisherPolicy::default(), PublisherPolicy::TrustedOnly);
        assert_eq!(PublisherPolicy::TrustedOnly.as_str(), "trusted_only");
        assert_eq!(PublisherPolicy::Anyone.as_str(), "anyone");
    }

    #[test]
    fn policy_serde_uses_snake_case_and_rejects_unknown() {
        assert_eq!(
            serde_json::from_str::<PublisherPolicy>("\"anyone\"").unwrap(),
            PublisherPolicy::Anyone
        );
        assert_eq!(
            serde_json::from_str::<PublisherPolicy>("\"trusted_only\"").unwrap(),
            PublisherPolicy::TrustedOnly
        );
        assert!(serde_json::from_str::<PublisherPolicy>("\"everyone\"").is_err());
        let toml: toml::Value = toml::from_str("topic_publishers = \"anyone\"").unwrap();
        assert_eq!(toml["topic_publishers"].as_str(), Some("anyone"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_trusted_contact_same_owner_and_share_grant_are_trusted() {
        let local = Local::new().await;

        // Self.
        assert!(local.trusted(&local.state.agent.agent_id()).await, "self");

        // Trusted contact.
        let contact = Remote::new();
        local.set_trust(&contact, TrustLevel::Trusted).await;
        assert!(local.trusted(&contact.id()).await, "trusted contact");

        // Blocked contact is refused, even with the same-owner certificate.
        let blocked = Remote::new();
        local.announce(&blocked, Some(&local.owner)).await;
        local.bind(&blocked).await;
        local.enroll(&blocked).await;
        assert!(
            local.trusted(&blocked.id()).await,
            "same-owner before block"
        );
        local.set_trust(&blocked, TrustLevel::Blocked).await;
        assert!(!local.trusted(&blocked.id()).await, "blocked wins");

        // Same owner: certified by the owner, bound, machine enrolled.
        let same_owner = Remote::new();
        local.announce(&same_owner, Some(&local.owner)).await;
        local.bind(&same_owner).await;
        local.enroll(&same_owner).await;
        assert!(local.trusted(&same_owner.id()).await, "same-owner agent");

        // ShareGrant with the Dm capability from another user.
        let other_user = UserKeypair::generate().unwrap();
        let holder = Remote::new();
        local.announce(&holder, Some(&other_user)).await;
        local.bind(&holder).await;
        let exec_only = Remote::new();
        local.announce(&exec_only, Some(&other_user)).await;
        local.bind(&exec_only).await;
        assert!(
            !local.trusted(&holder.id()).await,
            "other user before grant"
        );

        let grants = crate::share_grant::ShareGrantStore::in_memory(
            local.state.agent.agent_id(),
            Some(local.owner.user_id()),
        );
        let now = now_secs();
        for (grant_id, grantee, caps) in [
            ([0x41; 32], &holder, vec![crate::share_grant::ShareCap::Dm]),
            (
                [0x42; 32],
                &exec_only,
                vec![crate::share_grant::ShareCap::Exec],
            ),
        ] {
            let grant = crate::share_grant::ShareGrant::sign(
                &local.owner,
                grant_id,
                crate::share_grant::Grantee::Agent(grantee.id()),
                vec![local.state.agent.agent_id()],
                caps,
                now.saturating_sub(10),
                now + 3_600,
            )
            .unwrap();
            grants.accept(grant, now).await.unwrap();
        }
        local
            .state
            .agent
            .owner_trust()
            .install_share_grant_store(Arc::new(grants));
        assert!(local.trusted(&holder.id()).await, "Dm ShareGrant holder");
        assert!(
            !local.trusted(&exec_only.id()).await,
            "an Exec-only grant does not make a publisher trusted"
        );
    }

    /// #2877: a local DM-allow record is not a publisher grant, and does not
    /// take away the trust that a ShareGrant, the owner or a contact gives.
    #[tokio::test]
    async fn local_dm_allow_neither_gives_nor_removes_publisher_trust() {
        let local = Local::new().await;
        let other_user = UserKeypair::generate().unwrap();
        let dm_only = Remote::new();
        let holder = Remote::new();
        let same_owner = Remote::new();
        let contact = Remote::new();
        for (remote, owner) in [
            (&dm_only, &other_user),
            (&holder, &other_user),
            (&same_owner, &local.owner),
            (&contact, &other_user),
        ] {
            local.announce(remote, Some(owner)).await;
            local.bind(remote).await;
        }
        local.enroll(&same_owner).await;
        local.set_trust(&contact, TrustLevel::Trusted).await;
        let grants = crate::share_grant::ShareGrantStore::in_memory(
            local.state.agent.agent_id(),
            Some(local.owner.user_id()),
        );
        let now = now_secs();
        let grant = crate::share_grant::ShareGrant::sign(
            &local.owner,
            [0x43; 32],
            crate::share_grant::Grantee::Agent(holder.id()),
            vec![local.state.agent.agent_id()],
            vec![crate::share_grant::ShareCap::Dm],
            now.saturating_sub(10),
            now + 3_600,
        )
        .unwrap();
        grants.accept(grant, now).await.unwrap();
        local
            .state
            .agent
            .owner_trust()
            .install_share_grant_store(Arc::new(grants));

        for remote in [&dm_only, &holder, &same_owner, &contact] {
            local
                .state
                .contacts
                .write()
                .await
                .allow_dm(&remote.id(), None)
                .unwrap();
        }
        let admission = local
            .state
            .agent
            .dm_allow_decision_nonblocking(&dm_only.id(), &dm_only.machine)
            .await;
        assert_eq!(admission.decision, TrustDecision::Accept, "control");
        assert!(!local.trusted(&dm_only.id()).await, "DM-only sender");
        assert!(local.trusted(&holder.id()).await, "ShareGrant holder");
        assert!(local.trusted(&same_owner.id()).await, "same owner");
        assert!(local.trusted(&contact.id()).await, "Trusted contact");
    }

    /// Grok audit High #1: a `Trusted` contact is not accepted blindly. It
    /// is refused when it is pinned and no authority store names a pinned
    /// machine for it, when the known machine is not one of its pinned
    /// machines, and when its known machine or its binding to that machine
    /// is revoked. An unpinned `Trusted` contact with no known machine, and
    /// a pinned one speaking from its pinned machine, stay accepted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn issue2473_trusted_contact_pinned_or_revoked_machine_is_refused() {
        let local = Local::new().await;

        // Unpinned Trusted contact, no known machine: accepted (#2473).
        let unpinned = Remote::new();
        local.set_trust(&unpinned, TrustLevel::Trusted).await;
        assert!(
            local.trusted(&unpinned.id()).await,
            "unpinned trusted contact without a known machine"
        );

        // Pinned Trusted contact, no known machine: refused.
        let pinned_unknown = Remote::new();
        local.set_trust(&pinned_unknown, TrustLevel::Trusted).await;
        local.pin(&pinned_unknown, pinned_unknown.machine).await;
        assert!(
            !local.trusted(&pinned_unknown.id()).await,
            "pinned trusted contact without a known machine"
        );

        // Pinned Trusted contact speaking from its pinned machine: accepted.
        let pinned_ok = Remote::new();
        local.set_trust(&pinned_ok, TrustLevel::Trusted).await;
        local.bind(&pinned_ok).await;
        local.pin(&pinned_ok, pinned_ok.machine).await;
        assert!(
            local.trusted(&pinned_ok.id()).await,
            "pinned trusted contact on its pinned machine"
        );
        assert!(
            stored_publisher_allowed(
                &local.state,
                PublisherPolicy::TrustedOnly,
                Some(&hex::encode(pinned_ok.id().as_bytes())),
            )
            .await,
            "stored row from a pinned trusted contact on its pinned machine"
        );

        // Pinned Trusted contact whose known machine is not pinned: refused.
        let pinned_wrong = Remote::new();
        local.set_trust(&pinned_wrong, TrustLevel::Trusted).await;
        local.bind(&pinned_wrong).await;
        let other = MachineKeypair::generate().unwrap().machine_id();
        local.pin(&pinned_wrong, other).await;
        assert!(
            !local.trusted(&pinned_wrong.id()).await,
            "pinned trusted contact on a machine it is not pinned to"
        );
        assert!(
            !stored_publisher_allowed(
                &local.state,
                PublisherPolicy::TrustedOnly,
                Some(&hex::encode(pinned_wrong.id().as_bytes())),
            )
            .await,
            "stored row from a pin-mismatched trusted contact"
        );

        // Trusted contact whose known machine is revoked: refused.
        let machine_revoked = Remote::new();
        local.set_trust(&machine_revoked, TrustLevel::Trusted).await;
        local.bind(&machine_revoked).await;
        assert!(
            local.trusted(&machine_revoked.id()).await,
            "trusted contact before its machine is revoked"
        );
        local.revoke_machine(&machine_revoked).await;
        assert!(
            !local.trusted(&machine_revoked.id()).await,
            "trusted contact whose machine is revoked"
        );
        let live_msg = live(Some(machine_revoked.id()), true);
        assert!(
            !live_publisher_allowed(&local.state, PublisherPolicy::TrustedOnly, &live_msg).await,
            "live message from a trusted contact whose machine is revoked"
        );

        // Trusted contact whose binding to its known machine is revoked.
        let binding_revoked = Remote::new();
        let cert_owner = UserKeypair::generate().unwrap();
        local.announce(&binding_revoked, Some(&cert_owner)).await;
        local.set_trust(&binding_revoked, TrustLevel::Trusted).await;
        local.bind(&binding_revoked).await;
        assert!(
            local.trusted(&binding_revoked.id()).await,
            "trusted contact before its binding is revoked"
        );
        local.revoke_binding(&binding_revoked, &cert_owner).await;
        assert!(
            !local.trusted(&binding_revoked.id()).await,
            "trusted contact whose binding is revoked"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn strangers_are_dropped_by_default_and_allowed_with_anyone() {
        let local = Local::new().await;
        let other_user = UserKeypair::generate().unwrap();

        // A stranger nobody knows.
        let unknown = Remote::new();
        // A stranger from another user, announced and bound.
        let foreign = Remote::new();
        local.announce(&foreign, Some(&other_user)).await;
        local.bind(&foreign).await;
        // A known (not trusted) contact.
        let known = Remote::new();
        local.set_trust(&known, TrustLevel::Known).await;

        for (label, remote) in [
            ("unknown", &unknown),
            ("foreign", &foreign),
            ("known", &known),
        ] {
            let msg = live(Some(remote.id()), true);
            assert!(
                !live_publisher_allowed(&local.state, PublisherPolicy::TrustedOnly, &msg).await,
                "{label} publisher must be dropped by trusted_only"
            );
            assert!(
                live_publisher_allowed(&local.state, PublisherPolicy::Anyone, &msg).await,
                "{label} publisher must pass with anyone"
            );
            let hex = hex::encode(remote.id().as_bytes());
            assert!(
                !stored_publisher_allowed(&local.state, PublisherPolicy::TrustedOnly, Some(&hex))
                    .await,
                "{label} stored row must be dropped by trusted_only"
            );
            assert!(
                stored_publisher_allowed(&local.state, PublisherPolicy::Anyone, Some(&hex)).await,
                "{label} stored row must pass with anyone"
            );
        }

        // Unverified or sender-less live messages, and stored rows with no
        // author, have no publisher to trust.
        assert!(
            !live_publisher_allowed(
                &local.state,
                PublisherPolicy::TrustedOnly,
                &live(Some(local.state.agent.agent_id()), false)
            )
            .await
        );
        assert!(
            !live_publisher_allowed(
                &local.state,
                PublisherPolicy::TrustedOnly,
                &live(None, true)
            )
            .await
        );
        assert!(!stored_publisher_allowed(&local.state, PublisherPolicy::TrustedOnly, None).await);
        assert!(stored_publisher_allowed(&local.state, PublisherPolicy::Anyone, None).await);

        // Self passes the live and stored checks.
        let me = local.state.agent.agent_id();
        assert!(
            live_publisher_allowed(
                &local.state,
                PublisherPolicy::TrustedOnly,
                &live(Some(me), true)
            )
            .await
        );
        assert!(
            stored_publisher_allowed(
                &local.state,
                PublisherPolicy::TrustedOnly,
                Some(&hex::encode(me.as_bytes()))
            )
            .await
        );
    }

    #[tokio::test]
    async fn page_check_reuses_an_answer_that_the_live_check_does_not() {
        let local = Local::new().await;
        let remote = Remote::new();
        local.set_trust(&remote, TrustLevel::Trusted).await;
        let hex = hex::encode(remote.id().as_bytes());
        let policy = PublisherPolicy::TrustedOnly;
        let mut cache = StandingCache::default();
        tokio::time::pause();

        assert!(page_publisher_allowed(&local.state, policy, Some(&hex), &mut cache).await);
        local.set_trust(&remote, TrustLevel::Known).await;
        assert!(page_publisher_allowed(&local.state, policy, Some(&hex), &mut cache).await);
        assert!(
            !stored_publisher_allowed(&local.state, policy, Some(&hex)).await,
            "the live forwarder's check must see the change at once"
        );

        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(
            !page_publisher_allowed(&local.state, policy, Some(&hex), &mut cache).await,
            "a slow page must not keep serving the old answer"
        );
        assert!(!page_publisher_allowed(&local.state, policy, None, &mut cache).await);
        assert!(
            page_publisher_allowed(&local.state, PublisherPolicy::Anyone, None, &mut cache).await
        );
    }
}

#[cfg(test)]
mod delivery_tests {
    //! #2473: end-to-end delivery through the agent-facing surfaces.
    //!
    //! Two real loopback daemons on one private plane. Daemon A subscribes
    //! (REST/SSE, WebSocket, webhook `topic:`); daemon B publishes.

    use std::sync::Arc;
    use std::time::Duration;

    use base64::Engine as _;
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio::sync::broadcast;

    use super::*;
    use crate::contacts::TrustLevel;
    use crate::server::sse::SseEvent;
    use crate::server::webhook::{NotifyConfig, WebhookConfig};
    use crate::server::DaemonConfig;

    const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    struct Node {
        handle: crate::server::ServerHandle,
        state: Arc<AppState>,
        api: std::net::SocketAddr,
        token: String,
    }

    fn config(
        root: &std::path::Path,
        name: &str,
        plane: &str,
        webhooks: Vec<WebhookConfig>,
    ) -> DaemonConfig {
        let dir = root.join(name);
        let mut cfg: DaemonConfig = serde_json::from_value(serde_json::json!({
            "bind_address": "127.0.0.1:0",
            "api_address": "127.0.0.1:0",
            "data_dir": dir.join("data"),
            "identity_dir": dir.join("identity"),
            "bootstrap_peers": [],
            "mdns_enabled": false,
            "port_mapping_enabled": false,
            "network_id": plane,
            "update": {"enabled": false}
        }))
        .expect("daemon config");
        cfg.notify = NotifyConfig {
            webhook: webhooks,
            ..NotifyConfig::default()
        };
        cfg
    }

    fn hook(
        name: &str,
        addr: std::net::SocketAddr,
        topic: &str,
        policy: Option<PublisherPolicy>,
    ) -> WebhookConfig {
        WebhookConfig {
            name: name.to_string(),
            url: format!("http://{addr}/{name}"),
            allowed_hosts: vec!["127.0.0.1".to_string()],
            events: vec![format!("topic:{topic}")],
            batch_window_ms: 100,
            topic_publishers: policy.unwrap_or_default(),
            allow_insecure_loopback_for_test: true,
            ..WebhookConfig::default()
        }
    }

    async fn start(
        root: &std::path::Path,
        name: &str,
        plane: &str,
        webhooks: Vec<WebhookConfig>,
    ) -> Node {
        let cfg = config(root, name, plane, webhooks);
        let data_dir = cfg.data_dir.clone();
        let handle = crate::server::serve_with_options(
            cfg,
            crate::server::ServeOptions {
                skip_update_check: true,
                cli_no_port_mapping: true,
                cli_disable_peer_cache: true,
                self_update_enabled: false,
                ..crate::server::ServeOptions::default()
            },
        )
        .await
        .expect("serve daemon");
        let state = handle.test_state.upgrade().expect("live state");
        let api = handle.local_addr;
        let token = std::fs::read_to_string(data_dir.join("api-token"))
            .expect("api-token")
            .trim()
            .to_string();
        Node {
            handle,
            state,
            api,
            token,
        }
    }

    async fn connect(a: &Node, b: &Node) {
        let b_udp = b
            .state
            .agent
            .network()
            .expect("b network")
            .bound_addr()
            .await
            .expect("b udp");
        a.state
            .agent
            .network()
            .expect("a network")
            .connect_addr(b_udp)
            .await
            .expect("dial b");
        let peer = ant_quic::PeerId(b.state.agent.machine_id().0);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        let net = a.state.agent.network().expect("a network");
        while !net.is_connected(&peer).await {
            assert!(
                tokio::time::Instant::now() < deadline,
                "connection never came up"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn rest_subscribe(a: &Node, topic: &str, publishers: Option<&str>) -> serde_json::Value {
        let mut body = serde_json::json!({ "topic": topic });
        if let Some(p) = publishers {
            body["publishers"] = serde_json::Value::String(p.to_string());
        }
        let resp = reqwest::Client::new()
            .post(format!("http://{}/subscribe", a.api))
            .bearer_auth(&a.token)
            .json(&body)
            .send()
            .await
            .expect("POST /subscribe");
        assert_eq!(resp.status(), 200);
        resp.json().await.expect("subscribe json")
    }

    async fn publish(node: &Node, topic: &str, payload: &str) {
        node.state
            .agent
            .publish(topic, payload.as_bytes().to_vec())
            .await
            .expect("publish");
    }

    /// Collect SSE `message` events for `sub_id` until `marker` arrives or
    /// the deadline passes. Returns the payloads seen, decoded.
    async fn sse_until(
        rx: &mut broadcast::Receiver<SseEvent>,
        sub_id: &str,
        marker: &str,
        wait: Duration,
    ) -> Vec<String> {
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return seen;
            }
            match tokio::time::timeout(left, rx.recv()).await {
                Ok(Ok(ev)) => {
                    if ev.event_type != "message" || ev.data["subscription_id"] != sub_id {
                        continue;
                    }
                    let payload = ev.data["payload"].as_str().unwrap_or_default();
                    let text = String::from_utf8_lossy(&B64.decode(payload).unwrap_or_default())
                        .to_string();
                    let done = text == marker;
                    seen.push(text);
                    if done {
                        return seen;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(_)) => return seen,
                Err(_) => return seen,
            }
        }
    }

    type Ws = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;

    /// Serve `/ws` for `a`'s state on a loopback port with the owner actor,
    /// as the ws.rs tests do (the durable token is not accepted in a query).
    async fn ws_connect(a: &Node) -> Ws {
        let app = axum::Router::new()
            .route("/ws", axum::routing::get(crate::server::ws::ws_handler))
            .layer(axum::Extension(
                crate::server::rider_auth::ActorContext::Owner { durable: true },
            ))
            .with_state(Arc::clone(&a.state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws"))
            .await
            .expect("ws connect");
        let _ = next_ws(&mut ws, Duration::from_secs(5)).await;
        ws
    }

    async fn next_ws(ws: &mut Ws, wait: Duration) -> Option<serde_json::Value> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            match tokio::time::timeout(left, ws.next()).await {
                Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(text)))) => {
                    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
                    if v["type"] == "pong" {
                        continue;
                    }
                    return Some(v);
                }
                Ok(Some(Ok(_))) => continue,
                _ => return None,
            }
        }
    }

    async fn ws_until(ws: &mut Ws, topic: &str, marker: &str, wait: Duration) -> Vec<String> {
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Some(v) = next_ws(ws, left).await else {
                return seen;
            };
            if v["type"] != "message" || v["topic"] != topic {
                continue;
            }
            let payload = v["payload"].as_str().unwrap_or_default();
            let text =
                String::from_utf8_lossy(&B64.decode(payload).unwrap_or_default()).to_string();
            let done = text == marker;
            seen.push(text);
            if done {
                return seen;
            }
        }
    }

    async fn capture() -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<(String, String)>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri, body: bytes::Bytes| {
            let tx = tx.clone();
            async move {
                let _ = tx.send((
                    uri.path().to_string(),
                    String::from_utf8_lossy(&body).to_string(),
                ));
                axum::http::StatusCode::OK
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, rx)
    }

    /// Collect webhook POSTs until `done` holds for everything seen so far,
    /// or the deadline passes. Afterwards it keeps collecting for a short
    /// grace period so a late POST from another webhook is still seen.
    async fn hook_until(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<(String, String)>,
        done: impl Fn(&[(String, String)]) -> bool,
        wait: Duration,
    ) -> Vec<(String, String)> {
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + wait;
        while !done(&seen) {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, rx.recv()).await {
                Ok(Some(post)) => seen.push(post),
                _ => return seen,
            }
        }
        let grace = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let left = grace.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, rx.recv()).await {
                Ok(Some(post)) => seen.push(post),
                _ => return seen,
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn issue2473_agent_facing_subscriptions_default_to_trusted_publishers() {
        let root = tempfile::tempdir().unwrap();
        let plane = format!("x0x.test.issue2473.{:032x}", rand::random::<u128>());
        let topic = "issue2473.delivery";
        let (hook_addr, mut hooks) = capture().await;

        // Start B first so its webhook config can be built... A hosts the webhooks.
        let b = start(root.path(), "b", &plane, vec![]).await;
        let a = start(
            root.path(),
            "a",
            &plane,
            vec![
                hook("strict", hook_addr, topic, None),
                hook("open", hook_addr, topic, Some(PublisherPolicy::Anyone)),
            ],
        )
        .await;
        connect(&a, &b).await;
        let b_id = b.state.agent.agent_id();

        // REST/SSE subscriptions on A.
        let strict = rest_subscribe(&a, topic, None).await;
        assert_eq!(
            strict["publishers"], "trusted_only",
            "absent publishers means trusted_only"
        );
        let strict_id = strict["subscription_id"].as_str().unwrap().to_string();
        let open = rest_subscribe(&a, topic, Some("anyone")).await;
        assert_eq!(open["publishers"], "anyone");
        let open_id = open["subscription_id"].as_str().unwrap().to_string();

        // Two WS sessions on A, one default and one opted out.
        let mut ws_strict = ws_connect(&a).await;
        ws_strict
            .send(tokio_tungstenite::tungstenite::Message::Text(
                serde_json::json!({"type": "subscribe", "topics": [topic]}).to_string(),
            ))
            .await
            .unwrap();
        let mut ws_open = ws_connect(&a).await;
        ws_open
            .send(tokio_tungstenite::tungstenite::Message::Text(
                serde_json::json!({"type": "subscribe", "topics": [topic], "publishers": "anyone"})
                    .to_string(),
            ))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;

        // System/internal path: a plain Agent::subscribe on A is not filtered.
        let mut internal = a.state.agent.subscribe(topic).await.unwrap();

        let mut sse = a.state.broadcast_tx.subscribe();

        // Phase 1: B is a stranger to A.
        let mut delivered_open = false;
        for i in 0..40 {
            publish(&b, topic, &format!("stranger-{i}")).await;
            let got = sse_until(&mut sse, &open_id, "", Duration::from_millis(500)).await;
            if got.iter().any(|p| p.starts_with("stranger-")) {
                delivered_open = true;
                break;
            }
        }
        assert!(
            delivered_open,
            "the anyone subscription receives the stranger's publish"
        );
        publish(&b, topic, "stranger-marker").await;
        let open_seen = sse_until(
            &mut sse,
            &open_id,
            "stranger-marker",
            Duration::from_secs(15),
        )
        .await;
        assert!(
            open_seen.iter().any(|p| p == "stranger-marker"),
            "{open_seen:?}"
        );

        // Drain what the strict subscription saw: nothing from B.
        let mut strict_seen = Vec::new();
        while let Ok(ev) = sse.try_recv() {
            if ev.event_type == "message" && ev.data["subscription_id"] == strict_id {
                strict_seen.push(ev.data.clone());
            }
        }
        // The strict WS session must not have seen B either; the open one must.
        let ws_open_seen = ws_until(
            &mut ws_open,
            topic,
            "stranger-marker",
            Duration::from_secs(10),
        )
        .await;
        assert!(
            ws_open_seen.iter().any(|p| p.starts_with("stranger-")),
            "{ws_open_seen:?}"
        );
        let ws_strict_seen = ws_until(&mut ws_strict, topic, "", Duration::from_secs(2)).await;
        assert!(
            ws_strict_seen.is_empty(),
            "trusted-only WS session saw {ws_strict_seen:?}"
        );

        // Internal subscription saw the stranger.
        let mut internal_saw = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), internal.recv()).await {
                Ok(Some(m)) if m.sender == Some(b_id) => {
                    internal_saw = true;
                    break;
                }
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
        assert!(internal_saw, "Agent::subscribe is not filtered");

        // Webhooks: the anyone webhook got B's message, the default one did not.
        let posts = hook_until(
            &mut hooks,
            |p| {
                p.iter()
                    .any(|(h, b)| h == "/open" && b.contains("stranger-marker"))
            },
            Duration::from_secs(10),
        )
        .await;
        assert!(
            posts.iter().any(|(p, _)| p == "/open"),
            "anyone webhook receives stranger: {posts:?}"
        );
        assert!(
            !posts.iter().any(|(p, _)| p == "/strict"),
            "default webhook drops stranger: {posts:?}"
        );

        // Phase 2: A trusts B.
        a.state
            .contacts
            .write()
            .await
            .set_trust(&b_id, TrustLevel::Trusted);
        let mut sse = a.state.broadcast_tx.subscribe();
        publish(&b, topic, "trusted-marker").await;
        let strict_seen2 = sse_until(
            &mut sse,
            &strict_id,
            "trusted-marker",
            Duration::from_secs(15),
        )
        .await;
        assert!(
            strict_seen2.iter().any(|p| p == "trusted-marker"),
            "trusted B reaches default: {strict_seen2:?}"
        );
        assert!(
            !strict_seen2.iter().any(|p| p.starts_with("stranger-")),
            "no stranger message leaked to the default subscription: {strict_seen2:?}"
        );
        assert!(
            strict_seen.is_empty(),
            "default subscription saw stranger: {strict_seen:?}"
        );
        let ws_strict_seen2 = ws_until(
            &mut ws_strict,
            topic,
            "trusted-marker",
            Duration::from_secs(10),
        )
        .await;
        assert!(
            ws_strict_seen2.iter().any(|p| p == "trusted-marker"),
            "{ws_strict_seen2:?}"
        );
        assert!(
            !ws_strict_seen2.iter().any(|p| p.starts_with("stranger-")),
            "{ws_strict_seen2:?}"
        );
        let posts2 = hook_until(
            &mut hooks,
            |p| {
                p.iter()
                    .any(|(h, b)| h == "/strict" && b.contains("trusted-marker"))
            },
            Duration::from_secs(10),
        )
        .await;
        assert!(
            posts2
                .iter()
                .any(|(p, b)| p == "/strict" && b.contains("trusted-marker")),
            "{posts2:?}"
        );
        assert!(
            !posts2
                .iter()
                .any(|(p, b)| p == "/strict" && b.contains("stranger-")),
            "{posts2:?}"
        );

        // Self publish reaches the default subscription.
        let mut sse = a.state.broadcast_tx.subscribe();
        publish(&a, topic, "self-marker").await;
        let self_seen =
            sse_until(&mut sse, &strict_id, "self-marker", Duration::from_secs(10)).await;
        assert!(
            self_seen.iter().any(|p| p == "self-marker"),
            "{self_seen:?}"
        );

        let _ = a.handle.shutdown_and_wait().await;
        let _ = b.handle.shutdown_and_wait().await;
    }
}
