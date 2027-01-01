//! Owner trust (ADR-0070 §1, slice 1).
//!
//! A remote `(AgentId, MachineId)` pair is **owner-trusted** when all hold:
//!
//! 1. this install has an owner (`user.key`, ADR-0036) and the ADR-0041
//!    owner device set has been installed ([`crate::Agent::install_owner_device_store`]);
//! 2. the agent's **authenticated** machine binding
//!    ([`crate::dm_inbox::AuthenticatedMachineBindings`], written only from the
//!    agent's own fresh identity announcement, a valid ADR-0021 DM
//!    attestation, or the local user's card import (ADR 0115 local pin,
//!    `Agent::pin_card_binding`)) names exactly the transport-authenticated peer machine —
//!    no binding (never learned, or LRU-evicted) means not owner-trusted. The
//!    mutable `DiscoveredAgent::machine_id` is never used for the pairing;
//! 3. the `AgentCertificate` cached for the agent (looked up by agent only —
//!    it is self-verifying) verifies, binds exactly this agent, is signed by
//!    the local owner's key and is unexpired;
//! 4. neither the agent, the machine, nor the ADR-0043 binding is in the
//!    local ADR-0018 revocation set;
//! 5. the machine holds a current `OwnerEnrollment` signed by the local owner
//!    ([`OwnerSyncStore::is_enrolled`], which re-verifies the signature and
//!    expiry on every call).
//!
//! Every failure — no owner, no device set, no cached certificate, a bad or
//! foreign or expired certificate, a revocation, a missing or expired
//! enrollment — yields "not owner-trusted", never an error that a caller
//! could mistake for success.
//!
//! Owner trust is an *input* to [`TrustEvaluator`]: it raises `Unknown` /
//! `AcceptWithFlag` to `Accept` and never overrides `Blocked` or a
//! machine-pin mismatch. It does **not** open the connect or exec ACLs by
//! itself; those need an explicit `principal = "owner"` entry (PR #896,
//! decision 1).

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::contacts::ContactStore;
use crate::dm_inbox::AuthenticatedMachineBindings;
use crate::identity::{AgentCertificate, AgentId, MachineId, UserId};
use crate::owner_sync::OwnerSyncStore;
use crate::revocation::RevocationSet;
use crate::trust::{TrustContext, TrustDecision, TrustEvaluator};
use crate::DiscoveredAgent;

/// Longest time one call gate may wait for the evidence store. The call
/// listener is a single task, so a slow read delays every other call frame.
const CALL_EVIDENCE_BUDGET: std::time::Duration = std::time::Duration::from_millis(500);

/// The machine a usable ADR 0089 record gives for an agent (#2913).
pub(crate) struct EvidencePairing {
    pub(crate) machine: MachineId,
    /// `None` when no certificate expiry is known.
    pub(crate) cert_not_after: Option<u64>,
}

/// Unix-seconds clock held by [`OwnerTrust`]. Injected at construction so
/// grant/cert expiry cannot take a caller-supplied stamp (tests and production
/// share one source). Distinct from `forward::teardown::Clock` (unix ms) to
/// avoid a circular module edge.
pub(crate) type TrustClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// System unix-seconds clock (0 if unreadable).
#[must_use]
pub(crate) fn system_trust_clock() -> TrustClock {
    Arc::new(unix_now_secs)
}

/// Result of a nonblocking local-authority evaluation.
///
/// `Busy` means a nonblocking evidence read was contended (`try_usable` →
/// `Err(())`, or `try_confirms_pairing` → `None`). Gates surface this to
/// teardown; bool APIs map it fail-closed to `false` / empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NonblockingEval<T> {
    Done(T),
    Busy,
}

/// Four-outcome read-only own-machine trust check for contact naming (#2977).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnMachineOutcome {
    /// Verified own agent on the queried machine with a current enrolment.
    Trusted { cert_not_after: Option<u64> },
    /// A concrete check failed (no owner/device store, resync required, other
    /// machine, expired/wrong-owner cert, revocation, suspended/superseded
    /// evidence, or missing/tombstoned enrolment). A persisted hint must not
    /// be used.
    DefiniteNegative,
    /// No negative check fired, and no authenticated binding, usable evidence
    /// record, or certificate is currently present.
    Absent,
    /// The evidence store is still loading or contended.
    Busy,
}

/// What an agent's `AgentCertificate` says about its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerCertificate {
    /// The certificate binds the agent to this owner now.
    Valid(UserId),
    /// No certificate is known for the agent.
    Missing,
    /// There is a certificate, and it does not hold.
    Invalid,
}

/// Which trust rule the shared inbound machine gate applies per agent
/// (`Agent::gate_peer_machine_inbound_for_evidence`). Every rule keeps the
/// gate's other checks: revocation, a pending revocation resync hold (except
/// `EvidenceRelationship`), certificate expiry, `Blocked`, machine-pin
/// mismatch, dead pairing, and (except `EnrolledOwnerSync`) the connect ACL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InboundTrustRule {
    /// Every agent needs trust `Accept`.
    AcceptRequired,
    /// ADR 0089: an `Unknown` agent with an evidence relationship passes,
    /// for `EvidenceV1` only. The resync hold does not apply.
    EvidenceRelationship,
    /// #1107: missing trust (`Unknown`, `AcceptWithFlag`), a missing
    /// authority confirmation and the connect ACL are waived. Any other deny
    /// still refuses. On success the gate returns EVERY agent it judged, so the caller can
    /// check that the set did not change before an enrollment-only
    /// `SyncV1` handoff. The result grants the agents nothing.
    EnrolledOwnerSync,
}

/// The local owner and the owner device set used to decide owner trust.
///
/// Cheap to clone: the device-set slot is shared, so installing the store
/// once (at daemon startup) is seen by every clone, including the stream
/// accept loop.
#[derive(Clone)]
pub struct OwnerTrust {
    local_owner: Option<UserId>,
    /// Local agent's owner-issued certificate for cert-only installs (no `user.key`).
    local_owner_cert: Arc<std::sync::RwLock<Option<AgentCertificate>>>,
    evidence: Arc<std::sync::RwLock<std::sync::Weak<crate::peer_evidence::EvidenceRuntime>>>,
    devices: Arc<std::sync::RwLock<Option<Arc<OwnerSyncStore>>>>,
    succession:
        Arc<std::sync::RwLock<Option<Arc<std::sync::RwLock<crate::succession::SuccessionStore>>>>>,
    succession_path: Arc<std::sync::RwLock<Option<std::path::PathBuf>>>,
    /// The agent's authenticated agent→machine bindings (#890). The default
    /// is an empty cache, which owner-trusts nothing.
    bindings: AuthenticatedMachineBindings,
    /// ADR 0115 §2: the announced-binding store (class A and B
    /// announcements only). Shared slot like `devices`; installed at daemon
    /// start.
    announced: Arc<std::sync::RwLock<Option<AuthenticatedMachineBindings>>>,
    /// ADR-0070 §2 share-grant store (slice 3). Shared slot like `devices`:
    /// until the daemon installs it, no pair holds any grant.
    grants: Arc<std::sync::RwLock<Option<Arc<crate::share_grant::ShareGrantStore>>>>,
    /// #926 owner-side grant redelivery outbox. Shared slot like `grants`.
    grant_outbox:
        Arc<std::sync::RwLock<Option<Arc<crate::share_grant::outbox::GrantRedeliveryOutbox>>>>,
    /// Construction-injected unix-seconds clock for grant/cert expiry.
    pub(crate) clock: TrustClock,
}

impl Default for OwnerTrust {
    fn default() -> Self {
        Self {
            local_owner: None,
            local_owner_cert: Arc::new(std::sync::RwLock::new(None)),
            evidence: Default::default(),
            devices: Arc::new(std::sync::RwLock::new(None)),
            succession: Arc::new(std::sync::RwLock::new(None)),
            succession_path: Arc::new(std::sync::RwLock::new(None)),
            bindings: AuthenticatedMachineBindings::default(),
            announced: Arc::new(std::sync::RwLock::new(None)),
            grants: Arc::new(std::sync::RwLock::new(None)),
            grant_outbox: Arc::new(std::sync::RwLock::new(None)),
            clock: system_trust_clock(),
        }
    }
}

impl std::fmt::Debug for OwnerTrust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerTrust")
            .field("local_owner", &self.local_owner)
            .field("device_store_installed", &self.device_store().is_some())
            .finish()
    }
}

/// Result of a pair evaluation: the trust decision (with the owner input
/// applied) and whether the pair was owner-trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairTrust {
    /// The [`TrustEvaluator`] decision with owner trust applied.
    pub decision: TrustDecision,
    /// Whether the pair is owner-trusted. Always `false` when the contact
    /// rules already rejected the pair (`Blocked`, machine-pin mismatch).
    pub owner_trusted: bool,
}

impl OwnerTrust {
    /// Owner trust for an install whose owner is `local_owner` (`None` for
    /// an ownerless install, which never owner-trusts anything), pairing
    /// agents to machines only through `bindings`.
    #[must_use]
    pub fn new(local_owner: Option<UserId>, bindings: AuthenticatedMachineBindings) -> Self {
        Self {
            local_owner,
            local_owner_cert: Arc::new(std::sync::RwLock::new(None)),
            evidence: Default::default(),
            devices: Arc::new(std::sync::RwLock::new(None)),
            succession: Arc::new(std::sync::RwLock::new(None)),
            succession_path: Arc::new(std::sync::RwLock::new(None)),
            bindings,
            announced: Arc::new(std::sync::RwLock::new(None)),
            grants: Arc::new(std::sync::RwLock::new(None)),
            grant_outbox: Arc::new(std::sync::RwLock::new(None)),
            clock: system_trust_clock(),
        }
    }

    /// Replace the construction-injected clock (tests / paused-tokio reauth).
    /// Production keeps the system default from [`Self::new`].
    #[must_use]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn with_clock(mut self, clock: TrustClock) -> Self {
        self.clock = clock;
        self
    }

    /// Current unix seconds from the construction-injected clock.
    #[must_use]
    pub(crate) fn now_unix_secs(&self) -> u64 {
        (self.clock)()
    }

    /// Install or update the local agent's owner-issued certificate for
    /// cert-only installs (`local_owner` is `None`).
    pub(crate) fn install_local_owner_cert(&self, cert: AgentCertificate) {
        if let Ok(mut slot) = self.local_owner_cert.write() {
            *slot = Some(cert);
        }
    }

    fn effective_dm_owner(&self, revoked: &RevocationSet, now_secs: u64) -> Option<UserId> {
        if let Some(owner) = self.local_owner {
            return Some(owner);
        }
        let cert = self.local_owner_cert.read().ok()?.clone()?;
        let owner = cert.user_id().ok()?;
        let local_agent = cert.agent_id().ok()?;
        let local_revoked =
            revoked.revocation_resync_required() || revoked.is_agent_revoked(&local_agent);
        self.certificate_chains_to_owner_checked(
            &owner,
            &local_agent,
            &cert,
            local_revoked,
            now_secs,
        )
        .then_some(owner)
    }

    /// The shared authenticated-binding cache backing this owner-trust view.
    #[must_use]
    pub(crate) fn authenticated_bindings(&self) -> &AuthenticatedMachineBindings {
        &self.bindings
    }

    /// Keep #1659 contact attribution aligned with a trust change.
    ///
    /// `relationship` is true for Trusted and Known. A downgrade moves that
    /// agent's pairs into the stranger LRU. The bindings are the same cache
    /// the DM inbox records.
    pub(crate) async fn set_attribution_relationship(&self, agent_id: AgentId, relationship: bool) {
        self.bindings
            .write()
            .await
            .set_relationship_peer(agent_id, relationship);
    }

    /// ADR 0115 §2: install the announced-binding store.
    pub(crate) fn install_announced_bindings(&self, store: AuthenticatedMachineBindings) {
        if let Ok(mut slot) = self.announced.write() {
            *slot = Some(store);
        }
    }

    fn announced_bindings(&self) -> Option<AuthenticatedMachineBindings> {
        self.announced.read().ok().and_then(|slot| slot.clone())
    }

    /// ADR 0115 §2: the machine `agent`'s announced-binding
    /// record names, when the store is installed.
    pub(crate) async fn announced_machine(&self, agent: &AgentId) -> Option<MachineId> {
        let store = self.announced_bindings()?;
        let binding = store.read().await.peek(agent);
        binding.map(|binding| binding.machine_id)
    }

    /// ADR 0115 §2: whether an authority store confirms that
    /// `agent` lives on `machine`: the authenticated binding, the announced
    /// binding, or a usable ADR 0089 evidence record. Each lock is taken
    /// alone.
    pub(crate) async fn authority_confirms(&self, agent: &AgentId, machine: &MachineId) -> bool {
        self.authority_confirms_with(agent, machine, false).await
    }

    /// [`Self::authority_confirms`]; with `nonblocking_evidence` the ADR
    /// 0089 check never blocks (x0x #1207). Contended store maps to false
    /// (fail closed). Gates that must surface Busy use
    /// [`Self::authority_confirms_nonblocking`].
    pub(crate) async fn authority_confirms_with(
        &self,
        agent: &AgentId,
        machine: &MachineId,
        nonblocking_evidence: bool,
    ) -> bool {
        if nonblocking_evidence {
            match self.authority_confirms_nonblocking(agent, machine).await {
                NonblockingEval::Done(confirmed) => confirmed,
                NonblockingEval::Busy => false,
            }
        } else {
            match self.authority_binding_decision(agent, machine).await {
                Some(confirmed) => confirmed,
                None => {
                    let Some(runtime) = self.evidence() else {
                        return false;
                    };
                    // #1239: ordinary raw resolution and known-recipient
                    // redial also reach this check. A synchronous evidence
                    // read here stalls Tokio's timers. Use the existing
                    // reader and default evidence budget; brief contention
                    // can still resolve. At expiry no evidence confirms the
                    // pairing, so each caller keeps its existing fallback
                    // or refusal.
                    let deadline =
                        tokio::time::Instant::now() + crate::dm::dm_attempt_timeout(None);
                    runtime
                        .confirms_pairing_before(*agent, *machine, deadline)
                        .await
                        .unwrap_or(false)
                }
            }
        }
    }

    /// Nonblocking authority confirmation for local-authority gates/reauth.
    ///
    /// `Busy` when [`crate::peer_evidence::EvidenceRuntime::try_confirms_pairing`]
    /// returns `None` (store contended). `Done(false)` is no evidence / not
    /// confirmed.
    pub(crate) async fn authority_confirms_nonblocking(
        &self,
        agent: &AgentId,
        machine: &MachineId,
    ) -> NonblockingEval<bool> {
        match self.authority_binding_decision(agent, machine).await {
            Some(confirmed) => NonblockingEval::Done(confirmed),
            None => {
                let Some(runtime) = self.evidence() else {
                    return NonblockingEval::Done(false);
                };
                let now_ms = self.now_unix_secs().saturating_mul(1000);
                match runtime.try_confirms_pairing(*agent, *machine, now_ms) {
                    Some(confirmed) => NonblockingEval::Done(confirmed),
                    None => NonblockingEval::Busy,
                }
            }
        }
    }

    /// Binding-store half of ADR 0115 confirmation.
    ///
    /// `Some(true)` / `Some(false)` short-circuit without evidence.
    /// `None` means evidence must decide.
    async fn authority_binding_decision(
        &self,
        agent: &AgentId,
        machine: &MachineId,
    ) -> Option<bool> {
        let attested = self.bindings.read().await.peek(agent);
        let announced = match self.announced_bindings() {
            Some(store) => store.read().await.peek(agent),
            None => None,
        };
        if crate::identity_authority::confirms(*machine, announced, attested, || false) {
            return Some(true);
        }
        if machine.0 == [0; 32] {
            return Some(false);
        }
        None
    }

    /// [`Self::authority_confirms`] for synchronous seams: `None` while a
    /// lock is contended (callers fail closed).
    pub(crate) fn try_authority_confirms(
        &self,
        agent: &AgentId,
        machine: &MachineId,
    ) -> Option<bool> {
        let attested = self.bindings.try_read().ok()?.peek(agent);
        let announced = match self.announced_bindings() {
            Some(store) => store.try_read().ok()?.peek(agent),
            None => None,
        };
        if crate::identity_authority::confirms(*machine, announced, attested, || false) {
            return Some(true);
        }
        let now_ms = self.now_unix_secs().saturating_mul(1000);
        match self.evidence() {
            Some(runtime) => runtime.try_confirms_pairing(*agent, *machine, now_ms),
            None => Some(false),
        }
    }

    pub(crate) fn install_evidence(&self, evidence: &Arc<crate::peer_evidence::EvidenceRuntime>) {
        if let Ok(mut slot) = self.evidence.write() {
            *slot = Arc::downgrade(evidence);
        }
    }
    pub(crate) fn evidence(&self) -> Option<Arc<crate::peer_evidence::EvidenceRuntime>> {
        self.evidence.read().ok()?.upgrade()
    }
    pub(crate) fn evidence_relation(
        &self,
        agent: AgentId,
        machine: MachineId,
        cert: Option<&AgentCertificate>,
        revoked: &RevocationSet,
        now: u64,
    ) -> Option<u8> {
        let mut relation = 0;
        if let (Some(owner), Some(devices)) = (self.local_owner, self.device_store()) {
            if devices.evidence_enrolled(&machine, &owner, now)? {
                relation |= crate::peer_evidence::ENROLLED;
            }
        }
        if self
            .share_grant_store()
            .is_some_and(|g| g.evidence_related(agent, cert, revoked, now / 1000))
        {
            relation |= crate::peer_evidence::GRANT;
        }
        Some(relation)
    }

    /// [`Self::evidence_relation`] without ever blocking (x0x #1150 r7c,
    /// synchronous seams): `None` while any store it reads is held by a
    /// writer.
    pub(crate) fn try_evidence_relation(
        &self,
        agent: AgentId,
        machine: MachineId,
        cert: Option<&AgentCertificate>,
        revoked: &RevocationSet,
        now: u64,
    ) -> Option<u8> {
        fn try_slot<T: Clone>(slot: &std::sync::RwLock<T>) -> Option<T> {
            match slot.try_read() {
                Ok(value) => Some(value.clone()),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    Some(poisoned.into_inner().clone())
                }
                Err(std::sync::TryLockError::WouldBlock) => None,
            }
        }
        let mut relation = 0;
        if let (Some(owner), Some(devices)) = (self.local_owner, try_slot(&self.devices)?) {
            if devices.try_evidence_enrolled(&machine, &owner, now)? {
                relation |= crate::peer_evidence::ENROLLED;
            }
        }
        if let Some(grants) = try_slot(&self.grants)? {
            if grants.try_evidence_related(agent, cert, revoked, now / 1000)? {
                relation |= crate::peer_evidence::GRANT;
            }
        }
        Some(relation)
    }

    /// Install the #926 grant redelivery outbox. Every clone sees it.
    pub fn install_share_grant_outbox(
        &self,
        outbox: Arc<crate::share_grant::outbox::GrantRedeliveryOutbox>,
    ) {
        let mut slot = self
            .grant_outbox
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(outbox);
    }

    /// ADR-0070 §2 / #926: the barrier every path must hold while it makes
    /// a share-grant revocation effective, so a redelivery pass can never
    /// send a grant after its revocation took effect (see
    /// [`crate::share_grant::outbox`]). `None` — no barrier needed — when no
    /// outbox is installed or none of `records` is a share-grant revocation
    /// not already in `revocation_set` (the pre-check keeps periodic
    /// re-publishes of known records from waiting on an in-flight pass).
    pub async fn share_grant_revocation_barrier<'a>(
        &self,
        records: impl IntoIterator<Item = &'a crate::revocation::RevocationRecord>,
        revocation_set: &tokio::sync::RwLock<crate::revocation::RevocationSet>,
    ) -> Option<tokio::sync::OwnedRwLockWriteGuard<()>> {
        let outbox = self.share_grant_outbox()?;
        let needs_barrier = {
            let set = revocation_set.read().await;
            records.into_iter().any(|record| {
                matches!(
                    record.subject,
                    crate::revocation::RevokedSubject::ShareGrant(_)
                ) && !set.contains_hash(&record.record_hash())
            })
        };
        if needs_barrier {
            Some(outbox.revocation_barrier().await)
        } else {
            None
        }
    }

    /// The installed grant redelivery outbox, if any.
    #[must_use]
    pub fn share_grant_outbox(
        &self,
    ) -> Option<Arc<crate::share_grant::outbox::GrantRedeliveryOutbox>> {
        self.grant_outbox
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Install the ADR-0070 share-grant store. Every clone sees it.
    pub fn install_share_grant_store(&self, store: Arc<crate::share_grant::ShareGrantStore>) {
        let mut slot = self
            .grants
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(store);
    }

    /// The installed share-grant store, if any.
    #[must_use]
    pub fn share_grant_store(&self) -> Option<Arc<crate::share_grant::ShareGrantStore>> {
        self.grants
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// ADR-0070 §2: what the held share grants confer on `(agent_id,
    /// machine_id)` for this daemon's agent. Explicit local denials win: a
    /// `Blocked` agent or a machine-pin mismatch gets nothing. Pairing uses
    /// the same authenticated binding as owner trust (module docs, 2); see
    /// [`crate::share_grant::evaluate_grant_access`] for the rest.
    pub async fn grant_access(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> crate::share_grant::GrantAccess {
        self.grant_access_at(
            contact_store,
            discovery_cache,
            revocation_set,
            agent_id,
            machine_id,
            true,
        )
        .await
        .access
    }

    /// [`Self::grant_access`] with optional EvidenceV1 wait/lookup (ADR-0074 §4).
    ///
    /// Clock is construction-injected ([`Self::with_clock`]); callers cannot
    /// pass now. After the contact-store await, expiry uses [`Self::now_unix_secs`].
    ///
    /// With `allow_evidence_lookup = false` the evaluation still reads local
    /// usable evidence but skips EvidenceV1 wait/lookup, so a reauth pass
    /// stays inside the ADR-0074 five-second bound. Contended `try_usable`
    /// collapses to empty access here; gates use [`Self::grant_access_nonblocking`].
    pub(crate) async fn grant_access_at(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        allow_evidence_lookup: bool,
    ) -> crate::share_grant::GrantAccessEval {
        match self
            .grant_access_eval(
                contact_store,
                discovery_cache,
                revocation_set,
                agent_id,
                machine_id,
                allow_evidence_lookup,
            )
            .await
        {
            NonblockingEval::Done(access) => access,
            NonblockingEval::Busy => crate::share_grant::GrantAccessEval::default(),
        }
    }

    /// Nonblocking grant eval for local-authority reauth/gates.
    ///
    /// `Busy` when a contended evidence read blocked grant authority for this
    /// pair (`allow_evidence_lookup = false` path).
    pub(crate) async fn grant_access_nonblocking(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> NonblockingEval<crate::share_grant::GrantAccessEval> {
        self.grant_access_eval(
            contact_store,
            discovery_cache,
            revocation_set,
            agent_id,
            machine_id,
            false,
        )
        .await
    }

    /// Nonblocking grant eval for a specific target agent (`target_agent`,
    /// e.g. an enrolled local harness's `sub_agent_id`) rather than the
    /// daemon's own `AgentId`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn grant_access_for_agent_nonblocking(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        requester_agent: &AgentId,
        requester_sub_agent: Option<&AgentId>,
        target_agent: &AgentId,
        machine_id: &MachineId,
    ) -> NonblockingEval<crate::share_grant::GrantAccessEval> {
        self.grant_access_eval_for_target(
            contact_store,
            discovery_cache,
            revocation_set,
            requester_agent,
            requester_sub_agent,
            Some(*target_agent),
            machine_id,
            false,
        )
        .await
    }

    async fn grant_access_eval(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        allow_evidence_lookup: bool,
    ) -> NonblockingEval<crate::share_grant::GrantAccessEval> {
        self.grant_access_eval_for_target(
            contact_store,
            discovery_cache,
            revocation_set,
            agent_id,
            None,
            None,
            machine_id,
            allow_evidence_lookup,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn grant_access_eval_for_target(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        sub_agent_id: Option<&AgentId>,
        target_agent: Option<AgentId>,
        machine_id: &MachineId,
        allow_evidence_lookup: bool,
    ) -> NonblockingEval<crate::share_grant::GrantAccessEval> {
        let Some(store) = self.share_grant_store() else {
            return NonblockingEval::Done(crate::share_grant::GrantAccessEval::default());
        };
        let target_agent = target_agent.unwrap_or_else(|| store.local_agent());
        let rejected = |decision: TrustDecision| {
            matches!(
                decision,
                TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
            )
        };
        let eval_contacts = |contacts: &ContactStore| -> bool {
            let decision = TrustEvaluator::new(contacts).evaluate(&TrustContext {
                agent_id,
                machine_id,
            });
            if rejected(decision) || contacts.is_revoked(agent_id) {
                return true;
            }
            if let Some(sub) = sub_agent_id {
                if contacts.is_revoked(sub) {
                    return true;
                }
                let sub_decision = TrustEvaluator::new(contacts).evaluate(&TrustContext {
                    agent_id: sub,
                    machine_id,
                });
                if rejected(sub_decision) {
                    return true;
                }
            }
            false
        };
        let base_rejected = {
            let contacts = contact_store.read().await;
            eval_contacts(&contacts)
        };
        // Construction-injected clock after the contact-store await; callers
        // cannot pass now (Codex P2 / #1488 RC10).
        let now_unix = self.now_unix_secs();
        if base_rejected {
            return NonblockingEval::Done(crate::share_grant::GrantAccessEval::default());
        }
        let evidence = self.evidence();
        let access = match crate::share_grant::evaluate_grant_access_for_agent_with_evidence(
            &store,
            &self.bindings,
            discovery_cache,
            revocation_set,
            agent_id,
            sub_agent_id,
            target_agent,
            machine_id,
            now_unix,
            evidence.as_ref(),
            allow_evidence_lookup,
        )
        .await
        {
            Ok(access) => access,
            Err(()) => return NonblockingEval::Busy,
        };
        // Final contact read, as in `evaluate_pair`: a `Blocked` or re-pin
        // that landed while the grant was being evaluated still wins.
        let last_rejected = {
            let contacts = contact_store.read().await;
            eval_contacts(&contacts)
        };
        if last_rejected {
            return NonblockingEval::Done(crate::share_grant::GrantAccessEval::default());
        }
        NonblockingEval::Done(access)
    }

    /// The local owner, if this install has one.
    #[must_use]
    pub fn local_owner(&self) -> Option<UserId> {
        self.local_owner
    }

    /// Install the ADR-0041 owner device set. Until this is called no pair
    /// is owner-trusted (enrollment cannot be checked).
    pub fn install_device_store(&self, store: Arc<OwnerSyncStore>) {
        let mut slot = self
            .devices
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(store);
    }

    pub(crate) fn device_store(&self) -> Option<Arc<OwnerSyncStore>> {
        self.devices
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Install the shared user-key succession store for read-time lineage
    /// stance carry-over. Every clone sees it.
    pub fn install_succession_store(
        &self,
        store: Arc<std::sync::RwLock<crate::succession::SuccessionStore>>,
    ) {
        let mut slot = self
            .succession
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(store);
    }

    /// Install the shared user-key succession store together with its durable
    /// file path so inbound `x0x.revocation.v4` gossip persists atomically.
    pub fn install_succession_store_with_path(
        &self,
        store: Arc<std::sync::RwLock<crate::succession::SuccessionStore>>,
        path: std::path::PathBuf,
    ) {
        self.install_succession_store(store);
        let mut path_slot = self
            .succession_path
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *path_slot = Some(path);
    }

    pub(crate) fn succession_store(
        &self,
    ) -> Option<Arc<std::sync::RwLock<crate::succession::SuccessionStore>>> {
        self.succession
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn succession_path(&self) -> Option<std::path::PathBuf> {
        self.succession_path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether this node tracks `user_id` outside `SuccessionStore`: as the
    /// local owner (keypair or installed local owner cert) or as an active
    /// `Allowed`/`Blocked` entry in [`OwnerSyncStore::user_trust_index`].
    pub(crate) async fn tracks_user_for_succession(&self, user_id: &UserId) -> bool {
        if self.local_owner == Some(*user_id) {
            return true;
        }
        let cert_owner = self
            .local_owner_cert
            .read()
            .ok()
            .and_then(|slot| slot.as_ref().and_then(|c| c.user_id().ok()));
        if cert_owner == Some(*user_id) {
            return true;
        }
        if let Some(devices) = self.device_store() {
            let index = devices.user_trust_index().await;
            if matches!(
                index.get(&user_id.0),
                Some(
                    crate::user_trust::UserTrustState::Allowed { .. }
                        | crate::user_trust::UserTrustState::Blocked { .. }
                )
            ) {
                return true;
            }
        }
        false
    }

    fn owner_cert_allowed_by_succession(&self, owner: &UserId, cert: &AgentCertificate) -> bool {
        let slot = self
            .succession
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(store) = slot.as_ref() else {
            return true;
        };
        let guard = store
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.is_owner_cert_allowed(owner, cert)
    }

    fn certificate_chains_to_owner_checked(
        &self,
        owner: &UserId,
        agent_id: &AgentId,
        cert: &AgentCertificate,
        revoked: bool,
        now_unix: u64,
    ) -> bool {
        match cert.user_id() {
            Ok(cert_user) if cert_user == *owner => {}
            _ => return false,
        }
        if !self.owner_cert_allowed_by_succession(owner, cert) {
            return false;
        }
        crate::groups::owner_cert::verify_cert_against_owner(
            owner,
            &hex::encode(agent_id.as_bytes()),
            cert,
            revoked,
            now_unix,
        )
        .is_ok()
    }

    /// Whether the transport-authenticated `machine_id` is in this device's
    /// VERIFIED owner enrollment set (#1040): this install has an owner, the
    /// device set is installed, the machine is not in the ADR-0018
    /// revocation set, and its stored [`crate::owner_sync::OwnerEnrollment`]
    /// verifies against the local owner key and is current (not expired,
    /// not deleted). The enrollment is re-verified on every call
    /// ([`OwnerSyncStore::is_enrolled`]); there is no verification cache.
    ///
    /// This is a MACHINE-level fact. It admits nothing by itself; the only
    /// caller that turns it into admission is the accept loop's `SyncV1`
    /// branch for a machine with no known agent (and the matching outbound
    /// owner-sync dial). A non-enrolled machine costs a map lookup, never
    /// an ML-DSA verification.
    pub async fn is_enrolled_owner_machine(
        &self,
        revocation_set: &RwLock<RevocationSet>,
        machine_id: &MachineId,
    ) -> bool {
        let Some(owner) = self.local_owner else {
            return false;
        };
        let Some(devices) = self.device_store() else {
            return false;
        };
        {
            let revoked = revocation_set.read().await;
            if revoked.revocation_resync_required() || revoked.is_machine_revoked(machine_id) {
                return false;
            }
        }
        devices.is_enrolled(machine_id, &owner).await
    }

    /// Whether `machine_id` is in this owner's verified, current device
    /// roster (#1863). Unlike [`Self::is_enrolled_owner_machine`] it does
    /// not look at the revocation set: the revocation path asks it about a
    /// machine that is revoked. A machine that is not enrolled costs a map
    /// lookup.
    pub(crate) async fn machine_in_owner_roster(&self, machine_id: &MachineId) -> bool {
        let (Some(owner), Some(devices)) = (self.local_owner, self.device_store()) else {
            return false;
        };
        devices.is_enrolled(machine_id, &owner).await
    }

    /// Whether an explicit revocation record bars `sender` from reopening a
    /// corrupt carrier (#1116).
    ///
    /// The unknown-carrier hold does not count. A record for the agent, the
    /// authenticated machine, or that binding does. A busy binding lock
    /// fails closed.
    pub(crate) fn snapshot_sender_explicitly_revoked(
        &self,
        sender: &AgentId,
        revoked: &RevocationSet,
    ) -> bool {
        if revoked.is_agent_revoked(sender) {
            return true;
        }
        let Ok(bindings) = self.bindings.try_read() else {
            return true;
        };
        let Some(machine) = bindings.peek(sender).map(|binding| binding.machine_id) else {
            return false;
        };
        drop(bindings);
        revoked.is_machine_revoked(&machine) || revoked.is_binding_revoked(sender, &machine)
    }

    /// Whether `sender` may reopen a corrupt revocation carrier because its
    /// authenticated machine is enrolled to the local owner (#1116).
    ///
    /// The resync hold does not hide the owner's other machine. An explicit
    /// revocation of the agent, that machine, or the binding does. A busy
    /// lock, a missing binding, a missing owner, or an enrollment that is
    /// not current returns false.
    pub(crate) fn try_enrolled_snapshot_authority(
        &self,
        sender: &AgentId,
        revoked: &RevocationSet,
    ) -> bool {
        if self.snapshot_sender_explicitly_revoked(sender, revoked) {
            return false;
        }
        let Some(owner) = self.local_owner else {
            return false;
        };
        let Some(devices) = self.device_store() else {
            return false;
        };
        let Ok(bindings) = self.bindings.try_read() else {
            return false;
        };
        let Some(machine) = bindings.peek(sender).map(|binding| binding.machine_id) else {
            return false;
        };
        drop(bindings);
        let now_ms = self.now_unix_secs().saturating_mul(1000);
        devices.try_evidence_enrolled(&machine, &owner, now_ms) == Some(true)
    }

    /// Whether `(agent_id, machine_id)` is owner-trusted (module docs, 1–5).
    ///
    /// `machine_id` must be the transport-authenticated peer machine (the
    /// QUIC peer, or for gossip-DM exec the authenticated origin); it must
    /// equal the agent's authenticated binding.
    ///
    /// Cheap checks run first so a non-owner peer costs a cache lookup and
    /// a hash, never an ML-DSA verification. Each lock is taken in its own
    /// scope; none is held across another lock or the enrollment check.
    ///
    /// Admission may block briefly on a ready evidence store. Reauth must
    /// call `is_owner_trusted_with` with `nonblocking_evidence`.
    pub async fn is_owner_trusted(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> bool {
        self.is_owner_trusted_with(discovery_cache, revocation_set, agent_id, machine_id, false)
            .await
    }

    /// [`Self::is_owner_trusted`]; with `nonblocking_evidence` the ADR 0089
    /// fallback uses [`EvidenceRuntime::try_usable`] so a contended store
    /// reads as no evidence (fail closed). Reauth needs this: ADR-0074 §4's
    /// five-second bound cannot interrupt a synchronous `usable()` wait.
    /// Gates that must surface Busy use [`Self::is_owner_trusted_nonblocking`].
    pub(crate) async fn is_owner_trusted_with(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        nonblocking_evidence: bool,
    ) -> bool {
        if nonblocking_evidence {
            match self
                .is_owner_trusted_nonblocking(discovery_cache, revocation_set, agent_id, machine_id)
                .await
            {
                NonblockingEval::Done(trusted) => trusted,
                NonblockingEval::Busy => false,
            }
        } else {
            match self
                .is_owner_trusted_eval(
                    discovery_cache,
                    revocation_set,
                    agent_id,
                    machine_id,
                    false,
                    false,
                )
                .await
            {
                NonblockingEval::Done(trusted) => trusted,
                NonblockingEval::Busy => false,
            }
        }
    }

    /// Nonblocking owner-trust probe for local-authority gates/reauth.
    pub(crate) async fn is_owner_trusted_nonblocking(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> NonblockingEval<bool> {
        self.is_owner_trusted_eval(
            discovery_cache,
            revocation_set,
            agent_id,
            machine_id,
            true,
            false,
        )
        .await
    }

    /// Cheap in-memory check for whether `(agent_id, machine_id)` is a cached
    /// same-owner peer (no blocking evidence read, no grant scan).
    pub async fn is_cached_same_owner(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        origin_authenticated: bool,
    ) -> bool {
        let Some(owner) = self.local_owner else {
            return false;
        };
        let Some(devices) = self.device_store() else {
            return false;
        };
        if !origin_authenticated {
            match crate::dm_inbox::authenticated_machine_binding(&self.bindings, agent_id).await {
                Some(bound) if bound == *machine_id => {}
                _ => return false,
            }
        }
        let cert = {
            let cache = discovery_cache.read().await;
            cache
                .get(agent_id)
                .and_then(|entry| entry.agent_certificate.clone())
        };
        let Some(cert) = cert else {
            return false;
        };
        let revoked = {
            let revoked = revocation_set.read().await;
            revoked.revocation_resync_required()
                || revoked.is_agent_revoked(agent_id)
                || revoked.is_machine_revoked(machine_id)
                || revoked.is_binding_revoked(agent_id, machine_id)
        };
        if !self.certificate_chains_to_owner_checked(
            &owner,
            agent_id,
            &cert,
            revoked,
            self.now_unix_secs(),
        ) {
            return false;
        }
        devices.is_enrolled(machine_id, &owner).await
    }

    /// Enrolment-free pre-decrypt DM rate-limit exemption check for
    /// `(agent_id, machine_id)`. Requires agent↔machine attestation (binding
    /// or usable evidence) so a spoofed `agent_id` cannot bypass the limiter.
    pub(crate) async fn is_cached_same_owner_dm(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> bool {
        let now_secs = self.now_unix_secs();
        let now_ms = now_secs.saturating_mul(1000);
        let (owner, revoked) = {
            let revoked_guard = revocation_set.read().await;
            if revoked_guard.revocation_resync_required() {
                return false;
            }
            let Some(owner) = self.effective_dm_owner(&revoked_guard, now_secs) else {
                return false;
            };
            let revoked = revoked_guard.is_agent_revoked(agent_id)
                || revoked_guard.is_machine_revoked(machine_id)
                || revoked_guard.is_binding_revoked(agent_id, machine_id);
            (owner, revoked)
        };
        if revoked {
            return false;
        }
        if let Some(devices) = self.device_store() {
            if devices.has_unenroll_tombstone(machine_id).await
                && !devices.is_enrolled(machine_id, &owner).await
            {
                return false;
            }
        }
        let mut evidence_cert = None;
        let mut evidence_checked = false;
        match crate::dm_inbox::authenticated_machine_binding(&self.bindings, agent_id).await {
            Some(bound) if bound == *machine_id => {}
            Some(_) => return false,
            None => {
                evidence_checked = true;
                match self.evidence() {
                    Some(runtime) if runtime.ready_now() => {
                        match runtime.try_usable(*agent_id, *machine_id, now_ms) {
                            Ok(Some(view)) => {
                                evidence_cert = view.certificate.clone();
                            }
                            Ok(None) | Err(()) => return false,
                        }
                    }
                    _ => return false,
                }
            }
        }
        let cert = {
            let cache = discovery_cache.read().await;
            cache
                .get(agent_id)
                .and_then(|entry| entry.agent_certificate.clone())
        }
        .or(evidence_cert);
        let cert = match cert {
            Some(cert) => Some(cert),
            None if evidence_checked => None,
            None => self.evidence().and_then(|runtime| {
                runtime
                    .ready_now()
                    .then(|| runtime.try_usable(*agent_id, *machine_id, now_ms).ok())
                    .flatten()
                    .flatten()
                    .and_then(|view| view.certificate.clone())
            }),
        };
        let Some(cert) = cert else {
            return false;
        };
        self.certificate_chains_to_owner_checked(&owner, agent_id, &cert, false, now_secs)
    }

    /// Evaluate whether `(agent_id, machine_id)` is a same-owner peer for DM
    /// acceptance on the strength of a valid, unexpired owner certificate
    /// (without requiring `OwnerEnrollment` / rule 5). Never replaces
    /// `is_owner_trusted_eval` for exec, connect, sync, or harness wake.
    pub(crate) async fn is_same_owner_certified_dm_eval(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        origin_authenticated: bool,
    ) -> NonblockingEval<bool> {
        let now_secs = self.now_unix_secs();
        let now_ms = now_secs.saturating_mul(1000);
        let owner = {
            let revoked_guard = revocation_set.read().await;
            if revoked_guard.revocation_resync_required() {
                return NonblockingEval::Done(false);
            }
            let Some(owner) = self.effective_dm_owner(&revoked_guard, now_secs) else {
                return NonblockingEval::Done(false);
            };
            if revoked_guard.is_agent_revoked(agent_id)
                || revoked_guard.is_machine_revoked(machine_id)
                || revoked_guard.is_binding_revoked(agent_id, machine_id)
            {
                return NonblockingEval::Done(false);
            }
            owner
        };
        if let Some(devices) = self.device_store() {
            if devices.has_unenroll_tombstone(machine_id).await
                && !devices.is_enrolled(machine_id, &owner).await
            {
                return NonblockingEval::Done(false);
            }
        }
        let usable_view =
            |runtime: &crate::peer_evidence::EvidenceRuntime| -> NonblockingEval<Option<_>> {
                if !runtime.ready_now() {
                    return NonblockingEval::Busy;
                }
                match runtime.try_usable(*agent_id, *machine_id, now_ms) {
                    Ok(view) => NonblockingEval::Done(view),
                    Err(()) => NonblockingEval::Busy,
                }
            };
        let mut evidence_cert = None;
        if !origin_authenticated {
            match crate::dm_inbox::authenticated_machine_binding(&self.bindings, agent_id).await {
                Some(bound) if bound == *machine_id => {}
                None => match self.evidence().map(|e| usable_view(&e)) {
                    None | Some(NonblockingEval::Done(None)) => {
                        return NonblockingEval::Done(false);
                    }
                    Some(NonblockingEval::Busy) => return NonblockingEval::Busy,
                    Some(NonblockingEval::Done(Some(view))) => {
                        evidence_cert = view.certificate.clone();
                    }
                },
                _ => return NonblockingEval::Done(false),
            }
        }
        let cert = {
            let cache = discovery_cache.read().await;
            cache
                .get(agent_id)
                .and_then(|entry| entry.agent_certificate.clone())
        }
        .or(evidence_cert);
        let cert = match cert {
            Some(cert) => Some(cert),
            None => match self.evidence().map(|e| usable_view(&e)) {
                None => None,
                Some(NonblockingEval::Busy) => return NonblockingEval::Busy,
                Some(NonblockingEval::Done(view)) => view.and_then(|v| v.certificate.clone()),
            },
        };
        let Some(cert) = cert else {
            return NonblockingEval::Done(false);
        };
        let revoked = {
            let revoked = revocation_set.read().await;
            revoked.revocation_resync_required()
                || revoked.is_agent_revoked(agent_id)
                || revoked.is_machine_revoked(machine_id)
                || revoked.is_binding_revoked(agent_id, machine_id)
        };
        NonblockingEval::Done(
            self.certificate_chains_to_owner_checked(&owner, agent_id, &cert, revoked, now_secs),
        )
    }

    /// The machine that an authority store names for `agent_id`: its
    /// authenticated binding or, when it has none, its usable ADR 0089
    /// evidence record. A restart empties the bindings and keeps the
    /// evidence. The discovery cache is announce-only and is not read.
    ///
    /// The result is a candidate and grants nothing: the caller still
    /// evaluates the pair. `Busy` while the evidence store is loading or
    /// contended.
    pub(crate) async fn try_authority_machine(
        &self,
        agent_id: &AgentId,
    ) -> NonblockingEval<Option<MachineId>> {
        let bound = self.bindings.read().await.peek(agent_id);
        if let Some(binding) = bound {
            return NonblockingEval::Done(Some(binding.machine_id));
        }
        self.try_evidence_machine(agent_id)
    }

    /// The evidence half of [`Self::try_authority_machine`], for a caller whose
    /// bound machine is revoked or moved.
    pub(crate) fn try_evidence_machine(
        &self,
        agent_id: &AgentId,
    ) -> NonblockingEval<Option<MachineId>> {
        let Some(runtime) = self.evidence() else {
            return NonblockingEval::Done(None);
        };
        if !runtime.ready_now() {
            return NonblockingEval::Busy;
        }
        let now_ms = self.now_unix_secs().saturating_mul(1000);
        match runtime.try_usable_agent(*agent_id, now_ms) {
            Ok(view) => NonblockingEval::Done(view.map(|view| view.announcement.machine_id)),
            Err(()) => NonblockingEval::Busy,
        }
    }

    /// #2913: the pairing that a usable ADR 0089 record gives for `agent`,
    /// for the call gates when the discovery cache has no entry for it.
    /// `None` when there is no such record, the store cannot answer in time,
    /// or a live binding names another machine.
    pub(crate) async fn evidence_pairing(&self, agent: &AgentId) -> Option<EvidencePairing> {
        let (runtime, deadline) = self.evidence_reader().await?;
        let view = runtime
            .usable_before(*agent, None, deadline)
            .await
            .ok()
            .flatten()?;
        self.live_checked_pairing(&view).await
    }

    /// #2913: every agent that ADR 0089 records place on `machine`, with its
    /// certificate expiry, when `caller` has a usable record there. Revoked
    /// and expired co-residents are included, so the gate can deny on them
    /// (#192). Empty when the store cannot give a complete answer.
    pub(crate) async fn evidence_agents_on_machine(
        &self,
        caller: &AgentId,
        machine: &MachineId,
    ) -> Vec<(AgentId, Option<u64>)> {
        let Some((runtime, deadline)) = self.evidence_reader().await else {
            return Vec::new();
        };
        let views = runtime
            .residents_with_before(*caller, *machine, deadline)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut agents = Vec::with_capacity(views.len());
        for view in views {
            if let Some(pairing) = self.live_checked_pairing(&view).await {
                agents.push((view.announcement.agent_id, pairing.cert_not_after));
            }
        }
        agents
    }

    /// The loaded evidence store and the deadline for one read of it. The
    /// wait for the startup load spends the same [`CALL_EVIDENCE_BUDGET`].
    async fn evidence_reader(
        &self,
    ) -> Option<(
        Arc<crate::peer_evidence::EvidenceRuntime>,
        tokio::time::Instant,
    )> {
        let runtime = self.evidence()?;
        let deadline = tokio::time::Instant::now() + CALL_EVIDENCE_BUDGET;
        let loaded = tokio::time::timeout_at(deadline, runtime.wait(0)).await;
        (loaded == Ok(true)).then_some((runtime, deadline))
    }

    /// `view`'s pairing with the earliest certificate expiry known for it, or
    /// `None` when a live binding names another machine: a live source always
    /// wins over the stored record.
    async fn live_checked_pairing(
        &self,
        view: &crate::peer_evidence::EvidenceView,
    ) -> Option<EvidencePairing> {
        let agent = &view.announcement.agent_id;
        let machine = view.announcement.machine_id;
        let attested = self.bindings.read().await.peek(agent);
        let announced = match self.announced_bindings() {
            Some(store) => store.read().await.peek(agent),
            None => None,
        };
        if crate::identity_authority::authority_machine(announced, attested)
            .is_some_and(|bound| bound != machine)
        {
            return None;
        }
        let cert_not_after = [announced, attested]
            .into_iter()
            .flatten()
            .filter(|binding| binding.machine_id == machine)
            .filter_map(|binding| binding.cert_not_after)
            .chain(
                view.certificate
                    .as_ref()
                    .and_then(AgentCertificate::not_after),
            )
            .min();
        Some(EvidencePairing {
            machine,
            cert_not_after,
        })
    }

    /// Look up and verify the sender's `AgentCertificate` from
    /// `discovery_cache`, falling back to `EvidenceRuntime::try_usable`
    /// (non-blocking budget). Returns `NonblockingEval::Busy` when the
    /// evidence runtime is contended so callers can withhold rather than
    /// permanently refusing as unverified.
    pub(crate) async fn try_verified_sender_owner(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> NonblockingEval<Option<UserId>> {
        match self
            .try_owner_certificate(discovery_cache, revocation_set, agent_id, machine_id)
            .await
        {
            NonblockingEval::Done(OwnerCertificate::Valid(owner)) => {
                NonblockingEval::Done(Some(owner))
            }
            NonblockingEval::Done(OwnerCertificate::Missing | OwnerCertificate::Invalid) => {
                NonblockingEval::Done(None)
            }
            NonblockingEval::Busy => NonblockingEval::Busy,
        }
    }

    /// As [`Self::try_verified_sender_owner`], but keeps a missing certificate
    /// apart from one that does not hold. Unknown revocations count as invalid.
    pub(crate) async fn try_owner_certificate(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> NonblockingEval<OwnerCertificate> {
        if revocation_set.read().await.revocation_resync_required() {
            return NonblockingEval::Done(OwnerCertificate::Invalid);
        }
        let now_secs = self.now_unix_secs();
        let now_ms = now_secs.saturating_mul(1000);
        let cert = {
            let cache = discovery_cache.read().await;
            cache
                .get(agent_id)
                .and_then(|entry| entry.agent_certificate.clone())
        };
        let cert = match cert {
            Some(cert) => Some(cert),
            None => match self.evidence() {
                Some(runtime) if !runtime.ready_now() => return NonblockingEval::Busy,
                Some(runtime) => match runtime.try_usable(*agent_id, *machine_id, now_ms) {
                    Ok(Some(view)) => view.certificate.clone(),
                    Ok(None) => None,
                    Err(()) => return NonblockingEval::Busy,
                },
                None => None,
            },
        };
        let Some(cert) = cert else {
            return NonblockingEval::Done(OwnerCertificate::Missing);
        };
        let Ok(cert_user) = cert.user_id() else {
            return NonblockingEval::Done(OwnerCertificate::Invalid);
        };
        let revoked = {
            let revoked = revocation_set.read().await;
            revoked.revocation_resync_required()
                || revoked.is_agent_revoked(agent_id)
                || revoked.is_machine_revoked(machine_id)
                || revoked.is_binding_revoked(agent_id, machine_id)
        };
        if self.certificate_chains_to_owner_checked(&cert_user, agent_id, &cert, revoked, now_secs)
        {
            NonblockingEval::Done(OwnerCertificate::Valid(cert_user))
        } else {
            NonblockingEval::Done(OwnerCertificate::Invalid)
        }
    }

    /// Convenience wrapper over `Self::try_verified_sender_owner` that maps
    /// `Busy` to `None`.
    pub async fn verified_sender_owner(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> Option<UserId> {
        match self
            .try_verified_sender_owner(discovery_cache, revocation_set, agent_id, machine_id)
            .await
        {
            NonblockingEval::Done(owner) => owner,
            NonblockingEval::Busy => None,
        }
    }

    /// Evaluate synced per-human trust (#2472) for an inbound DM sender.
    ///
    /// Calls [`crate::user_trust::evaluate`] over the winning records in the
    /// installed [`OwnerSyncStore`] and freshly verified certificate evidence
    /// from [`Self::try_verified_sender_owner`]. Absent `owner_sync` or an
    /// index with no active `Allowed`/`Blocked` entries returns `FallThrough`
    /// without touching evidence; `Trusted` contacts skip evidence when no
    /// human is `Blocked`. `Accept` additionally requires a proven
    /// `(agent_id, machine_id)` pair when `per_agent != PerAgentTrust::Allowed`.
    pub(crate) async fn evaluate_user_trust_dm(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        per_agent: crate::user_trust::PerAgentTrust,
        origin_authenticated: bool,
    ) -> NonblockingEval<crate::user_trust::UserTrustDecision> {
        use crate::user_trust::{
            evaluate as evaluate_user_trust, PerAgentTrust, UserTrustDecision, UserTrustIndex,
            UserTrustState,
        };

        if per_agent == PerAgentTrust::Blocked {
            return NonblockingEval::Done(evaluate_user_trust(
                per_agent,
                None,
                &UserTrustIndex::new(),
            ));
        }
        let Some(devices) = self.device_store() else {
            return NonblockingEval::Done(UserTrustDecision::FallThrough);
        };
        let index = devices.user_trust_index().await;
        let has_blocked = index
            .values()
            .any(|state| matches!(state, UserTrustState::Blocked { .. }));
        let has_allowed = index
            .values()
            .any(|state| matches!(state, UserTrustState::Allowed { .. }));
        if !has_blocked && !has_allowed {
            return NonblockingEval::Done(UserTrustDecision::FallThrough);
        }
        if per_agent == PerAgentTrust::Allowed && !has_blocked {
            return NonblockingEval::Done(UserTrustDecision::FallThrough);
        }
        let verified_owner = match self
            .try_verified_sender_owner(discovery_cache, revocation_set, agent_id, machine_id)
            .await
        {
            NonblockingEval::Done(owner) => owner,
            NonblockingEval::Busy => return NonblockingEval::Busy,
        };
        let decision =
            self.resolve_user_trust_decision(per_agent, verified_owner, &index, has_blocked);
        if decision != UserTrustDecision::Accept || per_agent == PerAgentTrust::Allowed {
            return NonblockingEval::Done(decision);
        }
        if !origin_authenticated {
            match crate::dm_inbox::authenticated_machine_binding(&self.bindings, agent_id).await {
                Some(bound) if bound == *machine_id => {}
                Some(_) => return NonblockingEval::Done(UserTrustDecision::FallThrough),
                None => {
                    let Some(runtime) = self.evidence() else {
                        return NonblockingEval::Done(UserTrustDecision::FallThrough);
                    };
                    if !runtime.ready_now() {
                        return NonblockingEval::Busy;
                    }
                    let now_ms = self.now_unix_secs().saturating_mul(1000);
                    match runtime.try_usable(*agent_id, *machine_id, now_ms) {
                        Ok(Some(_)) => {}
                        Ok(None) => return NonblockingEval::Done(UserTrustDecision::FallThrough),
                        Err(()) => return NonblockingEval::Busy,
                    }
                }
            }
        }
        NonblockingEval::Done(UserTrustDecision::Accept)
    }

    fn resolve_user_trust_decision(
        &self,
        per_agent: crate::user_trust::PerAgentTrust,
        verified_owner: Option<UserId>,
        index: &crate::user_trust::UserTrustIndex,
        has_blocked: bool,
    ) -> crate::user_trust::UserTrustDecision {
        use crate::user_trust::{
            evaluate as evaluate_user_trust, PerAgentTrust, UserTrustDecision, UserTrustState,
            VerifiedCertEvidence,
        };
        use x0x_identity::user_key_link::Stance;

        if per_agent == PerAgentTrust::Blocked {
            return UserTrustDecision::Reject;
        }
        if let Some(owner) = verified_owner {
            if let Some(succession) = self.succession_store() {
                let guard = succession
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(resolved) = guard.resolve_user_stance_with(&owner, has_blocked, || {
                    index
                        .values()
                        .filter_map(|state| match state {
                            UserTrustState::Allowed { user_id, .. } => {
                                Some((UserId(*user_id), Stance::Allow))
                            }
                            UserTrustState::Blocked { user_id, .. } => {
                                Some((UserId(*user_id), Stance::Block))
                            }
                            UserTrustState::Removed { .. } => None,
                        })
                        .collect()
                }) {
                    return match resolved {
                        Some(Stance::Block) => UserTrustDecision::Reject,
                        Some(Stance::Allow) => UserTrustDecision::Accept,
                        Some(Stance::Disclose) | None => UserTrustDecision::FallThrough,
                    };
                }
            }
        }
        let evidence = verified_owner.map(|uid| VerifiedCertEvidence { user_id: uid.0 });
        evaluate_user_trust(per_agent, evidence.as_ref(), index)
    }

    /// Whether `owner` or any key in its verified succession lineage is
    /// blocked in the installed [`OwnerSyncStore`]'s user-trust index.
    pub(crate) async fn is_user_blocked_in_lineage(&self, owner: &UserId) -> bool {
        let Some(devices) = self.device_store() else {
            return false;
        };
        let index = devices.user_trust_index().await;
        let has_blocked = index
            .values()
            .any(|state| matches!(state, crate::user_trust::UserTrustState::Blocked { .. }));
        if !has_blocked {
            return false;
        }
        self.resolve_user_trust_decision(
            crate::user_trust::PerAgentTrust::Unknown,
            Some(*owner),
            &index,
            has_blocked,
        ) == crate::user_trust::UserTrustDecision::Reject
    }

    /// Whether a local DM-allow record admits direct messages from
    /// `(agent_id, machine_id)`.
    ///
    /// The pair must be proven the way a ShareGrant holder's is: an
    /// authenticated origin, binding or usable evidence. A block, a pin
    /// mismatch or a revocation wins, and the record's owner must be the
    /// agent's verified owner now.
    pub(crate) async fn local_dm_allow_eval(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        origin_authenticated: bool,
    ) -> NonblockingEval<bool> {
        let Some(record) = contact_store.read().await.dm_allow(agent_id) else {
            return NonblockingEval::Done(false);
        };
        if !origin_authenticated {
            match crate::dm_inbox::authenticated_machine_binding(&self.bindings, agent_id).await {
                Some(bound) if bound == *machine_id => {}
                Some(_) => return NonblockingEval::Done(false),
                None => {
                    let Some(runtime) = self.evidence() else {
                        return NonblockingEval::Done(false);
                    };
                    if !runtime.ready_now() {
                        return NonblockingEval::Busy;
                    }
                    let now_ms = self.now_unix_secs().saturating_mul(1000);
                    match runtime.try_usable(*agent_id, *machine_id, now_ms) {
                        Ok(Some(_)) => {}
                        Ok(None) => return NonblockingEval::Done(false),
                        Err(()) => return NonblockingEval::Busy,
                    }
                }
            }
        }
        if let Some(owner) = record.owner {
            match self
                .try_verified_sender_owner(discovery_cache, revocation_set, agent_id, machine_id)
                .await
            {
                NonblockingEval::Done(Some(current)) if current == owner => {}
                NonblockingEval::Done(_) => return NonblockingEval::Done(false),
                NonblockingEval::Busy => return NonblockingEval::Busy,
            }
        }
        {
            let revoked = revocation_set.read().await;
            if revoked.revocation_resync_required()
                || revoked.is_agent_revoked(agent_id)
                || revoked.is_machine_revoked(machine_id)
                || revoked.is_binding_revoked(agent_id, machine_id)
            {
                return NonblockingEval::Done(false);
            }
        }
        // Last contact read, as in `evaluate_pair`: a block, a re-pin or a
        // removal that landed during the checks above wins.
        let contacts = contact_store.read().await;
        let decision = TrustEvaluator::new(&contacts).evaluate(&TrustContext {
            agent_id,
            machine_id,
        });
        NonblockingEval::Done(
            !matches!(
                decision,
                TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
            ) && contacts.dm_allow(agent_id) == Some(record),
        )
    }

    /// Like [`Self::evaluate_pair`], but when `origin_authenticated` is true
    /// (a freshly attested DM envelope or verified raw-QUIC transport binding),
    /// the authenticated origin satisfies the binding check even if the binding
    /// cache has not yet recorded `(agent_id, machine_id)`. Propagates
    /// [`NonblockingEval::Busy`] when the evidence runtime is contended.
    pub(crate) async fn evaluate_pair_with_origin_eval(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        origin_authenticated: bool,
    ) -> NonblockingEval<PairTrust> {
        self.evaluate_pair_eval(
            contact_store,
            discovery_cache,
            revocation_set,
            agent_id,
            machine_id,
            true,
            origin_authenticated,
        )
        .await
    }

    /// Like `Self::evaluate_pair_with_origin_eval`, falling back to the
    /// contact store on `Busy`.
    pub async fn evaluate_pair_with_origin(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        origin_authenticated: bool,
    ) -> PairTrust {
        match self
            .evaluate_pair_with_origin_eval(
                contact_store,
                discovery_cache,
                revocation_set,
                agent_id,
                machine_id,
                origin_authenticated,
            )
            .await
        {
            NonblockingEval::Done(pair) => pair,
            NonblockingEval::Busy => {
                let ctx = TrustContext {
                    agent_id,
                    machine_id,
                };
                let decision = {
                    let contacts = contact_store.read().await;
                    TrustEvaluator::new(&contacts).evaluate(&ctx)
                };
                PairTrust {
                    decision,
                    owner_trusted: false,
                }
            }
        }
    }

    async fn is_owner_trusted_eval(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        nonblocking_evidence: bool,
        origin_authenticated: bool,
    ) -> NonblockingEval<bool> {
        let Some(owner) = self.local_owner else {
            return NonblockingEval::Done(false);
        };
        let Some(devices) = self.device_store() else {
            return NonblockingEval::Done(false);
        };
        if revocation_set.read().await.revocation_resync_required() {
            return NonblockingEval::Done(false);
        }
        let now_ms = self.now_unix_secs().saturating_mul(1000);
        // Contended try_usable → Busy (gates); bool API maps Busy → false.
        // Reauth cannot block here: ADR-0074 §4's bound uses timeout_at,
        // which does not interrupt a synchronous usable().
        let usable_view =
            |runtime: &crate::peer_evidence::EvidenceRuntime| -> NonblockingEval<Option<_>> {
                if nonblocking_evidence {
                    if !runtime.ready_now() {
                        return NonblockingEval::Busy;
                    }
                    match runtime.try_usable(*agent_id, *machine_id, now_ms) {
                        Ok(view) => NonblockingEval::Done(view),
                        Err(()) => NonblockingEval::Busy,
                    }
                } else {
                    NonblockingEval::Done(runtime.usable(*agent_id, *machine_id, now_ms))
                }
            };
        if !origin_authenticated {
            match crate::dm_inbox::authenticated_machine_binding(&self.bindings, agent_id).await {
                Some(bound) if bound == *machine_id => {}
                None => match self.evidence().map(|e| usable_view(&e)) {
                    None => return NonblockingEval::Done(false),
                    Some(NonblockingEval::Busy) => return NonblockingEval::Busy,
                    Some(NonblockingEval::Done(None)) => return NonblockingEval::Done(false),
                    Some(NonblockingEval::Done(Some(_))) => {}
                },
                _ => return NonblockingEval::Done(false),
            }
        }
        let cert = {
            let cache = discovery_cache.read().await;
            cache
                .get(agent_id)
                .and_then(|entry| entry.agent_certificate.clone())
        };
        let cert = match cert {
            Some(cert) => Some(cert),
            None => match self.evidence().map(|e| usable_view(&e)) {
                None => None,
                Some(NonblockingEval::Busy) => return NonblockingEval::Busy,
                Some(NonblockingEval::Done(view)) => view.and_then(|v| v.certificate.clone()),
            },
        };
        let Some(cert) = cert else {
            return NonblockingEval::Done(false);
        };
        let revoked = {
            let revoked = revocation_set.read().await;
            revoked.revocation_resync_required()
                || revoked.is_agent_revoked(agent_id)
                || revoked.is_machine_revoked(machine_id)
                || revoked.is_binding_revoked(agent_id, machine_id)
        };
        if !self.certificate_chains_to_owner_checked(
            &owner,
            agent_id,
            &cert,
            revoked,
            self.now_unix_secs(),
        ) {
            return NonblockingEval::Done(false);
        }
        NonblockingEval::Done(devices.is_enrolled(machine_id, &owner).await)
    }

    /// Read-only four-outcome own-machine trust check for contact display
    /// naming (#2977). Keeps `is_owner_trusted_eval` and all trust gates
    /// untouched while distinguishing absent evidence from a definite negative.
    pub(crate) async fn own_machine_trust_eval(
        &self,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> OwnMachineOutcome {
        let Some(owner) = self.local_owner else {
            return OwnMachineOutcome::DefiniteNegative;
        };
        let Some(devices) = self.device_store() else {
            return OwnMachineOutcome::DefiniteNegative;
        };
        {
            let revoked = revocation_set.read().await;
            if revoked.revocation_resync_required()
                || revoked.is_agent_revoked(agent_id)
                || revoked.is_machine_revoked(machine_id)
                || revoked.is_binding_revoked(agent_id, machine_id)
            {
                return OwnMachineOutcome::DefiniteNegative;
            }
        }
        if !devices.is_enrolled(machine_id, &owner).await {
            return OwnMachineOutcome::DefiniteNegative;
        }
        let attested = self.bindings.read().await.peek(agent_id);
        let announced = match self.announced_bindings() {
            Some(store) => store.read().await.peek(agent_id),
            None => None,
        };
        if crate::identity_authority::authority_machine(announced, attested)
            .is_some_and(|bound| bound != *machine_id)
        {
            return OwnMachineOutcome::DefiniteNegative;
        }
        let now_secs = self.now_unix_secs();
        let now_ms = now_secs.saturating_mul(1000);
        let cached_cert = {
            let cache = discovery_cache.read().await;
            cache
                .get(agent_id)
                .and_then(|entry| entry.agent_certificate.clone())
        };
        if let Some(ref cert) = cached_cert {
            if !self.certificate_chains_to_owner_checked(&owner, agent_id, cert, false, now_secs) {
                return OwnMachineOutcome::DefiniteNegative;
            }
        }
        let mut evidence_view: Option<Arc<crate::peer_evidence::EvidenceView>> = None;
        let mut evidence_checked = false;
        match attested.map(|b| b.machine_id) {
            Some(bound) if bound == *machine_id => {}
            Some(_) => return OwnMachineOutcome::DefiniteNegative,
            None => {
                evidence_checked = true;
                match self.evidence() {
                    None => return OwnMachineOutcome::Absent,
                    Some(runtime) => {
                        match runtime.try_usable_classified(*agent_id, *machine_id, now_ms) {
                            crate::peer_evidence::TryUsableOutcome::Usable(view) => {
                                evidence_view = Some(view);
                            }
                            crate::peer_evidence::TryUsableOutcome::Missing => {
                                return OwnMachineOutcome::Absent;
                            }
                            crate::peer_evidence::TryUsableOutcome::DefiniteNegative => {
                                return OwnMachineOutcome::DefiniteNegative;
                            }
                            crate::peer_evidence::TryUsableOutcome::Busy => {
                                return OwnMachineOutcome::Busy;
                            }
                        }
                    }
                }
            }
        }
        let cert = match cached_cert {
            Some(cert) => Some(cert),
            None if evidence_checked => evidence_view.and_then(|v| v.certificate.clone()),
            None => match self.evidence() {
                None => None,
                Some(runtime) => {
                    match runtime.try_usable_classified(*agent_id, *machine_id, now_ms) {
                        crate::peer_evidence::TryUsableOutcome::Usable(view) => {
                            view.certificate.clone()
                        }
                        crate::peer_evidence::TryUsableOutcome::Missing => None,
                        crate::peer_evidence::TryUsableOutcome::DefiniteNegative => {
                            return OwnMachineOutcome::DefiniteNegative;
                        }
                        crate::peer_evidence::TryUsableOutcome::Busy => {
                            return OwnMachineOutcome::Busy;
                        }
                    }
                }
            },
        };
        let Some(cert) = cert else {
            return OwnMachineOutcome::Absent;
        };
        let revoked = {
            let revoked = revocation_set.read().await;
            revoked.revocation_resync_required()
                || revoked.is_agent_revoked(agent_id)
                || revoked.is_machine_revoked(machine_id)
                || revoked.is_binding_revoked(agent_id, machine_id)
        };
        if !self.certificate_chains_to_owner_checked(&owner, agent_id, &cert, revoked, now_secs) {
            return OwnMachineOutcome::DefiniteNegative;
        }
        OwnMachineOutcome::Trusted {
            cert_not_after: cert.not_after(),
        }
    }

    /// Whether a live authority binding places `agent_id` on a machine other
    /// than `expected`. Used to reject stale own-machine hints on `Busy`.
    pub(crate) async fn authority_binds_other_machine(
        &self,
        agent_id: &AgentId,
        expected: &MachineId,
    ) -> bool {
        let attested = self.bindings.read().await.peek(agent_id);
        let announced = match self.announced_bindings() {
            Some(store) => store.read().await.peek(agent_id),
            None => None,
        };
        if attested.is_some_and(|b| b.machine_id != *expected) {
            return true;
        }
        crate::identity_authority::authority_machine(announced, attested)
            .is_some_and(|bound| bound != *expected)
    }

    /// Evaluate trust for a pair with the owner-trust input applied, in the
    /// ADR-0070 §1 order: `Blocked` → machine-pin mismatch → owner trust →
    /// contact rules. (Revocation is checked by the owner-trust test itself
    /// and, independently, by every gate that calls this.)
    ///
    /// Owner trust is computed only when the contact rules did not already
    /// reject the pair. The final decision is taken under a fresh contact
    /// read, so a `Blocked` written while owner trust was being checked
    /// still wins.
    pub async fn evaluate_pair(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> PairTrust {
        self.evaluate_pair_with(
            contact_store,
            discovery_cache,
            revocation_set,
            agent_id,
            machine_id,
            false,
        )
        .await
    }

    /// [`Self::evaluate_pair`]; with `nonblocking_evidence` owner-trust's
    /// evidence fallback never blocks (ADR-0074 §4 reauth). Contended
    /// evidence maps to `owner_trusted = false`; gates use
    /// [`Self::evaluate_pair_nonblocking`] for Busy.
    pub(crate) async fn evaluate_pair_with(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        nonblocking_evidence: bool,
    ) -> PairTrust {
        if nonblocking_evidence {
            match self
                .evaluate_pair_nonblocking(
                    contact_store,
                    discovery_cache,
                    revocation_set,
                    agent_id,
                    machine_id,
                )
                .await
            {
                NonblockingEval::Done(pair) => pair,
                NonblockingEval::Busy => {
                    let ctx = TrustContext {
                        agent_id,
                        machine_id,
                    };
                    let decision = {
                        let contacts = contact_store.read().await;
                        TrustEvaluator::new(&contacts).evaluate(&ctx)
                    };
                    PairTrust {
                        decision,
                        owner_trusted: false,
                    }
                }
            }
        } else {
            match self
                .evaluate_pair_eval(
                    contact_store,
                    discovery_cache,
                    revocation_set,
                    agent_id,
                    machine_id,
                    false,
                    false,
                )
                .await
            {
                NonblockingEval::Done(pair) => pair,
                NonblockingEval::Busy => PairTrust {
                    decision: TrustDecision::Unknown,
                    owner_trusted: false,
                },
            }
        }
    }

    /// Nonblocking pair eval for local-authority gates/reauth.
    pub(crate) async fn evaluate_pair_nonblocking(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
    ) -> NonblockingEval<PairTrust> {
        self.evaluate_pair_eval(
            contact_store,
            discovery_cache,
            revocation_set,
            agent_id,
            machine_id,
            true,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn evaluate_pair_eval(
        &self,
        contact_store: &RwLock<ContactStore>,
        discovery_cache: &RwLock<HashMap<AgentId, DiscoveredAgent>>,
        revocation_set: &RwLock<RevocationSet>,
        agent_id: &AgentId,
        machine_id: &MachineId,
        nonblocking_evidence: bool,
        origin_authenticated: bool,
    ) -> NonblockingEval<PairTrust> {
        let ctx = TrustContext {
            agent_id,
            machine_id,
        };
        let base = {
            let contacts = contact_store.read().await;
            TrustEvaluator::new(&contacts).evaluate(&ctx)
        };
        if matches!(
            base,
            TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
        ) {
            return NonblockingEval::Done(PairTrust {
                decision: base,
                owner_trusted: false,
            });
        }
        let owner_trusted = match self
            .is_owner_trusted_eval(
                discovery_cache,
                revocation_set,
                agent_id,
                machine_id,
                nonblocking_evidence,
                origin_authenticated,
            )
            .await
        {
            NonblockingEval::Busy => return NonblockingEval::Busy,
            NonblockingEval::Done(trusted) => trusted,
        };
        if !owner_trusted {
            return NonblockingEval::Done(PairTrust {
                decision: base,
                owner_trusted: false,
            });
        }
        let decision = {
            let contacts = contact_store.read().await;
            TrustEvaluator::new(&contacts)
                .with_owner_trust(true)
                .evaluate(&ctx)
        };
        NonblockingEval::Done(PairTrust {
            decision,
            owner_trusted: !matches!(
                decision,
                TrustDecision::RejectBlocked | TrustDecision::RejectMachineMismatch
            ),
        })
    }
}

/// Whether `cert` is a valid, unexpired certificate for exactly `agent_id`,
/// signed by `owner`, and not revoked. The user-id comparison runs first so
/// a foreign certificate is refused before any signature verification; the
/// full check is the ADR-0038 Home rule
/// ([`crate::groups::owner_cert::verify_cert_against_owner`]).
#[must_use]
pub fn certificate_chains_to_owner(
    owner: &UserId,
    agent_id: &AgentId,
    cert: &AgentCertificate,
    revoked: bool,
    now_unix: u64,
) -> bool {
    certificate_chains_to_owner_with_succession(owner, agent_id, cert, revoked, now_unix, None)
}

/// Like [`certificate_chains_to_owner`], also enforcing the `#2750` owner-key
/// succession grace rule when `succession` is provided.
///
/// Zero-allocation fast path when `succession` is `None` or its user ledger is
/// empty and healthy. Certificates issued at or after the owner key's cutoff,
/// with a missing cutoff, or against a poisoned store are rejected before
/// running ML-DSA signature verification.
#[must_use]
pub fn certificate_chains_to_owner_with_succession(
    owner: &UserId,
    agent_id: &AgentId,
    cert: &AgentCertificate,
    revoked: bool,
    now_unix: u64,
    succession: Option<&crate::succession::SuccessionStore>,
) -> bool {
    match cert.user_id() {
        Ok(cert_user) if cert_user == *owner => {}
        _ => return false,
    }
    if let Some(store) = succession {
        if !store.is_owner_cert_allowed(owner, cert) {
            return false;
        }
    }
    crate::groups::owner_cert::verify_cert_against_owner(
        owner,
        &hex::encode(agent_id.as_bytes()),
        cert,
        revoked,
        now_unix,
    )
    .is_ok()
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl crate::Agent {
    /// Install the ADR-0041 owner device set so enrolled machines can be
    /// owner-trusted (ADR-0070 §1). The daemon calls this once the owner
    /// sync service has loaded its store; without it nothing is
    /// owner-trusted.
    pub fn install_owner_device_store(&self, store: Arc<OwnerSyncStore>) {
        // ADR-0074 §4: enrollment/unenrollment must wake the forward reauth
        // loop so owner-admitted streams close within the event bound.
        store.set_device_change_notify(std::sync::Arc::clone(&self.stream_reauth));
        self.owner_trust.install_device_store(store);
    }

    /// Install the shared user-key succession store for read-time lineage
    /// stance carry-over in user-trust and contact-request gates.
    pub fn install_succession_store(
        &self,
        store: Arc<std::sync::RwLock<crate::succession::SuccessionStore>>,
    ) {
        self.owner_trust.install_succession_store(store);
    }

    /// Install the shared user-key succession store and its on-disk path so
    /// inbound `x0x.revocation.v4` gossip persists atomically.
    pub fn install_succession_store_with_path(
        &self,
        store: Arc<std::sync::RwLock<crate::succession::SuccessionStore>>,
        path: std::path::PathBuf,
    ) {
        self.owner_trust
            .install_succession_store_with_path(store, path);
    }

    /// Whether `(agent_id, machine_id)` is owner-trusted (ADR-0070 §1). See
    /// [`OwnerTrust::is_owner_trusted`].
    pub async fn is_owner_trusted_pair(&self, agent_id: &AgentId, machine_id: &MachineId) -> bool {
        self.owner_trust
            .is_owner_trusted(
                &self.identity_discovery_cache,
                &self.revocation_set,
                agent_id,
                machine_id,
            )
            .await
    }

    /// The owner-trust source shared with gates that run outside `&self`.
    pub(crate) fn owner_trust(&self) -> &OwnerTrust {
        &self.owner_trust
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod authority_tests;
