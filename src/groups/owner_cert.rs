//! ADR-0038: OwnerCertified admission — certificate-chain verification.
//!
//! A group whose [`GroupAdmission`](crate::groups::policy::GroupAdmission)
//! axis is `OwnerCertified(owner)` admits (and keeps) only agents whose
//! `AgentCertificate` chains to `owner`: the cert signature must verify under
//! the owner's user key, bind exactly the member's agent id, be unexpired,
//! and the agent must not be in the local ADR-0018 revocation set.
//!
//! Enforcement points (all fail closed):
//!
//! 1. **Invite-accept** — the inviter authority verifies the joiner's cert
//!    before consuming the invite and committing `MemberAdded`. Admin role is
//!    inert here: an admin-issued invite to an uncertified agent is rejected.
//! 2. **Every state-commit seal** —
//!    [`GroupInfo::seal_commit_with_owner_certs`](crate::groups::GroupInfo::seal_commit_with_owner_certs)
//!    re-verifies every active
//!    member and evicts (roster-removes) the failures before the commit is
//!    signed, so a stolen invite or a revoked/expired cert cannot survive the
//!    next seal.
//!
//! Certificate RESOLUTION is the V3 announce blob-fetch path (PR #419): the
//! verifier daemon resolves `(user_id, AgentCertificate)` pairs from verified
//! announce blobs cached off the mesh — no side channel. This module is pure:
//! callers snapshot the evidence (certs + revocations + clock) into
//! [`OwnerCertEvidence`] and the predicates here never touch the network.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::groups::member::GroupMember;
use crate::identity::{AgentCertificate, UserId};

/// Wall-clock unix seconds for pure (evidence-snapshot-free) verifications
/// — receiver-side event gates and the restore-from-disk sweep. Returns 0
/// if the clock is before the epoch (verification then fails closed for
/// expiring certs, which is the safe direction).
#[must_use]
pub fn restore_clock_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// ADR-0038 round-2 (finding 5): how long a member may sit with MISSING
/// certificate evidence (`NoCertificate`) before a seal evicts it. The
/// announce pipeline is eventually-consistent — a cold cache miss triggers
/// a background blob fetch and the NEXT heartbeat lands the pair, and
/// invite volleys re-send (#333) — so a member whose evidence simply has
/// not arrived yet gets a retry window instead of a destructive eviction.
/// Definitive failures (revoked, invalid signature, wrong owner, wrong
/// agent, expired) get NO grace: they are facts about the certificate,
/// not about fetch lag.
pub const OWNER_CERT_MISSING_EVIDENCE_GRACE_SECS: u64 = 300;

/// Round-4 prescriptive verdict: the per-member outcome of ONE
/// grace-aware, digest+pending-fetch-aware evaluation. Produced by
/// [`crate::groups::GroupInfo::owner_cert_verdict`] and consumed by every
/// seal path — no seal re-derives or re-reads the wall clock, so the
/// evaluation and the commit cannot disagree (the TOCTOU is gone
/// structurally).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberCertStatus {
    /// Evidence verified (live digest-coupled, or a non-stale committed
    /// cert). The member is seated.
    Clean,
    /// Invite-auth #468/#469 (design v5 D2 / v6 E2): the roster root
    /// commits to this member's certificate DIGEST but the bytes are not
    /// embedded (`certificate == None && certificate_digest.is_some()` —
    /// key-stripped recovery state, a projection-materialized adoption
    /// member, or a pre-hydrate restart). PENDING, never missing
    /// evidence: the seat never enters the missing-evidence grace window
    /// and can never be evicted by it, while every operation that needs
    /// the certificate BYTES fails closed (`is_all_clean` stays false
    /// until `GroupInfo::hydrate_member_certificates` installs them).
    DigestPending,
    /// Evidence missing or in flight (fetch lag, mid-rotation). The member
    /// stays seated for now; a seal that requires a clean roster must
    /// REFUSE, and the restore quarantine must NOT lift.
    InGrace { since_ms: u64 },
    /// Definitive failure (revoked / bad signature / wrong owner / wrong
    /// agent / expired with no replacement in flight). Evictable.
    Failed { reason: OwnerCertFailure },
}

/// One evaluation of a whole OwnerCertified roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerCertVerdict {
    /// Wall-clock ms captured ONCE at evaluation; grace arithmetic uses
    /// this, never a fresh read.
    pub evaluated_at_ms: u64,
    /// agent hex → status. ACTIVE members only.
    pub per_member: std::collections::HashMap<String, MemberCertStatus>,
}

impl OwnerCertVerdict {
    /// True iff every member is [`MemberCertStatus::Clean`].
    #[must_use]
    pub fn is_all_clean(&self) -> bool {
        self.per_member
            .values()
            .all(|status| matches!(status, MemberCertStatus::Clean))
    }

    /// The evictable members with their failure reasons.
    #[must_use]
    pub fn failed(&self) -> Vec<(String, OwnerCertFailure)> {
        self.per_member
            .iter()
            .filter_map(|(hex, status)| match status {
                MemberCertStatus::Failed { reason } => Some((hex.clone(), *reason)),
                _ => None,
            })
            .collect()
    }

    /// Members that are inside the missing-evidence grace window
    /// ([`MemberCertStatus::InGrace`] only — a [`MemberCertStatus::DigestPending`]
    /// seat is pending, not graced, and is reported by
    /// [`Self::digest_pending`] instead).
    #[must_use]
    pub fn in_grace(&self) -> Vec<String> {
        self.per_member
            .iter()
            .filter(|(_, status)| matches!(status, MemberCertStatus::InGrace { .. }))
            .map(|(hex, _)| hex.clone())
            .collect()
    }

    /// Invite-auth #468/#469: members whose roster seat carries a committed
    /// certificate digest but not the bytes — awaiting hydration, never
    /// eviction.
    #[must_use]
    pub fn digest_pending(&self) -> Vec<String> {
        self.per_member
            .iter()
            .filter(|(_, status)| matches!(status, MemberCertStatus::DigestPending))
            .map(|(hex, _)| hex.clone())
            .collect()
    }
}

/// Snapshot of the certificate evidence available to a verifier at one
/// decision point (invite-accept or seal).
///
/// A value snapshot, not a live view: the sealing path must not hold a
/// lock across an await.
#[derive(Debug, Clone, Default)]
pub struct OwnerCertEvidence {
    certs: HashMap<String, AgentCertificate>,
    /// The digest each agent's latest announce committed to. A digest with
    /// no `certs` entry means a fetch is outstanding; a stale embedded cert
    /// whose digest differs from this must not seat the member.
    digests: HashMap<String, [u8; 32]>,
    revoked: HashSet<String>,
    /// ADR 0108 §4: agents whose anonymous digest came from their bound
    /// machine. Only these count as no disclosure in a Home scope.
    bound_anonymous: HashSet<String>,
    now_unix: u64,
}

impl OwnerCertEvidence {
    /// Empty evidence at `now_unix` — no certs, no revocations.
    #[must_use]
    pub fn new(now_unix: u64) -> Self {
        Self {
            certs: HashMap::new(),
            digests: HashMap::new(),
            revoked: HashSet::new(),
            bound_anonymous: HashSet::new(),
            now_unix,
        }
    }

    /// Record a (verified) certificate for `agent_hex`, with the announce
    /// digest it was resolved under (when known).
    pub fn insert_cert(&mut self, agent_hex: impl Into<String>, cert: AgentCertificate) {
        let agent_hex = agent_hex.into();
        let digest = crate::announce_v3::cert_digest(&cert.user_id().ok(), &Some(cert.clone()));
        self.digests.insert(agent_hex.clone(), digest);
        self.certs.insert(agent_hex, cert);
    }

    /// Record the digest an agent's LATEST announcement committed to, when
    /// the certificate itself has not resolved yet (warranted fetch in
    /// flight). Absent cert + present digest = evidence in flight.
    pub fn observe_pending_digest(&mut self, agent_hex: impl Into<String>, digest: [u8; 32]) {
        let agent_hex = agent_hex.into();
        self.bound_anonymous.remove(&agent_hex);
        self.digests.insert(agent_hex, digest);
    }

    /// ADR 0108 §4 premise: record that `agent_hex`'s recorded anonymous
    /// digest was announced by the agent's current authenticated bound
    /// machine, so in a Home scope it is absence of disclosure
    /// ([`Self::disclosed_digest_for`]). The caller checks the binding;
    /// call it after the digest is recorded, because
    /// [`Self::observe_pending_digest`] clears this mark.
    pub fn observe_bound_machine_anonymous(&mut self, agent_hex: impl Into<String>) {
        self.bound_anonymous.insert(agent_hex.into());
    }

    /// Whether `agent_hex`'s recorded digest is the canonical anonymous one
    /// announced by its current authenticated bound machine
    /// ([`Self::observe_bound_machine_anonymous`]).
    #[must_use]
    pub fn anonymous_from_bound_machine(&self, agent_hex: &str) -> bool {
        self.bound_anonymous.contains(agent_hex)
            && self.digest_for(agent_hex) == Some(crate::announce_v3::anonymous_cert_digest())
    }

    /// Record that `agent_hex` is in the local revocation set.
    pub fn mark_revoked(&mut self, agent_hex: impl Into<String>) {
        self.revoked.insert(agent_hex.into());
    }

    /// The digest-coupled certificate resolved for `agent_hex`, if any.
    /// Returns `None` while a warranted fetch is outstanding.
    #[must_use]
    pub fn cert_for(&self, agent_hex: &str) -> Option<&AgentCertificate> {
        self.certs.get(agent_hex)
    }

    /// The digest the agent's latest announce committed to, when observed.
    #[must_use]
    pub fn digest_for(&self, agent_hex: &str) -> Option<[u8; 32]> {
        self.digests.get(agent_hex).copied()
    }

    /// Whether a warranted fetch is outstanding for `agent_hex` (announce
    /// committed to a digest whose certificate has not resolved here).
    #[must_use]
    pub fn fetch_in_flight(&self, agent_hex: &str) -> bool {
        self.digest_for(agent_hex).is_some() && self.cert_for(agent_hex).is_none()
    }

    /// The announced digest a verdict reads for `agent_hex` (ADR 0108 §4).
    ///
    /// With `home_scope` set (the group is a committed Home scope,
    /// [`crate::groups::GroupInfo::is_home_scope`]), the canonical
    /// anonymous digest announced by the agent's current authenticated
    /// bound machine ([`Self::anonymous_from_bound_machine`]) is absence of
    /// public disclosure: it reads as no discovery entry at all. It never
    /// contradicts committed evidence, never counts as a warranted
    /// certificate fetch and never starts missing-evidence grace. The ADR
    /// rests on "only the subject agent's authenticated bound machine can
    /// sign its announce", and any machine can sign a V3 announce naming
    /// any agent, so an anonymous digest from any other machine keeps
    /// today's reading. A certificate-bearing digest, and every digest
    /// outside Home scope, reads exactly as [`Self::digest_for`].
    #[must_use]
    pub fn disclosed_digest_for(&self, agent_hex: &str, home_scope: bool) -> Option<[u8; 32]> {
        if home_scope && self.anonymous_from_bound_machine(agent_hex) {
            return None;
        }
        self.digest_for(agent_hex)
    }

    /// [`Self::fetch_in_flight`] over [`Self::disclosed_digest_for`]: in
    /// Home scope an anonymous announce from the agent's bound machine
    /// never leaves a fetch outstanding.
    #[must_use]
    pub fn disclosed_fetch_in_flight(&self, agent_hex: &str, home_scope: bool) -> bool {
        self.disclosed_digest_for(agent_hex, home_scope).is_some()
            && self.cert_for(agent_hex).is_none()
    }

    /// Whether `agent_hex` is locally known to be revoked (ADR-0018).
    #[must_use]
    pub fn is_revoked(&self, agent_hex: &str) -> bool {
        self.revoked.contains(agent_hex)
    }

    /// Wall-clock unix seconds for expiry evaluation.
    #[must_use]
    pub fn now_unix(&self) -> u64 {
        self.now_unix
    }

    /// The same evidence evaluated at `now_unix` (a later point in time):
    /// the certificates, digests and revocations stay as snapshotted, only
    /// the expiry clock moves. x0x #1150: a stream-seam check re-takes a
    /// pre-phase snapshot's verdict at the seam's own clock.
    #[must_use]
    pub fn at_time(mut self, now_unix: u64) -> Self {
        self.now_unix = now_unix;
        self
    }
}

/// Why a member failed OwnerCertified verification. Ordered by the sequence
/// the checks run: revocation is examined FIRST because positive knowledge of
/// compromise must dominate every other consideration (a revoked agent must
/// never pass because its cert otherwise looks valid).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerCertFailure {
    /// The agent is in the local ADR-0018 revocation set.
    Revoked,
    /// A revocation carrier is still unverified (#1116). This is not a
    /// stored revocation. Callers withhold and may retry. They must not
    /// evict the seat.
    RevocationResync,
    /// No certificate could be resolved for the agent (announce blob not
    /// fetched yet, or the agent never held one).
    NoCertificate,
    /// The certificate signature does not verify under the owner user key.
    InvalidSignature,
    /// The certificate chains to a different `UserId` than the group owner.
    NotChainedToOwner,
    /// The certificate binds a different agent id than the member.
    AgentMismatch,
    /// The certificate's `not_after` has passed (with clock-skew tolerance).
    Expired,
    /// The issuing owner key is retired or revoked for this certificate's
    /// issuance timestamp (#2750 grace rule).
    OwnerRetiredOrRevoked,
}

impl std::fmt::Display for OwnerCertFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::Revoked => "agent is revoked (ADR-0018)",
            Self::RevocationResync => "revocation state is not verified yet",
            Self::NoCertificate => "no agent certificate resolved",
            Self::InvalidSignature => "certificate signature invalid",
            Self::NotChainedToOwner => "certificate does not chain to the group owner",
            Self::AgentMismatch => "certificate binds a different agent id",
            Self::Expired => "certificate expired",
            Self::OwnerRetiredOrRevoked => "owner key is retired or revoked for this certificate",
        };
        f.write_str(text)
    }
}

/// Verify one member against the OwnerCertified admission rule.
///
/// `member_agent_hex` is the roster/member id (hex, as carried in
/// `members_v2` keys and `MemberJoined.member_agent_id`).
pub fn verify_owner_certified_member(
    owner: &UserId,
    member_agent_hex: &str,
    evidence: &OwnerCertEvidence,
) -> Result<(), OwnerCertFailure> {
    verify_owner_certified_member_with_succession(owner, member_agent_hex, evidence, None)
}

/// Like [`verify_owner_certified_member`], also enforcing the `#2750`
/// owner-key succession grace rule when `succession` is provided.
pub fn verify_owner_certified_member_with_succession(
    owner: &UserId,
    member_agent_hex: &str,
    evidence: &OwnerCertEvidence,
    succession: Option<&crate::succession::SuccessionStore>,
) -> Result<(), OwnerCertFailure> {
    // Revocation first. A cache miss below is `NoCertificate`: deny and
    // retry, never fail-open.
    if evidence.is_revoked(member_agent_hex) {
        return Err(OwnerCertFailure::Revoked);
    }
    let cert = evidence
        .cert_for(member_agent_hex)
        .ok_or(OwnerCertFailure::NoCertificate)?;
    verify_cert_against_owner_with_succession(
        owner,
        member_agent_hex,
        cert,
        evidence.is_revoked(member_agent_hex),
        evidence.now_unix(),
        succession,
    )
}

/// Every ACTIVE member of `members_v2` that fails OwnerCertified
/// verification against `owner`, in roster (BTreeMap) order so evictions are
/// deterministic. Non-active members (Removed/Pending/Banned) hold no access
/// and are not re-verified.
pub fn failing_active_members(
    owner: &UserId,
    members_v2: &BTreeMap<String, GroupMember>,
    evidence: &OwnerCertEvidence,
) -> Vec<(String, OwnerCertFailure)> {
    members_v2
        .iter()
        .filter(|(_, m)| m.is_active())
        .filter_map(|(agent_hex, _)| {
            verify_owner_certified_member(owner, agent_hex, evidence)
                .err()
                .map(|failure| (agent_hex.clone(), failure))
        })
        .collect()
}

/// BLAKE3-256 (hex) over the certificate's canonical bincode bytes — the
/// digest the ADR-0038 roster root binds per cert-carrying member
/// (`compute_roster_root`). Serialization of this struct is infallible in
/// practice; the fallback (digest over the agent public key) keeps the
/// function total and deterministic without panicking.
#[must_use]
pub fn certificate_digest_hex(cert: &AgentCertificate) -> String {
    let bytes = bincode::serialize(cert).unwrap_or_else(|_| cert.agent_public_key().to_vec());
    hex::encode(blake3::hash(&bytes).as_bytes())
}

/// Verify one certificate against the admission owner, given the live
/// revocation flag and clock — the pure core shared by evidence-based
/// (announce-resolved) checks and roster-embedded (committed-evidence)
/// checks.
///
/// Expiry policy (ADR-0018 / `identity.rs` `AgentCertificate`): a
/// certificate with `not_after == None` is a LEGACY certificate that never
/// expires — it stays valid until the owner revokes it (an issuer- or
/// self-revocation in the ADR-0018 set). A present `not_after` is enforced
/// with the fleet's clock-skew tolerance. Choosing "absent expiry ⇒
/// revoked-at-seal" would evict every pre-#130 fleet cert on upgrade, so
/// absent expiry is honored as valid-indefinitely, and revocation is the
/// kill switch for stale legacy certificates.
pub fn verify_cert_against_owner(
    owner: &UserId,
    member_agent_hex: &str,
    cert: &AgentCertificate,
    revoked: bool,
    now_unix: u64,
) -> Result<(), OwnerCertFailure> {
    // Revocation first: a valid-looking certificate must not rescue a
    // revoked key.
    if revoked {
        return Err(OwnerCertFailure::Revoked);
    }
    cert.verify()
        .map_err(|_| OwnerCertFailure::InvalidSignature)?;
    // `cert.user_id()` comes from the user key inside the verified
    // certificate, so this comparison is the chain check.
    let cert_user = cert
        .user_id()
        .map_err(|_| OwnerCertFailure::InvalidSignature)?;
    if &cert_user != owner {
        return Err(OwnerCertFailure::NotChainedToOwner);
    }
    // Otherwise agent A could present agent B's owner-signed certificate.
    let cert_agent = cert
        .agent_id()
        .map_err(|_| OwnerCertFailure::InvalidSignature)?;
    let cert_agent_hex = hex::encode(cert_agent.as_bytes());
    if !cert_agent_hex.eq_ignore_ascii_case(member_agent_hex) {
        return Err(OwnerCertFailure::AgentMismatch);
    }
    if cert.is_expired(now_unix) {
        return Err(OwnerCertFailure::Expired);
    }
    Ok(())
}

/// Like [`verify_cert_against_owner`], also enforcing the `#2750` owner-key
/// succession grace rule when `succession` is provided.
///
/// Historical certificates issued strictly before the owner key's retirement
/// or revocation cutoff stay valid for replay/audit; certificates issued at or
/// after the cutoff (or with a missing cutoff / poisoned store) fail closed
/// with [`OwnerCertFailure::OwnerRetiredOrRevoked`]. When `succession` is
/// `None` or its user ledger is empty and healthy, this takes a
/// zero-allocation fast path identical to [`verify_cert_against_owner`].
pub fn verify_cert_against_owner_with_succession(
    owner: &UserId,
    member_agent_hex: &str,
    cert: &AgentCertificate,
    revoked: bool,
    now_unix: u64,
    succession: Option<&crate::succession::SuccessionStore>,
) -> Result<(), OwnerCertFailure> {
    verify_cert_against_owner(owner, member_agent_hex, cert, revoked, now_unix)?;
    if let Some(store) = succession {
        if !store.is_owner_cert_allowed(owner, cert) {
            return Err(OwnerCertFailure::OwnerRetiredOrRevoked);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::member::GroupMemberState;
    use crate::identity::{AgentKeypair, UserKeypair};

    fn owner_and_certified_agent() -> (UserKeypair, AgentKeypair, AgentCertificate) {
        let user = UserKeypair::generate().expect("user keypair");
        let agent = AgentKeypair::generate().expect("agent keypair");
        let cert = AgentCertificate::issue(&user, &agent).expect("cert issue");
        (user, agent, cert)
    }

    fn agent_hex(agent: &AgentKeypair) -> String {
        hex::encode(agent.agent_id().as_bytes())
    }
    fn active_member(hex: &str) -> GroupMember {
        let mut m = GroupMember::new_member(hex.to_string(), None, None, 0);
        m.state = GroupMemberState::Active;
        m
    }

    #[test]
    fn certified_agent_passes() {
        let (user, agent, cert) = owner_and_certified_agent();
        let mut evidence = OwnerCertEvidence::new(1_000);
        evidence.insert_cert(agent_hex(&agent), cert);
        assert_eq!(
            verify_owner_certified_member(&user.user_id(), &agent_hex(&agent), &evidence),
            Ok(())
        );
    }

    #[test]
    fn missing_certificate_fails_closed() {
        let (user, agent, _cert) = owner_and_certified_agent();
        let evidence = OwnerCertEvidence::new(1_000);
        assert_eq!(
            verify_owner_certified_member(&user.user_id(), &agent_hex(&agent), &evidence),
            Err(OwnerCertFailure::NoCertificate)
        );
    }

    #[test]
    fn revoked_agent_fails_even_with_valid_certificate() {
        let (user, agent, cert) = owner_and_certified_agent();
        let hex = agent_hex(&agent);
        let mut evidence = OwnerCertEvidence::new(1_000);
        evidence.insert_cert(hex.clone(), cert);
        evidence.mark_revoked(hex.clone());
        assert_eq!(
            verify_owner_certified_member(&user.user_id(), &hex, &evidence),
            Err(OwnerCertFailure::Revoked)
        );
    }

    #[test]
    fn foreign_owner_certificate_fails() {
        let (_owner, agent, cert) = owner_and_certified_agent();
        let stranger = UserKeypair::generate().expect("stranger keypair");
        let mut evidence = OwnerCertEvidence::new(1_000);
        evidence.insert_cert(agent_hex(&agent), cert);
        assert_eq!(
            verify_owner_certified_member(&stranger.user_id(), &agent_hex(&agent), &evidence),
            Err(OwnerCertFailure::NotChainedToOwner)
        );
    }

    #[test]
    fn certificate_for_other_agent_fails() {
        let (user, _agent, cert) = owner_and_certified_agent();
        let other = AgentKeypair::generate().expect("other keypair");
        let mut evidence = OwnerCertEvidence::new(1_000);
        evidence.insert_cert(agent_hex(&other), cert);
        assert_eq!(
            verify_owner_certified_member(&user.user_id(), &agent_hex(&other), &evidence),
            Err(OwnerCertFailure::AgentMismatch)
        );
    }

    #[test]
    fn expired_certificate_fails() {
        let user = UserKeypair::generate().expect("user keypair");
        let agent = AgentKeypair::generate().expect("agent keypair");
        let past = 1_700_000_000;
        let cert =
            AgentCertificate::issue_with_expiry(&user, &agent, Some(past)).expect("cert issue");
        let mut evidence = OwnerCertEvidence::new(past + 10 * 365 * 24 * 3600);
        evidence.insert_cert(agent_hex(&agent), cert);
        assert_eq!(
            verify_owner_certified_member(&user.user_id(), &agent_hex(&agent), &evidence),
            Err(OwnerCertFailure::Expired)
        );
    }

    #[test]
    fn tampered_certificate_fails_signature() {
        let (user, agent, cert) = owner_and_certified_agent();
        let mut bytes = bincode::serialize(&cert).expect("cert serializes for tampering");
        let corrupt_at = bytes.len() - 10;
        bytes[corrupt_at] ^= 0xFF;
        let tampered: AgentCertificate =
            bincode::deserialize(&bytes).expect("tampered cert still deserializes");
        assert_ne!(tampered, cert, "corruption must change the certificate");
        let mut evidence = OwnerCertEvidence::new(1_000);
        evidence.insert_cert(agent_hex(&agent), tampered);
        assert_eq!(
            verify_owner_certified_member(&user.user_id(), &agent_hex(&agent), &evidence),
            Err(OwnerCertFailure::InvalidSignature)
        );
    }

    #[test]
    fn failing_active_members_skips_inactive_and_orders_by_roster() {
        let (user, good, good_cert) = owner_and_certified_agent();
        let bad = AgentKeypair::generate().expect("bad keypair");
        let mut members = BTreeMap::new();
        members.insert(agent_hex(&bad), active_member(&agent_hex(&bad)));
        members.insert(agent_hex(&good), active_member(&agent_hex(&good)));
        let removed = "ff".repeat(32);
        members.insert(removed.clone(), {
            let mut m = active_member(&removed);
            m.state = GroupMemberState::Removed;
            m
        });
        let mut evidence = OwnerCertEvidence::new(1_000);
        evidence.insert_cert(agent_hex(&good), good_cert);
        let failing = failing_active_members(&user.user_id(), &members, &evidence);
        assert_eq!(
            failing,
            vec![(agent_hex(&bad), OwnerCertFailure::NoCertificate)]
        );
    }

    #[test]
    fn grace_rule_verify_cert_against_owner_with_succession() {
        use crate::succession::{SuccessionStore, USER_SUCCESSION_FILE};
        use x0x_identity::user_key_link::{
            NextKeyCommitment, UserKeyLink, UserKeyRecovery, UserKeyRevocation,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let (o1, agent, cert) = owner_and_certified_agent();
        let o2 = UserKeypair::generate().expect("o2 keypair");
        let hex = agent_hex(&agent);
        let issued_ms = cert.issued_at().saturating_mul(1_000);
        let mut evidence = OwnerCertEvidence::new(cert.issued_at() + 1);
        evidence.insert_cert(hex.clone(), cert.clone());

        // Empty store preserves exact existing behavior.
        let empty = SuccessionStore::new();
        assert_eq!(
            verify_owner_certified_member_with_succession(
                &o1.user_id(),
                &hex,
                &evidence,
                Some(&empty),
            ),
            Ok(())
        );

        let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).unwrap();
        let link = UserKeyLink::issue(&o1, &o2, 2, 200).unwrap();

        // Pre-cutoff O1 cert stays valid for replay/audit.
        let mut pre = SuccessionStore::new();
        let pre_path = dir.path().join(USER_SUCCESSION_FILE);
        assert!(pre.record_commitment(&pre_path, c.clone()).unwrap());
        assert!(pre
            .record_link(&pre_path, link.clone(), issued_ms + 5_000)
            .unwrap());
        assert_eq!(
            verify_owner_certified_member_with_succession(
                &o1.user_id(),
                &hex,
                &evidence,
                Some(&pre),
            ),
            Ok(())
        );

        // Post-cutoff O1 cert is rejected.
        let mut post = SuccessionStore::new();
        let post_path = dir.path().join("post.bin");
        assert!(post.record_commitment(&post_path, c.clone()).unwrap());
        assert!(post.record_link(&post_path, link, issued_ms).unwrap());
        assert_eq!(
            verify_owner_certified_member_with_succession(
                &o1.user_id(),
                &hex,
                &evidence,
                Some(&post),
            ),
            Err(OwnerCertFailure::OwnerRetiredOrRevoked)
        );

        // Revoked before issuance then recovered after issuance still fails closed.
        let mut rev_rec = SuccessionStore::new();
        let rev_path = dir.path().join("rev-rec.bin");
        assert!(rev_rec.record_commitment(&rev_path, c.clone()).unwrap());
        let rev = UserKeyRevocation::issue_self(&o1, 2, 200).unwrap();
        rev_rec
            .record_revocation(&rev_path, rev, issued_ms.saturating_sub(1_000))
            .unwrap();
        let rec = UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &c, 3, 300).unwrap();
        assert!(rev_rec
            .record_recovery(&rev_path, rec, issued_ms + 10_000)
            .unwrap());
        assert_eq!(
            verify_owner_certified_member_with_succession(
                &o1.user_id(),
                &hex,
                &evidence,
                Some(&rev_rec),
            ),
            Err(OwnerCertFailure::OwnerRetiredOrRevoked)
        );

        // Poisoned store fails closed.
        let poisoned = SuccessionStore::poisoned("corrupt".into());
        assert_eq!(
            verify_owner_certified_member_with_succession(
                &o1.user_id(),
                &hex,
                &evidence,
                Some(&poisoned),
            ),
            Err(OwnerCertFailure::OwnerRetiredOrRevoked)
        );
    }
}
