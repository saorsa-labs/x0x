//! ADR-0070 slice 1 intent tests. Each negative case would pass (and so
//! fail the assertion) if the owner check it guards were loosened or removed.

use super::*;
use crate::connect::{ConnectAcl, ConnectOwnerEntry, ConnectPolicy};
use crate::contacts::TrustLevel;
use crate::error::NetworkError;
use crate::identity::{AgentKeypair, MachineKeypair, UserKeypair};
use crate::key_move::MoveState;
use crate::owner_sync::OwnerEnrollment;
use crate::revocation::{RevocationRecord, RevokedSubject};
use crate::share_grant::{Grantee, ShareCap, ShareGrant, ShareGrantStore};
use std::time::Duration;

/// How the fixture's machine is enrolled in the local owner device set.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Enrollment {
    /// Current enrollment signed by the local owner.
    Current,
    /// Enrollment signed by the local owner whose expiry is long past.
    Expired,
    /// The machine is not in the device set.
    None,
}

struct Fixture {
    _dir: tempfile::TempDir,
    agent_kp: AgentKeypair,
    agent_id: AgentId,
    machine_kp: MachineKeypair,
    machine_id: MachineId,
    contacts: Arc<RwLock<ContactStore>>,
    cache: Arc<RwLock<HashMap<AgentId, DiscoveredAgent>>>,
    revocations: Arc<RwLock<RevocationSet>>,
    move_state: Arc<RwLock<MoveState>>,
    connect_policy: Arc<std::sync::RwLock<Arc<ConnectPolicy>>>,
    devices: Arc<OwnerSyncStore>,
    local_owner: UserId,
    trust: OwnerTrust,
}

impl Fixture {
    /// A remote pair seen by an install owned by `local_owner`. The remote
    /// agent's certificate is signed by `cert_signer` (with `cert_not_after`)
    /// and its machine enrolled per `enrollment` (always by `local_owner`).
    async fn new(
        local_owner: &UserKeypair,
        cert_signer: Option<&UserKeypair>,
        cert_not_after: Option<u64>,
        enrollment: Enrollment,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tmpdir");
        let agent_kp = AgentKeypair::generate().expect("agent keygen");
        let agent_id = agent_kp.agent_id();
        let machine_kp = MachineKeypair::generate().expect("machine keygen");
        let machine_id = machine_kp.machine_id();
        let cert = cert_signer.map(|signer| {
            AgentCertificate::issue_with_expiry(signer, &agent_kp, cert_not_after)
                .expect("cert issue")
        });

        let devices = OwnerSyncStore::load(dir.path())
            .await
            .expect("device store");
        let now_ms = unix_now_secs().saturating_mul(1000);
        let enrolled = match enrollment {
            Enrollment::Current => Some(
                OwnerEnrollment::sign(machine_id, local_owner, now_ms, None).expect("enroll sign"),
            ),
            Enrollment::Expired => Some(
                OwnerEnrollment::sign(machine_id, local_owner, 1_000, Some(2_000))
                    .expect("enroll sign"),
            ),
            Enrollment::None => None,
        };
        if let Some(enrolled) = enrolled {
            devices.enroll(enrolled).await.expect("enroll");
        }
        let devices = Arc::new(devices);
        // The agent's authenticated binding names its real machine, as an
        // accepted identity announcement would record it (#890).
        let bindings = AuthenticatedMachineBindings::default();
        crate::dm_inbox::record_authenticated_machine_binding(
            &bindings,
            agent_id,
            machine_id,
            unix_now_secs(),
        )
        .await;
        let trust = OwnerTrust::new(Some(local_owner.user_id()), bindings);
        trust.install_device_store(Arc::clone(&devices));

        let mut cache = HashMap::new();
        cache.insert(
            agent_id,
            DiscoveredAgent {
                self_name: None,
                agent_id,
                machine_id,
                user_id: cert_signer.map(UserKeypair::user_id),
                addresses: Vec::new(),
                announced_at: 0,
                last_seen: 0,
                machine_public_key: Vec::new(),
                nat_type: None,
                can_receive_direct: None,
                is_relay: None,
                is_coordinator: None,
                reachable_via: Vec::new(),
                relay_candidates: Vec::new(),
                cert_not_after: cert.as_ref().and_then(AgentCertificate::not_after),
                agent_certificate: cert,
                agent_public_key: agent_kp.public_key().as_bytes().to_vec(),
                cert_digest: None,
            },
        );
        let contacts = ContactStore::new(dir.path().join("contacts.json"));
        Self {
            _dir: dir,
            agent_kp,
            agent_id,
            machine_kp,
            machine_id,
            contacts: Arc::new(RwLock::new(contacts)),
            cache: Arc::new(RwLock::new(cache)),
            revocations: Arc::new(RwLock::new(RevocationSet::new())),
            move_state: Arc::new(RwLock::new(MoveState::default())),
            connect_policy: Arc::new(std::sync::RwLock::new(Arc::new(ConnectPolicy::default()))),
            devices,
            local_owner: local_owner.user_id(),
            trust,
        }
    }

    /// Same owner, valid cert, current enrollment: the positive case.
    async fn same_owner() -> (UserKeypair, Self) {
        let owner = UserKeypair::generate().expect("owner keygen");
        let fixture = Self::new(&owner, Some(&owner), None, Enrollment::Current).await;
        (owner, fixture)
    }

    async fn pair(&self) -> PairTrust {
        self.trust
            .evaluate_pair(
                &self.contacts,
                &self.cache,
                &self.revocations,
                &self.agent_id,
                &self.machine_id,
            )
            .await
    }

    /// Replace the owner-trust source with one whose authenticated
    /// bindings are `bindings` (same owner, same device store).
    fn with_bindings(&mut self, bindings: AuthenticatedMachineBindings) {
        self.trust = OwnerTrust::new(Some(self.local_owner), bindings);
        self.trust.install_device_store(Arc::clone(&self.devices));
    }

    /// The real inbound stream gate (accept loop / datagram lane).
    async fn inbound_gate(&self) -> Result<Vec<AgentId>, NetworkError> {
        crate::Agent::gate_peer_machine_inbound(
            &self.cache,
            &self.contacts,
            &self.revocations,
            &self.move_state,
            &self.connect_policy,
            &self.trust,
            &self.machine_id,
        )
        .await
    }

    fn set_connect_policy(&self, owner_entry: bool) {
        let owner_allow = if owner_entry {
            vec![ConnectOwnerEntry {
                description: Some("my machines".to_string()),
                targets: vec![crate::connect::OwnerTarget::Exact(
                    "127.0.0.1:22".parse().expect("loopback literal"),
                )],
            }]
        } else {
            Vec::new()
        };
        let policy = ConnectPolicy::Enabled(ConnectAcl {
            loaded_from: std::path::PathBuf::from("/test/connect-acl.toml"),
            loaded_at_unix_ms: 0,
            allow: Vec::new(),
            owner_allow,
            grant_allow: Vec::new(),
        });
        *self
            .connect_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(policy);
    }
}

#[tokio::test]
async fn enrolled_machine_is_revocation_snapshot_authority_1116() {
    let (owner, enrolled) = Fixture::same_owner().await;
    let open = RevocationSet::new();
    assert!(enrolled
        .trust
        .try_enrolled_snapshot_authority(&enrolled.agent_id, &open));
    assert!(!enrolled
        .trust
        .try_enrolled_snapshot_authority(&AgentId([0xEE; 32]), &open));

    let other = UserKeypair::generate().expect("owner keygen");
    let missing = Fixture::new(&other, Some(&other), None, Enrollment::None).await;
    assert!(!missing
        .trust
        .try_enrolled_snapshot_authority(&missing.agent_id, &open));
    let expired = Fixture::new(&other, Some(&other), None, Enrollment::Expired).await;
    assert!(!expired
        .trust
        .try_enrolled_snapshot_authority(&expired.agent_id, &open));

    // The unknown-carrier hold is not a revocation of this machine.
    let held = RevocationSet::quarantined_carrier(crate::revocation::REVOCATION_CARRIER_V3);
    assert!(held.revocation_resync_required());
    assert!(!enrolled
        .trust
        .snapshot_sender_explicitly_revoked(&enrolled.agent_id, &held));
    assert!(enrolled
        .trust
        .try_enrolled_snapshot_authority(&enrolled.agent_id, &held));

    let agent_record = RevocationRecord::sign(
        RevokedSubject::Agent(enrolled.agent_id),
        enrolled.agent_kp.public_key(),
        enrolled.agent_kp.secret_key(),
        1_000,
        None,
    )
    .expect("agent revocation");
    let mut agent_revoked =
        RevocationSet::quarantined_carrier(crate::revocation::REVOCATION_CARRIER_V3);
    assert!(agent_revoked
        .verify_and_insert(agent_record, None)
        .expect("insert"));
    assert!(agent_revoked.revocation_resync_required());
    assert!(!enrolled
        .trust
        .try_enrolled_snapshot_authority(&enrolled.agent_id, &agent_revoked));

    let machine_record = RevocationRecord::sign(
        RevokedSubject::Machine(enrolled.machine_id),
        enrolled.machine_kp.public_key(),
        enrolled.machine_kp.secret_key(),
        1_000,
        None,
    )
    .expect("machine revocation");
    let mut machine_revoked =
        RevocationSet::quarantined_carrier(crate::revocation::REVOCATION_CARRIER_V3);
    assert!(machine_revoked
        .verify_and_insert(machine_record, None)
        .expect("insert"));
    assert!(machine_revoked.is_machine_revoked(&enrolled.machine_id));
    assert!(machine_revoked.revocation_resync_required());
    assert!(!enrolled
        .trust
        .try_enrolled_snapshot_authority(&enrolled.agent_id, &machine_revoked));

    let cert = enrolled
        .cache
        .read()
        .await
        .get(&enrolled.agent_id)
        .and_then(|entry| entry.agent_certificate.clone())
        .expect("subject cert");
    let binding = crate::revocation::AgentMachineBinding {
        agent: enrolled.agent_id,
        machine: enrolled.machine_id,
        move_epoch: 1,
    };
    let binding_record = RevocationRecord::sign(
        RevokedSubject::AgentMachineBinding(binding),
        owner.public_key(),
        owner.secret_key(),
        1_000,
        None,
    )
    .expect("binding revocation");
    let mut binding_revoked =
        RevocationSet::quarantined_carrier(crate::revocation::REVOCATION_CARRIER_V3);
    assert!(binding_revoked
        .verify_and_insert(binding_record, Some(&cert))
        .expect("insert"));
    assert!(binding_revoked.is_binding_revoked(&enrolled.agent_id, &enrolled.machine_id));
    assert!(!enrolled
        .trust
        .try_enrolled_snapshot_authority(&enrolled.agent_id, &binding_revoked));
}

/// #1116: a revoked enrolled machine must not reopen a corrupt v3 carrier
/// by publishing an unrelated grant. The signed agent id is the source.
/// A relay peer id is not. The enrolled machine still opens the in-memory
/// carrier. Unreadable quarantine bytes block the shorter remote file.
async fn corrupt_v3_from_enrolled_source(revoke_machine: bool) {
    let (owner, fixture) = Fixture::same_owner().await;
    let dir = tempfile::tempdir().expect("tmpdir");
    let path = dir.path().join("revocations-v3.bin");
    tokio::fs::write(&path, b"not-a-v3-file")
        .await
        .expect("garbage");
    let mut loaded =
        crate::storage::read_revocation_store(&path, crate::storage::RevocationStore::V3, false)
            .await
            .expect("load")
            .expect("quarantined carrier");
    assert!(loaded.revocation_resync_required());

    if revoke_machine {
        let record = RevocationRecord::sign(
            RevokedSubject::Machine(fixture.machine_id),
            fixture.machine_kp.public_key(),
            fixture.machine_kp.secret_key(),
            1_000,
            None,
        )
        .expect("machine revocation");
        assert!(loaded.verify_and_insert(record, None).expect("insert"));
        assert!(loaded.is_machine_revoked(&fixture.machine_id));
        assert!(loaded.revocation_resync_required());
    }

    let trust = fixture.trust.clone();
    loaded.set_snapshot_authority(crate::revocation::SnapshotAuthority::new(
        move |sender, revoked| {
            if trust.snapshot_sender_explicitly_revoked(sender, revoked) {
                return false;
            }
            trust.try_enrolled_snapshot_authority(sender, revoked)
        },
    ));

    let lost_grant = [0x11u8; 32];
    let unrelated = [0x22u8; 32];
    let now = crate::Agent::unix_timestamp_secs();
    let grant = crate::revocation::ShareGrantRevocation {
        grant_id: unrelated,
        owner: owner.user_id(),
        grant_expiry: u64::MAX,
    };
    let record = RevocationRecord::sign(
        RevokedSubject::ShareGrant(grant),
        owner.public_key(),
        owner.secret_key(),
        now,
        None,
    )
    .expect("grant revocation");
    let payload = bincode::serialize(&vec![record.clone()]).expect("payload");
    let set = Arc::new(RwLock::new(loaded));
    let relay = AgentId([0xAB; 32]);
    crate::revocation::arm_incoming_revocation_snapshot(
        &set,
        crate::REVOCATION_V3_TOPIC,
        &payload,
        Some(&relay),
        None,
    )
    .await;
    assert!(set.read().await.revocation_resync_required());
    crate::revocation::arm_incoming_revocation_snapshot(
        &set,
        crate::REVOCATION_V3_TOPIC,
        &payload,
        Some(&fixture.agent_id),
        None,
    )
    .await;
    assert!(set
        .write()
        .await
        .verify_and_insert_at(record, None, now)
        .expect("ingest"));

    if revoke_machine {
        assert!(
            set.read().await.revocation_resync_required(),
            "a revoked enrolled machine must not open the carrier"
        );
        assert!(!set
            .read()
            .await
            .is_share_grant_revoked(&lost_grant, &owner.user_id()));
        assert_eq!(set.write().await.take_rebuild_pending(), 0);
        crate::persist_completed_revocation_rebuild(&set, Some(dir.path())).await;
        assert!(
            !path.is_file(),
            "a revoked machine must not write the live file"
        );
        let again = crate::storage::read_revocation_store(
            &path,
            crate::storage::RevocationStore::V3,
            false,
        )
        .await
        .expect("reload")
        .expect("still quarantined");
        assert!(again.revocation_resync_required());
        assert!(!again.is_share_grant_revoked(&lost_grant, &owner.user_id()));
        assert!(!again.is_share_grant_revoked(&unrelated, &owner.user_id()));
    } else {
        assert!(
            set.read().await.revocation_resync_required(),
            "an accepted snapshot stays closed until the rebuild installs it"
        );
        assert!(!set
            .read()
            .await
            .carrier_resync_pending(crate::revocation::REVOCATION_CARRIER_V3));
        assert!(set
            .read()
            .await
            .is_share_grant_revoked(&unrelated, &owner.user_id()));
        crate::persist_completed_revocation_rebuild(&set, Some(dir.path())).await;
        assert!(
            !path.is_file(),
            "unreadable quarantine bytes block the shorter remote set"
        );
        assert!(
            set.read().await.revocation_resync_required(),
            "unreadable quarantine keeps the running carrier closed"
        );
        assert!(set
            .read()
            .await
            .member_treated_as_revoked(&AgentId([0xEE; 32])));
        assert_ne!(set.write().await.take_rebuild_pending(), 0);
        let again = crate::storage::read_revocation_store(
            &path,
            crate::storage::RevocationStore::V3,
            false,
        )
        .await
        .expect("reload")
        .expect("still quarantined");
        assert!(again.revocation_resync_required());
        assert!(!again.is_share_grant_revoked(&unrelated, &owner.user_id()));
        assert!(!again.is_share_grant_revoked(&lost_grant, &owner.user_id()));
    }
}

#[tokio::test]
async fn revoked_enrolled_machine_cannot_reopen_corrupt_v3_1116() {
    corrupt_v3_from_enrolled_source(true).await;
}

#[tokio::test]
async fn enrolled_machine_reopens_corrupt_v3_1116() {
    corrupt_v3_from_enrolled_source(false).await;
}

// (1) R3: an owner's own certified agent on an enrolled machine passes the
// stream gate with NO contact entry and NO ACL edit.
#[tokio::test]
async fn same_owner_pair_passes_stream_gate_without_contact() {
    let (_owner, f) = Fixture::same_owner().await;
    assert!(f.contacts.read().await.get(&f.agent_id).is_none());

    let pair = f.pair().await;
    assert!(pair.owner_trusted);
    assert_eq!(pair.decision, TrustDecision::Accept);
    assert_eq!(f.inbound_gate().await.expect("gate"), vec![f.agent_id]);
}

// Control for (1): the SAME pair on an install with no owner is Unknown and
// refused, so the pass above is owner trust and nothing else.
#[tokio::test]
async fn ownerless_install_does_not_owner_trust() {
    let (_owner, mut f) = Fixture::same_owner().await;
    f.trust = OwnerTrust::new(None, AuthenticatedMachineBindings::default());
    let pair = f.pair().await;
    assert!(!pair.owner_trusted);
    assert_eq!(pair.decision, TrustDecision::Unknown);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

// (2) A different owner's agent on a machine WE enrolled is still Unknown
// and refused. Fails if the user-id comparison is dropped.
#[tokio::test]
async fn other_owners_agent_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let stranger = UserKeypair::generate().expect("stranger keygen");
    let f = Fixture::new(&owner, Some(&stranger), None, Enrollment::Current).await;
    let pair = f.pair().await;
    assert!(!pair.owner_trusted);
    assert_eq!(pair.decision, TrustDecision::Unknown);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

// (2) An agent that presents no certificate at all is not owner-trusted,
// even on an enrolled machine.
#[tokio::test]
async fn uncertified_agent_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let f = Fixture::new(&owner, None, None, Enrollment::Current).await;
    assert!(!f.pair().await.owner_trusted);
    assert!(f.inbound_gate().await.is_err());
}

// (2) Our owner's certificate for a DIFFERENT agent must not vouch for this
// one. Fails if the cert-subject check is dropped.
#[tokio::test]
async fn owner_certificate_for_another_agent_is_denied() {
    let (owner, f) = Fixture::same_owner().await;
    let other_agent = AgentKeypair::generate().expect("agent keygen");
    let foreign_cert = AgentCertificate::issue(&owner, &other_agent).expect("cert issue");
    if let Some(entry) = f.cache.write().await.get_mut(&f.agent_id) {
        entry.agent_certificate = Some(foreign_cert);
    }
    assert!(!f.pair().await.owner_trusted);
    assert!(f.inbound_gate().await.is_err());
}

// (b) Same owner, but the machine is not enrolled ⇒ refused.
#[tokio::test]
async fn unenrolled_machine_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let f = Fixture::new(&owner, Some(&owner), None, Enrollment::None).await;
    assert!(!f.pair().await.owner_trusted);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

// (3) An expired enrollment no longer vouches for the machine.
#[tokio::test]
async fn expired_enrollment_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let f = Fixture::new(&owner, Some(&owner), None, Enrollment::Expired).await;
    assert!(!f.pair().await.owner_trusted);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

// (3) An expired owner certificate grants no owner trust.
#[tokio::test]
async fn expired_certificate_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let f = Fixture::new(&owner, Some(&owner), Some(1), Enrollment::Current).await;
    assert!(!f.pair().await.owner_trusted);
    assert!(f.inbound_gate().await.is_err());
}

// (c) After the agent is revoked (ADR-0018), the previously accepted pair
// is refused.
#[tokio::test]
async fn revoked_agent_loses_owner_trust() {
    let (_owner, f) = Fixture::same_owner().await;
    assert!(f.inbound_gate().await.is_ok(), "precondition: accepted");

    let record = RevocationRecord::sign(
        RevokedSubject::Agent(f.agent_id),
        f.agent_kp.public_key(),
        f.agent_kp.secret_key(),
        unix_now_secs(),
        None,
    )
    .expect("sign revocation");
    f.revocations
        .write()
        .await
        .verify_and_insert(record, None)
        .expect("insert revocation");

    assert!(!f.pair().await.owner_trusted);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerRevoked { .. })
    ));
}

// (4) An explicit Blocked contact beats owner trust.
#[tokio::test]
async fn blocked_contact_beats_owner_trust() {
    let (_owner, f) = Fixture::same_owner().await;
    f.contacts
        .write()
        .await
        .set_trust(&f.agent_id, TrustLevel::Blocked);
    let pair = f.pair().await;
    assert_eq!(pair.decision, TrustDecision::RejectBlocked);
    assert!(!pair.owner_trusted);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

// (5 / e) PR #896 decision 1: with a connect ACL in force, owner trust alone
// opens nothing — the stream is refused until a `principal = "owner"` entry
// exists.
#[tokio::test]
async fn owner_trust_without_owner_acl_entry_is_denied_by_connect_acl() {
    let (_owner, f) = Fixture::same_owner().await;
    f.set_connect_policy(false);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerNotInConnectAcl { .. })
    ));

    f.set_connect_policy(true);
    assert_eq!(f.inbound_gate().await.expect("gate"), vec![f.agent_id]);
}

// Invariant (Root, #911): an agent with NO valid owner certificate that
// self-announces the machine_id of a CURRENTLY ENROLLED owner machine gets
// nothing — not owner-trusted, refused by the stream gate, and not matched by
// a `principal = "owner"` connect entry. Enrollment vouches for the machine
// only; without the owner cert on the agent it must never confer trust.
// Covers both a foreign-owner agent and an owner-less (uncertified) agent.
#[tokio::test]
async fn uncertified_agent_claiming_enrolled_machine_gets_nothing() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let stranger = UserKeypair::generate().expect("stranger keygen");
    for signer in [Some(&stranger), None] {
        let f = Fixture::new(&owner, signer, None, Enrollment::Current).await;
        // Precondition: the claimed machine really is currently enrolled.
        let devices = f.trust.device_store().expect("device store installed");
        assert!(devices.is_enrolled(&f.machine_id, &owner.user_id()).await);

        assert!(!f.pair().await.owner_trusted);
        assert!(matches!(
            f.inbound_gate().await,
            Err(NetworkError::PeerTrustRejected { .. })
        ));

        // With an owner entry in force (and a Trusted contact so only the ACL
        // can refuse), the owner selector still does not match.
        f.set_connect_policy(true);
        f.contacts
            .write()
            .await
            .set_trust(&f.agent_id, TrustLevel::Trusted);
        assert!(matches!(
            f.inbound_gate().await,
            Err(NetworkError::PeerNotInConnectAcl { .. })
        ));
    }
}

// (5) The owner entry matches owner pairs only: a different owner's agent
// on an enrolled machine is refused even with the entry present.
#[tokio::test]
async fn owner_acl_entry_does_not_match_non_owner_pairs() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let stranger = UserKeypair::generate().expect("stranger keygen");
    let f = Fixture::new(&owner, Some(&stranger), None, Enrollment::Current).await;
    // Give the stranger a Trusted contact so only the ACL can refuse it.
    f.contacts
        .write()
        .await
        .set_trust(&f.agent_id, TrustLevel::Trusted);
    f.set_connect_policy(true);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerNotInConnectAcl { .. })
    ));
}

// ── Pairing comes only from the authenticated binding (#911 fix) ─────────

// (1) The discovery cache's machine_id is mutable (connect_to_agent, raw
// Direct mark_connected). Pointing it at an enrolled machine with NO
// authenticated binding must confer nothing — fail closed, as after LRU
// eviction.
#[tokio::test]
async fn cache_machine_rewrite_without_binding_gets_no_owner_trust() {
    let (_owner, mut f) = Fixture::same_owner().await;
    f.with_bindings(AuthenticatedMachineBindings::default());
    if let Some(entry) = f.cache.write().await.get_mut(&f.agent_id) {
        entry.machine_id = f.machine_id;
    }
    assert!(!f.pair().await.owner_trusted);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

// (2) The binding names machine A; the transport peer is enrolled machine B
// (the cache has been rewritten to B). No owner trust for (agent, B).
#[tokio::test]
async fn binding_to_other_machine_than_transport_peer_gets_no_owner_trust() {
    let (_owner, mut f) = Fixture::same_owner().await;
    let machine_a = MachineKeypair::generate()
        .expect("machine keygen")
        .machine_id();
    let bindings = AuthenticatedMachineBindings::default();
    crate::dm_inbox::record_authenticated_machine_binding(
        &bindings,
        f.agent_id,
        machine_a,
        unix_now_secs(),
    )
    .await;
    f.with_bindings(bindings);
    // f.machine_id (B) is enrolled and is what the cache says.
    assert!(f.devices.is_enrolled(&f.machine_id, &f.local_owner).await);
    assert!(!f.pair().await.owner_trusted);
    assert!(f.inbound_gate().await.is_err());
}

// (3) Binding == transport peer + valid owner cert + enrolled machine: trust.
// (The positive control for (1), (2) and (4) — same fixture, binding intact.)
#[tokio::test]
async fn binding_matching_transport_peer_with_cert_and_enrollment_is_trusted() {
    let (_owner, f) = Fixture::same_owner().await;
    let pair = f.pair().await;
    assert!(pair.owner_trusted);
    assert_eq!(pair.decision, TrustDecision::Accept);
    assert_eq!(f.inbound_gate().await.expect("gate"), vec![f.agent_id]);
}

// (4) #898 path: an UNVERIFIED raw Direct message calls
// `DirectMessaging::mark_connected(sender, machine)` and the cache may be
// rewritten to that machine. Neither writes the authenticated binding, so an
// agent with no binding gains no owner trust from it.
#[tokio::test]
async fn unverified_raw_direct_mark_connected_cannot_confer_owner_trust() {
    let (_owner, mut f) = Fixture::same_owner().await;
    f.with_bindings(AuthenticatedMachineBindings::default());
    let dm = crate::direct::DirectMessaging::new();
    dm.mark_connected(f.agent_id, f.machine_id).await;
    if let Some(entry) = f.cache.write().await.get_mut(&f.agent_id) {
        entry.machine_id = f.machine_id;
    }
    assert!(!f.pair().await.owner_trusted);
    assert!(matches!(
        f.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

// ── #1040: enrolled owner-sync admission for a machine with no known agent ──

/// A transport-authenticated machine whose discovery-cache entry is EMPTY
/// (no agent announced on it), seen by an install owned by `local_owner`,
/// enrolled per `enrollment` (signed by `enroller`, normally the owner).
struct UnknownMachine {
    _dir: tempfile::TempDir,
    machine_kp: MachineKeypair,
    machine_id: MachineId,
    contacts: Arc<RwLock<ContactStore>>,
    cache: Arc<RwLock<HashMap<AgentId, DiscoveredAgent>>>,
    revocations: Arc<RwLock<RevocationSet>>,
    move_state: Arc<RwLock<MoveState>>,
    connect_policy: Arc<std::sync::RwLock<Arc<ConnectPolicy>>>,
    devices: Arc<OwnerSyncStore>,
    bindings: AuthenticatedMachineBindings,
    trust: OwnerTrust,
}

impl UnknownMachine {
    async fn new(
        local_owner: &UserKeypair,
        enroller: &UserKeypair,
        enrollment: Enrollment,
    ) -> Self {
        let dir = tempfile::tempdir().expect("tmpdir");
        let machine_kp = MachineKeypair::generate().expect("machine keygen");
        let machine_id = machine_kp.machine_id();
        let devices = OwnerSyncStore::load(dir.path())
            .await
            .expect("device store");
        let now_ms = unix_now_secs().saturating_mul(1000);
        let enrolled = match enrollment {
            Enrollment::Current => {
                Some(OwnerEnrollment::sign(machine_id, enroller, now_ms, None).expect("sign"))
            }
            Enrollment::Expired => {
                Some(OwnerEnrollment::sign(machine_id, enroller, 1_000, Some(2_000)).expect("sign"))
            }
            Enrollment::None => None,
        };
        if let Some(enrolled) = enrolled {
            devices.enroll(enrolled).await.expect("enroll");
        }
        let devices = Arc::new(devices);
        let bindings = AuthenticatedMachineBindings::default();
        let trust = OwnerTrust::new(Some(local_owner.user_id()), Arc::clone(&bindings));
        trust.install_device_store(Arc::clone(&devices));
        Self {
            machine_kp,
            machine_id,
            contacts: Arc::new(RwLock::new(ContactStore::new(
                dir.path().join("contacts.json"),
            ))),
            cache: Arc::new(RwLock::new(HashMap::new())),
            revocations: Arc::new(RwLock::new(RevocationSet::new())),
            move_state: Arc::new(RwLock::new(MoveState::default())),
            connect_policy: Arc::new(std::sync::RwLock::new(Arc::new(ConnectPolicy::default()))),
            devices,
            bindings,
            trust,
            _dir: dir,
        }
    }

    async fn enrolled() -> (UserKeypair, Self) {
        let owner = UserKeypair::generate().expect("owner keygen");
        let machine = Self::new(&owner, &owner, Enrollment::Current).await;
        (owner, machine)
    }

    /// The accept loop's pre-prefix branch decision.
    async fn candidate(&self) -> bool {
        crate::Agent::enrolled_owner_sync_candidate(
            &self.cache,
            &self.revocations,
            &self.trust,
            &self.machine_id,
        )
        .await
    }

    /// The accept loop's post-prefix routing for `protocol`.
    async fn route(
        &self,
        protocol: crate::streams::StreamProtocol,
    ) -> crate::EnrolledOwnerSyncRoute<()> {
        crate::Agent::route_enrolled_owner_sync(
            &self.cache,
            &self.revocations,
            &self.trust,
            &self.machine_id,
            protocol,
            || (),
        )
        .await
    }

    /// Put a connect ACL with no entry in force: it lists no peer.
    fn enforce_empty_connect_acl(&self) {
        *self
            .connect_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Arc::new(ConnectPolicy::Enabled(ConnectAcl {
                loaded_from: std::path::PathBuf::from("/test/connect-acl.toml"),
                loaded_at_unix_ms: 0,
                allow: Vec::new(),
                owner_allow: Vec::new(),
                grant_allow: Vec::new(),
            }));
    }

    /// Whether the post-prefix routing admits `protocol` on enrollment.
    async fn admits(&self, protocol: crate::streams::StreamProtocol) -> bool {
        matches!(
            self.route(protocol).await,
            crate::EnrolledOwnerSyncRoute::Admitted(())
        )
    }

    /// Make an agent KNOWN on this machine (as a delivered announcement
    /// would), returning its id. A class A announcement also records the
    /// authenticated binding (ADR 0115 §1).
    async fn learn_agent(&self) -> AgentId {
        self.learn_agent_kp().await.agent_id()
    }

    /// [`Self::learn_agent`], keeping the key (to sign a revocation).
    async fn learn_agent_kp(&self) -> AgentKeypair {
        let agent_kp = AgentKeypair::generate().expect("agent keygen");
        let agent_id = agent_kp.agent_id();
        crate::dm_inbox::record_authenticated_machine_binding(
            &self.bindings,
            agent_id,
            self.machine_id,
            unix_now_secs(),
        )
        .await;
        self.cache.write().await.insert(
            agent_id,
            DiscoveredAgent {
                self_name: None,
                agent_id,
                machine_id: self.machine_id,
                user_id: None,
                addresses: Vec::new(),
                announced_at: 0,
                last_seen: 0,
                machine_public_key: Vec::new(),
                nat_type: None,
                can_receive_direct: None,
                is_relay: None,
                is_coordinator: None,
                reachable_via: Vec::new(),
                relay_candidates: Vec::new(),
                cert_not_after: None,
                agent_certificate: None,
                agent_public_key: agent_kp.public_key().as_bytes().to_vec(),
                cert_digest: None,
            },
        );
        agent_kp
    }

    /// #1107 post-prefix step, run after the shared gate refused a stream
    /// from a machine with known agents: is `protocol` admitted on the
    /// enrollment?
    async fn admits_over_untrusted(&self, protocol: crate::streams::StreamProtocol) -> bool {
        crate::Agent::admit_enrolled_owner_sync_over_untrusted(
            &self.cache,
            &self.contacts,
            &self.revocations,
            &self.move_state,
            &self.connect_policy,
            &self.trust,
            &self.machine_id,
            protocol,
            || (),
        )
        .await
        .is_some()
    }

    /// The accept loop's real pre-prefix admission for this machine.
    async fn pre_prefix(&self) -> Option<crate::streams::InboundAdmission> {
        crate::Agent::admit_stream_before_prefix(
            &self.cache,
            &self.contacts,
            &self.revocations,
            &self.move_state,
            &self.connect_policy,
            &self.trust,
            &self.machine_id,
            &Arc::new(crate::evidence_wire::Limits::default()),
        )
        .await
    }

    /// Pre-prefix (#1107, machine with known agents): the enrolled slot (no
    /// agent list, no stranger pool slot, not an evidence probe, but marked
    /// as a known machine so EvidenceV1 is rechecked) that only owner sync
    /// can use after the prefix.
    async fn gets_enrolled_slot(&self) -> bool {
        self.pre_prefix().await.is_some_and(|a| {
            a.agents.is_none() && a.prefix.is_none() && !a.evidence_only && a.known_machine
        })
    }

    /// The dispatch-time EvidenceV1 recheck for `admission`, run after the
    /// prefix read: `true` refuses the stream.
    async fn evidence_refused_after_prefix(
        &self,
        admission: &crate::streams::InboundAdmission,
    ) -> bool {
        crate::Agent::evidence_refused_after_prefix(
            &self.cache,
            &self.contacts,
            &self.revocations,
            &self.move_state,
            &self.connect_policy,
            &self.trust,
            &self.machine_id,
            admission,
        )
        .await
    }

    /// The shared gate under the ADR 0089 evidence-relationship rule, as the
    /// EvidenceV1 recheck runs it.
    async fn evidence_gate(&self) -> Result<Vec<AgentId>, NetworkError> {
        crate::Agent::gate_peer_machine_inbound_for_evidence(
            &self.cache,
            &self.contacts,
            &self.revocations,
            &self.move_state,
            &self.connect_policy,
            &self.trust,
            &self.machine_id,
            None,
            InboundTrustRule::EvidenceRelationship,
            false,
        )
        .await
        .map_err(|e| e.fail_closed_admission([0; 32]))
    }

    /// Both #1107 halves for a machine with known agents.
    async fn sync_v1_admitted_over_untrusted(&self) -> bool {
        self.gets_enrolled_slot().await
            && self
                .admits_over_untrusted(crate::streams::StreamProtocol::SyncV1)
                .await
    }

    /// Both halves: what an inbound SyncV1 stream actually gets.
    async fn sync_v1_admitted(&self) -> bool {
        self.candidate().await && self.admits(crate::streams::StreamProtocol::SyncV1).await
    }

    /// The shared inbound gate (datagram lane, forwards, and the accept
    /// loop for every machine outside the #1040 branch).
    async fn shared_gate(&self) -> Result<Vec<AgentId>, NetworkError> {
        crate::Agent::gate_peer_machine_inbound(
            &self.cache,
            &self.contacts,
            &self.revocations,
            &self.move_state,
            &self.connect_policy,
            &self.trust,
            &self.machine_id,
        )
        .await
    }
}

/// Kinds an enrolled machine with no known agent never gets. `SyncV1`
/// (#1040) and `ForwardV2` (#1107, whose own gate needs the signed header,
/// evidence and owner trust) are the only ones routed.
const NON_SYNC_PROTOCOLS: [crate::streams::StreamProtocol; 3] = [
    crate::streams::StreamProtocol::ForwardV1,
    crate::streams::StreamProtocol::SocksV1,
    crate::streams::StreamProtocol::WebRtcV1,
];

// #1040 positive control: the verified enrollment alone admits SyncV1 from
// a machine the discovery cache does not know. Without this the negative
// cases below would pass vacuously.
#[tokio::test]
async fn enrolled_machine_with_no_known_agent_is_admitted_for_sync_v1() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(m.cache.read().await.is_empty(), "no agent is known");
    assert!(m.sync_v1_admitted().await);
}

// #1040: nothing else is widened. An enrolled but otherwise unknown
// machine's legacy forward, SOCKS, and media streams are still denied, and
// the shared gate
// (datagram lane, forward decisions) still says `deny_not_verified`.
#[tokio::test]
async fn enrolled_machine_with_no_known_agent_gets_no_other_stream_kind() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(
        m.candidate().await,
        "precondition: the #1040 branch is taken"
    );
    for protocol in NON_SYNC_PROTOCOLS {
        assert!(
            !m.admits(protocol).await,
            "{protocol:?} from an enrolled but unknown machine must stay denied"
        );
    }
    assert!(matches!(
        m.shared_gate().await,
        Err(NetworkError::PeerNotVerified { .. })
    ));
}

// #1107: an attested forward from an enrolled machine with no known agent
// reaches the forward acceptor, whose gate then decides from the signed
// header and the evidence store. A machine that is not enrolled gets
// nothing.
#[tokio::test]
async fn enrolled_machine_with_no_known_agent_routes_forward_v2_to_its_gate() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(m.cache.read().await.is_empty(), "no agent is known");
    assert!(m.admits(crate::streams::StreamProtocol::ForwardV2).await);
}

// #1040: a transport-authenticated machine that is NOT enrolled is still
// denied its SyncV1 stream.
#[tokio::test]
async fn non_enrolled_machine_sync_v1_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let m = UnknownMachine::new(&owner, &owner, Enrollment::None).await;
    assert!(!m.candidate().await);
    assert!(!m.admits(crate::streams::StreamProtocol::SyncV1).await);
    assert!(
        !m.admits(crate::streams::StreamProtocol::ForwardV2).await,
        "#1107: a machine that is not enrolled gets no forward either"
    );
    assert!(matches!(
        m.shared_gate().await,
        Err(NetworkError::PeerNotVerified { .. })
    ));
}

// #1040: an enrollment signed by a DIFFERENT owner is not in this device's
// verified set (the signature must chain to the local owner).
#[tokio::test]
async fn foreign_owner_enrollment_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let stranger = UserKeypair::generate().expect("stranger keygen");
    let m = UnknownMachine::new(&owner, &stranger, Enrollment::Current).await;
    assert!(!m.sync_v1_admitted().await);
}

// #1040: an expired enrollment is denied.
#[tokio::test]
async fn expired_enrollment_is_denied_for_sync_v1_admission() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let m = UnknownMachine::new(&owner, &owner, Enrollment::Expired).await;
    assert!(!m.candidate().await);
    assert!(!m.admits(crate::streams::StreamProtocol::SyncV1).await);
}

// #1040: a revoked machine (ADR-0018 revocation set) is denied even though
// its enrollment still verifies, and the re-check after the prefix read
// catches a revocation that lands after the pre-prefix check.
#[tokio::test]
async fn revoked_machine_enrollment_is_denied_even_mid_admission() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(
        m.candidate().await,
        "precondition: admitted before revocation"
    );
    let record = RevocationRecord::sign(
        RevokedSubject::Machine(m.machine_id),
        m.machine_kp.public_key(),
        m.machine_kp.secret_key(),
        unix_now_secs(),
        None,
    )
    .expect("sign machine revocation");
    m.revocations
        .write()
        .await
        .verify_and_insert(record, None)
        .expect("insert machine revocation");
    assert!(
        !m.admits(crate::streams::StreamProtocol::SyncV1).await,
        "the post-prefix re-check must see the revocation"
    );
    assert!(!m.candidate().await);
}

// #1040: a deleted enrollment (`DELETE /sync/devices/:id`) is denied.
#[tokio::test]
async fn deleted_enrollment_is_denied() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(m.sync_v1_admitted().await, "precondition");
    assert!(m.devices.unenroll(&m.machine_id).await.expect("unenroll"));
    assert!(!m.sync_v1_admitted().await);
}

// #1040/#1107: once an agent is known on the machine, the shared
// agent-level gate is asked first. A TRUSTED agent keeps the shared-gate
// path: the stream carries its agent list, not the enrollment-only slot.
#[tokio::test]
async fn trusted_known_agent_on_enrolled_machine_uses_the_shared_gate() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    let agent_id = m.learn_agent().await;
    assert!(!m.candidate().await, "not the no-known-agent branch");
    m.contacts
        .write()
        .await
        .set_trust(&agent_id, TrustLevel::Trusted);
    assert_eq!(m.shared_gate().await.expect("gate"), vec![agent_id]);
    let admission = m.pre_prefix().await.expect("admitted");
    assert_eq!(admission.agents, Some(vec![agent_id]));
    assert!(admission.prefix.is_none());
}

// #1107 RED->GREEN: the device restarted and announced anonymously, so the
// receiver knows a certless agent on the enrolled machine whose trust is
// only Unknown. SyncV1 is admitted on the enrollment (as if the machine had
// not announced), with no agent attached and no registry written.
#[tokio::test]
async fn untrusted_known_agent_on_enrolled_machine_is_admitted_for_sync_v1() {
    use crate::streams::StreamProtocol;
    let (_owner, m) = UnknownMachine::enrolled().await;
    let agent_id = m.learn_agent().await;
    assert!(matches!(
        m.shared_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
    let cache_before = format!("{:?}", m.cache.read().await.get(&agent_id));
    let bindings_before = m.bindings.read().await.agents_on_machine(m.machine_id, 16);

    assert!(m.sync_v1_admitted_over_untrusted().await);

    // Nothing else is widened: other kinds go to the shared gate, which
    // refuses them; ForwardV2 keeps its own (#1869) no-known-agent rule.
    for protocol in NON_SYNC_PROTOCOLS
        .into_iter()
        .chain([StreamProtocol::ForwardV2])
    {
        assert!(!m.admits_over_untrusted(protocol).await, "{protocol:?}");
        assert_eq!(
            m.route(protocol).await,
            crate::EnrolledOwnerSyncRoute::SharedGate
        );
    }
    // The admission granted nothing and wrote nothing.
    assert_eq!(
        format!("{:?}", m.cache.read().await.get(&agent_id)),
        cache_before
    );
    assert_eq!(
        m.bindings.read().await.agents_on_machine(m.machine_id, 16),
        bindings_before
    );
    assert!(m.contacts.read().await.get(&agent_id).is_none());
    let pair = m
        .trust
        .evaluate_pair(
            &m.contacts,
            &m.cache,
            &m.revocations,
            &agent_id,
            &m.machine_id,
        )
        .await;
    assert!(!pair.owner_trusted);
    assert_eq!(pair.decision, TrustDecision::Unknown);
}

// #1107: an untrusted agent on a machine that is NOT enrolled gets nothing.
#[tokio::test]
async fn untrusted_known_agent_on_unenrolled_machine_is_denied() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let m = UnknownMachine::new(&owner, &owner, Enrollment::None).await;
    m.learn_agent().await;
    assert!(!m.gets_enrolled_slot().await);
    assert!(
        !m.admits_over_untrusted(crate::streams::StreamProtocol::SyncV1)
            .await
    );
}

// #1876 review (P2): the #1107 enrolled slot is given to a machine whose
// known agent lacks only trust. If that last agent is revoked during the
// prefix wait, its discovery entry goes away but the machine stays
// unrevoked. An EvidenceV1 prefix on that slot must still get the
// evidence-gate recheck; the machine must not become a stranger bypass.
#[tokio::test]
async fn evidence_prefix_on_enrolled_slot_is_rechecked_after_last_agent_revoked() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    let agent_kp = m.learn_agent_kp().await;
    let agent_id = agent_kp.agent_id();
    let admission = m.pre_prefix().await.expect("admitted");
    assert!(
        admission.agents.is_none() && admission.prefix.is_none(),
        "precondition: the #1107 enrolled slot"
    );
    // While the agent is known, the recheck is the evidence gate's verdict.
    assert_eq!(
        m.evidence_refused_after_prefix(&admission).await,
        m.evidence_gate().await.is_err(),
        "a known agent is judged by the evidence gate"
    );

    // The agent is revoked during the prefix wait. This applies the effects
    // of the receive path (`apply_legacy_revocation_records`) directly: the
    // verified record goes into the revocation set, the agent's discovery
    // entry is removed, the agent is blocked as a contact, and its
    // attribution relationship is cleared. The machine is NOT revoked.
    let record = RevocationRecord::sign(
        RevokedSubject::Agent(agent_id),
        agent_kp.public_key(),
        agent_kp.secret_key(),
        unix_now_secs(),
        None,
    )
    .expect("sign agent revocation");
    m.revocations
        .write()
        .await
        .verify_and_insert(record, None)
        .expect("insert agent revocation");
    assert!(m.cache.write().await.remove(&agent_id).is_some());
    m.contacts
        .write()
        .await
        .set_trust(&agent_id, TrustLevel::Blocked);
    m.trust.set_attribution_relationship(agent_id, false).await;
    assert!(!m.revocations.read().await.is_machine_revoked(&m.machine_id));
    assert!(m.cache.read().await.is_empty(), "no agent is known now");
    assert!(matches!(
        m.evidence_gate().await,
        Err(NetworkError::PeerNotVerified { .. })
    ));

    assert!(
        m.evidence_refused_after_prefix(&admission).await,
        "a machine known at pre-prefix must still be rechecked after its agents vanish"
    );
}

// #1876 control: an enrolled machine that never had a known agent keeps its
// #1040 EvidenceV1 behaviour. The post-prefix recheck does not refuse it.
#[tokio::test]
async fn evidence_prefix_on_never_known_enrolled_slot_is_not_refused_by_the_recheck() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(m.cache.read().await.is_empty(), "no agent is known");
    let admission = m.pre_prefix().await.expect("admitted");
    assert!(admission.agents.is_none() && admission.prefix.is_none());
    assert!(
        !admission.recheck_evidence(),
        "never known: no recheck marker"
    );
    assert!(!m.evidence_refused_after_prefix(&admission).await);
}

/// The shared gate with only missing trust waived (#1107), as the
/// enrollment path runs it.
async fn waived_gate(m: &UnknownMachine) -> Result<Vec<AgentId>, NetworkError> {
    crate::Agent::gate_peer_machine_inbound_for_evidence(
        &m.cache,
        &m.contacts,
        &m.revocations,
        &m.move_state,
        &m.connect_policy,
        &m.trust,
        &m.machine_id,
        None,
        InboundTrustRule::EnrolledOwnerSync,
        false,
    )
    .await
    .map_err(|e| e.fail_closed_admission([0; 32]))
}

// The connect ACL lists loopback forward targets, so it does not stop
// `SyncV1` from a verified enrolled machine, whether its known agent is
// trusted or not. The ACL still refuses every other protocol.
#[tokio::test]
async fn connect_acl_does_not_refuse_sync_v1_from_enrolled_machine() {
    use crate::streams::StreamProtocol;
    for trust in [TrustLevel::Trusted, TrustLevel::Unknown] {
        let (_owner, m) = UnknownMachine::enrolled().await;
        let agent_id = m.learn_agent().await;
        m.contacts.write().await.set_trust(&agent_id, trust);
        m.enforce_empty_connect_acl();
        let refusal = m.shared_gate().await.expect_err("shared gate");
        if trust == TrustLevel::Trusted {
            assert!(matches!(refusal, NetworkError::PeerNotInConnectAcl { .. }));
        }

        assert!(m.gets_enrolled_slot().await, "{trust:?}: pre-prefix");
        assert!(
            m.admits_over_untrusted(StreamProtocol::SyncV1).await,
            "{trust:?}: post-prefix"
        );

        for protocol in NON_SYNC_PROTOCOLS
            .into_iter()
            .chain([StreamProtocol::ForwardV2])
        {
            assert!(!m.admits_over_untrusted(protocol).await, "{protocol:?}");
        }
        let admission = m.pre_prefix().await.expect("enrolled slot");
        assert!(
            m.evidence_refused_after_prefix(&admission).await,
            "{trust:?}: EvidenceV1 on the enrolled slot"
        );
    }
}

// With the connect ACL disabled, the shared gate refuses an agent that only a
// Connect grant admits. The grant must not cost an enrolled machine its owner
// sync, and still opens nothing else.
#[tokio::test]
async fn connect_grant_does_not_refuse_sync_v1_from_enrolled_machine() {
    let (owner, m) = UnknownMachine::enrolled().await;
    let agent_id = m.learn_agent().await;
    let local_agent = AgentKeypair::generate().expect("local agent").agent_id();
    let grants = Arc::new(ShareGrantStore::in_memory(
        local_agent,
        Some(owner.user_id()),
    ));
    let now = unix_now_secs();
    let grant = ShareGrant::sign(
        &owner,
        [0xA2; 32],
        Grantee::Agent(agent_id),
        vec![local_agent],
        vec![ShareCap::Connect { ports: vec![22] }],
        now - 60,
        now + 3600,
    )
    .expect("sign grant");
    grants.accept(grant, now).await.expect("accept grant");
    m.trust.install_share_grant_store(grants);

    assert!(matches!(
        m.shared_gate().await,
        Err(NetworkError::PeerNotInConnectAcl { .. })
    ));
    assert!(m.sync_v1_admitted_over_untrusted().await);
    assert!(
        !m.admits_over_untrusted(crate::streams::StreamProtocol::ForwardV2)
            .await
    );
}

// Without a current enrollment by this owner, a connect ACL deny is final
// for `SyncV1` too.
#[tokio::test]
async fn connect_acl_refuses_sync_v1_without_verified_enrollment() {
    let owner = UserKeypair::generate().expect("owner keygen");
    let stranger = UserKeypair::generate().expect("stranger keygen");
    for (enroller, enrollment) in [
        (&owner, Enrollment::None),
        (&owner, Enrollment::Expired),
        (&stranger, Enrollment::Current),
    ] {
        let m = UnknownMachine::new(&owner, enroller, enrollment).await;
        let agent_id = m.learn_agent().await;
        m.contacts
            .write()
            .await
            .set_trust(&agent_id, TrustLevel::Trusted);
        assert!(m.shared_gate().await.is_ok(), "precondition: trusted");
        m.enforce_empty_connect_acl();
        assert!(m.pre_prefix().await.is_none());
        assert!(
            !m.admits_over_untrusted(crate::streams::StreamProtocol::SyncV1)
                .await
        );
    }
}

// #1107: every explicit deny of the agent or machine still wins over the
// enrollment, with and without a connect ACL in force. Each case keeps an
// Unknown agent on the enrolled machine and adds one deny; the waived gate
// names the deny, and neither half admits.
#[tokio::test]
async fn explicit_denies_on_enrolled_machine_still_refuse_sync_v1() {
    #[derive(Debug, Clone, Copy)]
    enum Deny {
        Blocked,
        MachinePin,
        AgentRevoked,
        MachineRevoked,
        ExpiredCert,
        BindingRetired,
        SecondAgentBlocked,
    }
    let denies = [
        Deny::Blocked,
        Deny::MachinePin,
        Deny::AgentRevoked,
        Deny::MachineRevoked,
        Deny::ExpiredCert,
        Deny::BindingRetired,
        Deny::SecondAgentBlocked,
    ];
    for (deny, acl) in denies
        .into_iter()
        .flat_map(|deny| [(deny, false), (deny, true)])
    {
        let (_owner, m) = UnknownMachine::enrolled().await;
        if acl {
            m.enforce_empty_connect_acl();
        }
        let agent_kp = m.learn_agent_kp().await;
        let agent_id = agent_kp.agent_id();
        assert!(waived_gate(&m).await.is_ok(), "{deny:?}: precondition");
        let record = match deny {
            Deny::AgentRevoked => Some(RevocationRecord::sign(
                RevokedSubject::Agent(agent_id),
                agent_kp.public_key(),
                agent_kp.secret_key(),
                unix_now_secs(),
                None,
            )),
            Deny::MachineRevoked => Some(RevocationRecord::sign(
                RevokedSubject::Machine(m.machine_id),
                m.machine_kp.public_key(),
                m.machine_kp.secret_key(),
                unix_now_secs(),
                None,
            )),
            _ => None,
        };
        if let Some(record) = record {
            m.revocations
                .write()
                .await
                .verify_and_insert(record.expect("sign"), None)
                .expect("insert");
        }
        match deny {
            Deny::Blocked => m
                .contacts
                .write()
                .await
                .set_trust(&agent_id, TrustLevel::Blocked),
            Deny::MachinePin => {
                let mut contacts = m.contacts.write().await;
                let other = MachineId([7; 32]);
                contacts.add_machine(&agent_id, crate::contacts::MachineRecord::new(other, None));
                assert!(contacts.pin_machine(&agent_id, &other));
            }
            Deny::AgentRevoked | Deny::MachineRevoked => {}
            Deny::ExpiredCert => {
                if let Some(entry) = m.cache.write().await.get_mut(&agent_id) {
                    entry.cert_not_after = Some(1);
                }
            }
            Deny::BindingRetired => {
                m.revocations.write().await.union_bundle_retired(&[
                    crate::revocation::AgentMachineBinding {
                        agent: agent_id,
                        machine: m.machine_id,
                        move_epoch: 1,
                    },
                ]);
            }
            Deny::SecondAgentBlocked => {
                let second = m.learn_agent().await;
                m.contacts
                    .write()
                    .await
                    .set_trust(&second, TrustLevel::Blocked);
            }
        }
        let reason = waived_gate(&m).await;
        let named = match deny {
            Deny::Blocked | Deny::MachinePin | Deny::SecondAgentBlocked => {
                matches!(reason, Err(NetworkError::PeerTrustRejected { .. }))
            }
            Deny::AgentRevoked => matches!(reason, Err(NetworkError::PeerRevoked { .. })),
            // A revoked machine is not enrolled any more; the gate also
            // names the revocation.
            Deny::MachineRevoked => matches!(reason, Err(NetworkError::PeerRevoked { .. })),
            Deny::ExpiredCert | Deny::BindingRetired => {
                matches!(reason, Err(NetworkError::PeerNotVerified { .. }))
            }
        };
        assert!(named, "{deny:?}: {reason:?}");
        assert!(!m.gets_enrolled_slot().await, "{deny:?}: pre-prefix");
        assert!(
            !m.admits_over_untrusted(crate::streams::StreamProtocol::SyncV1)
                .await,
            "{deny:?}: post-prefix"
        );
    }
}

// #1044 review round 1 (P2), kept for #1107: the pre-prefix check found no
// known agent, but a BLOCKED agent on the machine becomes known while the
// prefix is read. The post-prefix routing must send the stream to the
// shared gate (which denies it), and the #1107 step must not admit it on
// the enrollment either: an explicit deny is judged at dispatch time.
#[tokio::test]
async fn agent_learned_during_prefix_read_goes_through_the_shared_gate() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(m.candidate().await, "pre-prefix: enrolled, no known agent");
    let agent_id = m.learn_agent().await;
    m.contacts
        .write()
        .await
        .set_trust(&agent_id, TrustLevel::Blocked);
    assert_eq!(
        m.route(crate::streams::StreamProtocol::SyncV1).await,
        crate::EnrolledOwnerSyncRoute::SharedGate,
        "an agent known at admission time must not ride the enrollment-only path"
    );
    assert!(matches!(
        m.shared_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
    assert!(
        !m.admits_over_untrusted(crate::streams::StreamProtocol::SyncV1)
            .await
    );
}

// #1044 P2, the ACL arm: the newly known agent is otherwise acceptable
// (a Trusted contact) but not on an Enabled connect ACL. The shared gate's
// ACL refuses it; the enrollment then admits `SyncV1` only.
#[tokio::test]
async fn agent_learned_during_prefix_read_gets_sync_v1_despite_the_connect_acl() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    assert!(m.candidate().await, "pre-prefix: enrolled, no known agent");
    let agent_id = m.learn_agent().await;
    m.contacts
        .write()
        .await
        .set_trust(&agent_id, TrustLevel::Trusted);
    assert!(
        m.shared_gate().await.is_ok(),
        "precondition: trusted passes"
    );
    m.enforce_empty_connect_acl();
    assert_eq!(
        m.route(crate::streams::StreamProtocol::SyncV1).await,
        crate::EnrolledOwnerSyncRoute::SharedGate
    );
    assert!(matches!(
        m.shared_gate().await,
        Err(NetworkError::PeerNotInConnectAcl { .. })
    ));
    assert!(
        m.admits_over_untrusted(crate::streams::StreamProtocol::SyncV1)
            .await
    );
}

// #1044 P2: the admission closure runs only on the enrollment-only path,
// and never when an agent is known (the handoff is decided under the same
// discovery-cache guard as the "no known agent" check).
#[tokio::test]
async fn admission_closure_runs_only_while_no_agent_is_known() {
    let (_owner, m) = UnknownMachine::enrolled().await;
    let mut ran = false;
    let route = crate::Agent::route_enrolled_owner_sync(
        &m.cache,
        &m.revocations,
        &m.trust,
        &m.machine_id,
        crate::streams::StreamProtocol::SyncV1,
        || ran = true,
    )
    .await;
    assert_eq!(route, crate::EnrolledOwnerSyncRoute::Admitted(()));
    assert!(ran);
    m.learn_agent().await;
    let mut ran = false;
    let route = crate::Agent::route_enrolled_owner_sync(
        &m.cache,
        &m.revocations,
        &m.trust,
        &m.machine_id,
        crate::streams::StreamProtocol::SyncV1,
        || ran = true,
    )
    .await;
    assert_eq!(route, crate::EnrolledOwnerSyncRoute::SharedGate);
    assert!(!ran, "no enrollment-only handoff once an agent is known");
}

// #1040: an install without the owner device set installed (or without an
// owner) admits nothing on enrollment.
#[tokio::test]
async fn no_device_store_or_no_owner_admits_nothing() {
    let (owner, mut m) = UnknownMachine::enrolled().await;
    m.trust = OwnerTrust::new(
        Some(owner.user_id()),
        AuthenticatedMachineBindings::default(),
    );
    assert!(!m.sync_v1_admitted().await, "no device store installed");
    m.trust = OwnerTrust::new(None, AuthenticatedMachineBindings::default());
    m.trust.install_device_store(Arc::clone(&m.devices));
    assert!(!m.sync_v1_admitted().await, "ownerless install");
}

/// Inert production admission regression: no QUIC node, sockets, or gossip.
#[tokio::test(start_paused = true)]
async fn s3_stream_gate_silent_strangers_cannot_block_known_or_enrolled_sync() {
    use crate::streams::{read_protocol_prefix, StreamProtocol, PREFIX_READ_TIMEOUT};
    use tokio::io::AsyncWriteExt;
    let (_owner, f) = Fixture::same_owner().await;
    let limits = Arc::new(crate::evidence_wire::Limits::default());
    let mut held = Vec::new();
    let mut silent_writers = Vec::new();
    for id in 0..16 {
        let machine = MachineId([id; 32]);
        for _ in 0..2 {
            let admission = crate::Agent::admit_stream_before_prefix(
                &f.cache,
                &f.contacts,
                &f.revocations,
                &f.move_state,
                &f.connect_policy,
                &f.trust,
                &machine,
                &limits,
            )
            .await
            .unwrap();
            assert!(admission.agents.is_none());
            assert!(admission.prefix.is_some());
            let (tx, mut rx) = tokio::io::duplex(1);
            silent_writers.push(tx);
            held.push(tokio::spawn(async move {
                let _admission = admission;
                tokio::time::timeout(PREFIX_READ_TIMEOUT, read_protocol_prefix(&mut rx)).await
            }));
        }
        assert!(crate::Agent::admit_stream_before_prefix(
            &f.cache,
            &f.contacts,
            &f.revocations,
            &f.move_state,
            &f.connect_policy,
            &f.trust,
            &machine,
            &limits,
        )
        .await
        .is_none());
    }
    tokio::task::yield_now().await; // All silent readers are now pending.
    assert!(limits.admit_prefix(MachineId([99; 32])).is_none());
    assert_eq!(
        limits
            .prefix_refused
            .load(std::sync::atomic::Ordering::Relaxed),
        17
    );
    let start = tokio::time::Instant::now();
    // Exercise the same pre-prefix admission as the production accept loop.
    let known = crate::Agent::admit_stream_before_prefix(
        &f.cache,
        &f.contacts,
        &f.revocations,
        &f.move_state,
        &f.connect_policy,
        &f.trust,
        &f.machine_id,
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(known.agents, Some(vec![f.agent_id]));
    assert!(known.prefix.is_none());
    let (mut tx, mut rx) = tokio::io::duplex(1);
    tx.write_u8(StreamProtocol::SyncV1.as_u8()).await.unwrap();
    assert_eq!(
        read_protocol_prefix(&mut rx).await.unwrap(),
        StreamProtocol::SyncV1
    );
    assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    assert!(held.iter().all(|task| !task.is_finished()));
    // The enrolled-only path also bypasses the saturated pool and still
    // admits only owner sync when no agent is known.
    f.cache.write().await.clear();
    let enrolled = crate::Agent::admit_stream_before_prefix(
        &f.cache,
        &f.contacts,
        &f.revocations,
        &f.move_state,
        &f.connect_policy,
        &f.trust,
        &f.machine_id,
        &limits,
    )
    .await
    .unwrap();
    assert!(enrolled.agents.is_none() && enrolled.prefix.is_none());
    let delivered = crate::Agent::route_enrolled_owner_sync(
        &f.cache,
        &f.revocations,
        &f.trust,
        &f.machine_id,
        StreamProtocol::SyncV1,
        || true,
    )
    .await;
    assert!(matches!(
        delivered,
        crate::EnrolledOwnerSyncRoute::Admitted(true)
    ));
    for task in held {
        task.abort();
        let _ = task.await;
    }
    assert!(limits.admit_prefix(MachineId([99; 32])).is_some());
}

#[tokio::test]
async fn s3_stream_gate_known_denial_precedes_prefix_admission() {
    let (_owner, mut f) = Fixture::same_owner().await;
    f.trust = OwnerTrust::new(None, AuthenticatedMachineBindings::default());
    let limits = Arc::new(crate::evidence_wire::Limits::default());
    assert!(crate::Agent::admit_stream_before_prefix(
        &f.cache,
        &f.contacts,
        &f.revocations,
        &f.move_state,
        &f.connect_policy,
        &f.trust,
        &f.machine_id,
        &limits,
    )
    .await
    .is_none());
    assert_eq!(
        limits
            .prefix_refused
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn s3_enrolled_machine_gets_reserved_evidence_capacity_without_discovery() {
    let (_owner, f) = UnknownMachine::enrolled().await;
    let limits = Arc::new(crate::evidence_wire::Limits::default());
    let strangers: Vec<_> = (0..4)
        .map(|id| limits.admit(MachineId([id; 32]), false).unwrap())
        .collect();
    let related =
        crate::evidence_wire::reserved_peer(None, &f.trust, &f.revocations, f.machine_id).await;
    assert!(related);
    assert!(limits.admit(f.machine_id, related).is_some());
    let stranger = MachineId([99; 32]);
    let related =
        crate::evidence_wire::reserved_peer(None, &f.trust, &f.revocations, stranger).await;
    assert!(!related);
    assert!(limits.admit(stranger, related).is_none());
    drop(strangers);
}

/// WHY (Codex P2 on #1488): `grant_access` must read the injected clock after
/// the contact-store lock, not before. A grant that expires while that
/// read awaits a contended write lock must come back empty, not Allow.
#[tokio::test]
async fn grant_access_denies_grant_that_expired_during_contact_lock_wait() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let owner = UserKeypair::generate().expect("owner keygen");
    let local_agent = AgentKeypair::generate().expect("local agent").agent_id();
    let remote_agent = AgentKeypair::generate().expect("remote agent").agent_id();
    let remote_machine = MachineKeypair::generate()
        .expect("remote machine")
        .machine_id();

    let bindings = AuthenticatedMachineBindings::default();
    let t0 = 1_700_000_000u64;
    crate::dm_inbox::record_authenticated_machine_binding(
        &bindings,
        remote_agent,
        remote_machine,
        t0,
    )
    .await;

    let clock = Arc::new(AtomicU64::new(t0));
    let clock_task = Arc::clone(&clock);
    let trust = OwnerTrust::new(Some(owner.user_id()), bindings)
        .with_clock(Arc::new(move || clock_task.load(Ordering::SeqCst)));
    let grants = Arc::new(ShareGrantStore::in_memory(
        local_agent,
        Some(owner.user_id()),
    ));
    let expiry = t0 + 2;
    let grant = ShareGrant::sign(
        &owner,
        [0xA1; 32],
        Grantee::Agent(remote_agent),
        vec![local_agent],
        vec![ShareCap::Connect { ports: vec![22] }],
        t0.saturating_sub(60),
        expiry,
    )
    .expect("sign short-lived grant");
    grants.accept(grant, t0).await.expect("accept grant");
    trust.install_share_grant_store(grants);

    let dir = tempfile::tempdir().expect("tmpdir");
    let contacts = Arc::new(RwLock::new(ContactStore::new(
        dir.path().join("contacts.json"),
    )));
    let cache = Arc::new(RwLock::new(HashMap::new()));
    let revocations = Arc::new(RwLock::new(RevocationSet::new()));

    // Control: construction clock is still t0 after the contact read.
    let live = trust
        .grant_access_at(
            &contacts,
            &cache,
            &revocations,
            &remote_agent,
            &remote_machine,
            true,
        )
        .await;
    assert!(
        live.allows_connect_port(22),
        "control: grant must admit Connect at T0"
    );

    // Hold the write lock so grant_access's contact read blocks until we
    // advance the injected clock past expiry and release.
    let held = contacts.write().await;
    let trust_task = trust.clone();
    let contacts_task = Arc::clone(&contacts);
    let cache_task = Arc::clone(&cache);
    let revocations_task = Arc::clone(&revocations);
    let pending = tokio::spawn(async move {
        trust_task
            .grant_access(
                &contacts_task,
                &cache_task,
                &revocations_task,
                &remote_agent,
                &remote_machine,
            )
            .await
    });
    // Let the spawned task park on the contact read before advancing time.
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    clock.store(expiry + 1, Ordering::SeqCst);
    drop(held);

    let access = pending.await.expect("grant_access task");
    assert!(
        !access.allows_connect_port(22) && access.is_empty(),
        "grant that expired during contact-lock wait must not admit: {access:?}"
    );
}

#[tokio::test]
async fn is_owner_trusted_returns_busy_when_evidence_not_ready_now() {
    let dir = tempfile::tempdir().expect("tempdir");
    let owner = UserKeypair::generate().expect("owner");
    let sender = AgentKeypair::generate().expect("sender");
    let machine = MachineKeypair::generate().expect("machine");
    let now_secs = unix_now_secs();
    let now_ms = now_secs.saturating_mul(1000);

    let devices = Arc::new(
        OwnerSyncStore::load(dir.path())
            .await
            .expect("owner sync store"),
    );
    let enrollment = crate::owner_sync::OwnerEnrollment::sign(
        machine.machine_id(),
        &owner,
        now_ms.saturating_sub(1_000),
        None,
    )
    .expect("enrollment");
    devices.enroll(enrollment).await.expect("enroll");

    let bindings = Arc::new(RwLock::new(
        crate::dm_inbox::AuthenticatedMachineBindingCache::default(),
    ));
    let trust = OwnerTrust::new(Some(owner.user_id()), Arc::clone(&bindings));
    trust.install_device_store(devices);
    let contacts = Arc::new(RwLock::new(ContactStore::new(
        dir.path().join("contacts.json"),
    )));
    let cache: Arc<RwLock<HashMap<AgentId, DiscoveredAgent>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let revocations = Arc::new(RwLock::new(RevocationSet::new()));

    let cert = AgentCertificate::issue(&owner, &sender).expect("cert");
    let mut rec = crate::peer_evidence::record_for_test(&sender, &machine, now_ms, now_ms);
    rec.certificate = Some(cert.to_storage_bytes().expect("cert bytes"));
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        AgentId([0xAA; 32]),
        trust.clone(),
        Arc::clone(&revocations),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence_store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            now_ms,
        )
        .expect("open evidence store"),
    );
    evidence_store
        .ingest(rec, crate::peer_evidence::IngestSource::Hello, now_ms)
        .expect("ingest");

    let (runtime, ready) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
    trust.install_evidence(&runtime);

    // While `!runtime.ready_now()`, nonblocking evaluation must return Busy
    // rather than Unknown.
    let before = trust
        .evaluate_pair_with_origin_eval(
            &contacts,
            &cache,
            &revocations,
            &sender.agent_id(),
            &machine.machine_id(),
            true,
        )
        .await;
    assert_eq!(before, NonblockingEval::Busy);

    // Once startup load finishes (`ready.cancel()`), the evidence-backed
    // same-owner cert resolves to Accept with owner_trusted=true.
    ready.cancel();
    let after = trust
        .evaluate_pair_with_origin_eval(
            &contacts,
            &cache,
            &revocations,
            &sender.agent_id(),
            &machine.machine_id(),
            true,
        )
        .await;
    assert_eq!(
        after,
        NonblockingEval::Done(PairTrust {
            decision: TrustDecision::Accept,
            owner_trusted: true,
        })
    );
}

#[tokio::test]
async fn resync_hold_fails_closed_in_is_owner_trusted_and_try_verified_sender_owner() {
    let owner = UserKeypair::generate().expect("owner");
    let fix = Fixture::new(&owner, Some(&owner), None, Enrollment::Current).await;

    assert!(
        fix.trust
            .is_owner_trusted(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );
    assert_eq!(
        fix.trust
            .try_verified_sender_owner(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        NonblockingEval::Done(Some(owner.user_id()))
    );

    *fix.revocations.write().await =
        RevocationSet::quarantined_carrier(crate::revocation::REVOCATION_CARRIER_V1);

    assert!(
        !fix.trust
            .is_owner_trusted(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );
    assert_eq!(
        fix.trust
            .is_owner_trusted_nonblocking(
                &fix.cache,
                &fix.revocations,
                &fix.agent_id,
                &fix.machine_id,
            )
            .await,
        NonblockingEval::Done(false)
    );
    assert!(
        !fix.trust
            .is_cached_same_owner(
                &fix.cache,
                &fix.revocations,
                &fix.agent_id,
                &fix.machine_id,
                true,
            )
            .await
    );
    assert!(
        !fix.trust
            .is_cached_same_owner_dm(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );
    assert_eq!(
        fix.trust
            .try_verified_sender_owner(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        NonblockingEval::Done(None)
    );
}

#[tokio::test]
async fn same_owner_autolink_rule5_intact_unenrolled_not_owner_trusted() {
    let owner = UserKeypair::generate().expect("owner");
    let fix = Fixture::new(&owner, Some(&owner), None, Enrollment::None).await;

    assert_eq!(
        fix.trust
            .is_same_owner_certified_dm_eval(
                &fix.cache,
                &fix.revocations,
                &fix.agent_id,
                &fix.machine_id,
                false,
            )
            .await,
        NonblockingEval::Done(true)
    );
    assert!(
        fix.trust
            .is_cached_same_owner_dm(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );
    assert!(
        !fix.trust
            .is_cached_same_owner(
                &fix.cache,
                &fix.revocations,
                &fix.agent_id,
                &fix.machine_id,
                true,
            )
            .await,
        "public v0.64 is_cached_same_owner must retain enrolment-required semantics"
    );

    assert!(
        !fix.trust
            .is_owner_trusted(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        "rule 5 must remain intact for exec/connect/sync/harness wake"
    );
    assert_eq!(
        fix.trust
            .is_owner_trusted_nonblocking(
                &fix.cache,
                &fix.revocations,
                &fix.agent_id,
                &fix.machine_id,
            )
            .await,
        NonblockingEval::Done(false)
    );
    let pair = fix
        .trust
        .evaluate_pair(
            &fix.contacts,
            &fix.cache,
            &fix.revocations,
            &fix.agent_id,
            &fix.machine_id,
        )
        .await;
    assert!(!pair.owner_trusted);
    assert_eq!(pair.decision, TrustDecision::Unknown);
    assert!(matches!(
        fix.inbound_gate().await,
        Err(NetworkError::PeerTrustRejected { .. })
    ));
}

#[tokio::test]
async fn same_owner_autolink_cached_same_owner_requires_attestation() {
    let owner = UserKeypair::generate().expect("owner");
    let mut fix = Fixture::new(&owner, Some(&owner), None, Enrollment::None).await;

    // 1. Matching authenticated binding -> true.
    assert!(
        fix.trust
            .is_cached_same_owner_dm(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );

    // 2. Binding pointing to a different machine -> false.
    let wrong_bindings = AuthenticatedMachineBindings::default();
    crate::dm_inbox::record_authenticated_machine_binding(
        &wrong_bindings,
        fix.agent_id,
        MachineId([0x77; 32]),
        unix_now_secs(),
    )
    .await;
    fix.with_bindings(wrong_bindings);
    assert!(
        !fix.trust
            .is_cached_same_owner_dm(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );

    // 3. No binding and no evidence -> false.
    fix.with_bindings(AuthenticatedMachineBindings::default());
    assert!(
        !fix.trust
            .is_cached_same_owner_dm(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );

    // 4. No binding, but usable ADR 0089 evidence for (agent, machine) -> true.
    let now_ms = unix_now_secs().saturating_mul(1000);
    let mut rec =
        crate::peer_evidence::record_for_test(&fix.agent_kp, &fix.machine_kp, now_ms, now_ms);
    let cert = AgentCertificate::issue(&owner, &fix.agent_kp).expect("cert");
    rec.certificate = Some(cert.to_storage_bytes().expect("cert bytes"));
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        AgentId([0xAA; 32]),
        fix.trust.clone(),
        Arc::clone(&fix.revocations),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence_store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            fix._dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            now_ms,
        )
        .expect("open evidence store"),
    );
    evidence_store
        .ingest(rec, crate::peer_evidence::IngestSource::Hello, now_ms)
        .expect("ingest");
    let (runtime, ready) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
    ready.cancel();
    fix.trust.install_evidence(&runtime);

    assert!(
        fix.trust
            .is_cached_same_owner_dm(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );
}

#[tokio::test]
async fn own_machine_trust_eval_distinguishes_four_outcomes() {
    let (owner, mut fix) = Fixture::same_owner().await;

    // 1. Trusted: valid owner cert, authenticated binding, enrolled machine.
    assert!(matches!(
        fix.trust
            .own_machine_trust_eval(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        OwnMachineOutcome::Trusted { .. }
    ));

    // 2. DefiniteNegative: no local owner or no device store.
    let no_owner = OwnerTrust::new(None, AuthenticatedMachineBindings::default());
    assert_eq!(
        no_owner
            .own_machine_trust_eval(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        OwnMachineOutcome::DefiniteNegative
    );
    let no_devices = OwnerTrust::new(
        Some(owner.user_id()),
        AuthenticatedMachineBindings::default(),
    );
    assert_eq!(
        no_devices
            .own_machine_trust_eval(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        OwnMachineOutcome::DefiniteNegative
    );

    // 3. DefiniteNegative: bound to another machine.
    let other_machine = MachineKeypair::generate().expect("other machine");
    assert_eq!(
        fix.trust
            .own_machine_trust_eval(
                &fix.cache,
                &fix.revocations,
                &fix.agent_id,
                &other_machine.machine_id()
            )
            .await,
        OwnMachineOutcome::DefiniteNegative
    );

    // 4. DefiniteNegative: wrong-owner certificate.
    let other_owner = UserKeypair::generate().expect("other owner");
    let foreign_fix = Fixture::new(&owner, Some(&other_owner), None, Enrollment::Current).await;
    assert_eq!(
        foreign_fix
            .trust
            .own_machine_trust_eval(
                &foreign_fix.cache,
                &foreign_fix.revocations,
                &foreign_fix.agent_id,
                &foreign_fix.machine_id
            )
            .await,
        OwnMachineOutcome::DefiniteNegative
    );

    // 5. DefiniteNegative: expired certificate.
    let expired_fix = Fixture::new(&owner, Some(&owner), Some(1), Enrollment::Current).await;
    assert_eq!(
        expired_fix
            .trust
            .own_machine_trust_eval(
                &expired_fix.cache,
                &expired_fix.revocations,
                &expired_fix.agent_id,
                &expired_fix.machine_id
            )
            .await,
        OwnMachineOutcome::DefiniteNegative
    );

    // 6. DefiniteNegative: unenrolled machine and revocation_resync_required.
    let unenrolled_fix = Fixture::new(&owner, Some(&owner), None, Enrollment::None).await;
    assert_eq!(
        unenrolled_fix
            .trust
            .own_machine_trust_eval(
                &unenrolled_fix.cache,
                &unenrolled_fix.revocations,
                &unenrolled_fix.agent_id,
                &unenrolled_fix.machine_id
            )
            .await,
        OwnMachineOutcome::DefiniteNegative
    );
    *fix.revocations.write().await =
        RevocationSet::quarantined_carrier(crate::revocation::REVOCATION_CARRIER_V1);
    assert_eq!(
        fix.trust
            .own_machine_trust_eval(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        OwnMachineOutcome::DefiniteNegative
    );
    *fix.revocations.write().await = RevocationSet::new();

    // 7. Busy while evidence store is loading, Absent once loaded with no record.
    fix.with_bindings(AuthenticatedMachineBindings::default());
    fix.cache.write().await.clear();
    let now_ms = unix_now_secs().saturating_mul(1000);
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        AgentId([0xAA; 32]),
        fix.trust.clone(),
        Arc::clone(&fix.revocations),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence_store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            fix._dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            now_ms,
        )
        .expect("open evidence store"),
    );
    let (runtime, ready) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(Arc::clone(&evidence_store));
    fix.trust.install_evidence(&runtime);
    assert_eq!(
        fix.trust
            .own_machine_trust_eval(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        OwnMachineOutcome::Busy
    );
    ready.cancel();
    assert_eq!(
        fix.trust
            .own_machine_trust_eval(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        OwnMachineOutcome::Absent
    );

    // 8. DefiniteNegative: evidence exists for agent on a DIFFERENT machine,
    //    or is suspended.
    let moved_machine = MachineKeypair::generate().expect("moved machine");
    let cert = AgentCertificate::issue(&owner, &fix.agent_kp).expect("cert");
    let mut rec =
        crate::peer_evidence::record_for_test(&fix.agent_kp, &moved_machine, now_ms, now_ms);
    rec.certificate = Some(cert.to_storage_bytes().expect("cert bytes"));
    evidence_store
        .ingest(rec, crate::peer_evidence::IngestSource::Hello, now_ms)
        .expect("ingest moved");
    assert_eq!(
        fix.trust
            .own_machine_trust_eval(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        OwnMachineOutcome::DefiniteNegative
    );

    // Suspended record for the same machine is also DefiniteNegative, not Absent.
    let suspended_agent = AgentKeypair::generate().expect("suspended agent");
    let suspended_cert = AgentCertificate::issue(&owner, &suspended_agent).expect("cert");
    let mut suspended_rec =
        crate::peer_evidence::record_for_test(&suspended_agent, &fix.machine_kp, now_ms, now_ms);
    suspended_rec.certificate = Some(suspended_cert.to_storage_bytes().expect("cert bytes"));
    evidence_store
        .ingest(
            suspended_rec,
            crate::peer_evidence::IngestSource::Hello,
            now_ms,
        )
        .expect("ingest suspended");
    evidence_store.suspend_for_test(suspended_agent.agent_id());
    assert_eq!(
        fix.trust
            .own_machine_trust_eval(
                &fix.cache,
                &fix.revocations,
                &suspended_agent.agent_id(),
                &fix.machine_id
            )
            .await,
        OwnMachineOutcome::DefiniteNegative
    );
}

#[tokio::test]
async fn grace_rule_try_owner_certificate_and_owner_trust_enforce_cutoff() {
    use crate::succession::{SuccessionStore, USER_SUCCESSION_FILE};
    use x0x_identity::user_key_link::{
        NextKeyCommitment, UserKeyLink, UserKeyRecovery, UserKeyRevocation,
    };

    let o1 = UserKeypair::generate().expect("o1");
    let o2 = UserKeypair::generate().expect("o2");
    let fix = Fixture::new(&o1, Some(&o1), None, Enrollment::Current).await;
    let cert = fix
        .cache
        .read()
        .await
        .get(&fix.agent_id)
        .and_then(|d| d.agent_certificate.clone())
        .expect("cached cert");
    let issued_ms = cert.issued_at().saturating_mul(1_000);

    // Empty SuccessionStore preserves exact existing behavior.
    let empty_store = Arc::new(std::sync::RwLock::new(SuccessionStore::new()));
    fix.trust.install_succession_store(Arc::clone(&empty_store));
    assert_eq!(
        fix.trust
            .try_owner_certificate(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        NonblockingEval::Done(OwnerCertificate::Valid(o1.user_id()))
    );
    assert!(
        fix.trust
            .is_owner_trusted(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );

    let c = NextKeyCommitment::issue(&o1, o2.public_key().as_bytes(), 1, 100).expect("commit");
    let link = UserKeyLink::issue(&o1, &o2, 2, 200).expect("link");

    // Pre-cutoff O1 cert stays valid for replay/audit.
    let mut pre = SuccessionStore::new();
    let pre_path = fix._dir.path().join(USER_SUCCESSION_FILE);
    assert!(pre.record_commitment(&pre_path, c.clone()).expect("commit"));
    assert!(pre
        .record_link(&pre_path, link.clone(), issued_ms + 5_000)
        .expect("link"));
    fix.trust
        .install_succession_store(Arc::new(std::sync::RwLock::new(pre)));
    assert_eq!(
        fix.trust
            .try_owner_certificate(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        NonblockingEval::Done(OwnerCertificate::Valid(o1.user_id()))
    );
    assert!(
        fix.trust
            .is_owner_trusted(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );

    // Post-cutoff O1 cert (at or after retired_at_ms) is rejected.
    let mut post = SuccessionStore::new();
    let post_path = fix._dir.path().join("post-succession.bin");
    assert!(post
        .record_commitment(&post_path, c.clone())
        .expect("commit"));
    assert!(post.record_link(&post_path, link, issued_ms).expect("link"));
    fix.trust
        .install_succession_store(Arc::new(std::sync::RwLock::new(post)));
    assert_eq!(
        fix.trust
            .try_owner_certificate(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        NonblockingEval::Done(OwnerCertificate::Invalid)
    );
    assert!(
        !fix.trust
            .is_owner_trusted(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );

    // Revoked before issuance then recovered after issuance is rejected by min(retired, revoked).
    let mut rev_rec = SuccessionStore::new();
    let rev_path = fix._dir.path().join("rev-rec-succession.bin");
    assert!(rev_rec
        .record_commitment(&rev_path, c.clone())
        .expect("commit"));
    let rev = UserKeyRevocation::issue_self(&o1, 2, 200).expect("rev");
    rev_rec
        .record_revocation(&rev_path, rev, issued_ms.saturating_sub(1_000))
        .expect("record rev");
    let rec = UserKeyRecovery::issue(o1.public_key().as_bytes(), &o2, &c, 3, 300).expect("rec");
    assert!(rev_rec
        .record_recovery(&rev_path, rec, issued_ms + 10_000)
        .expect("record rec"));
    fix.trust
        .install_succession_store(Arc::new(std::sync::RwLock::new(rev_rec)));
    assert_eq!(
        fix.trust
            .try_owner_certificate(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        NonblockingEval::Done(OwnerCertificate::Invalid)
    );

    // Poisoned succession store fails closed.
    fix.trust
        .install_succession_store(Arc::new(std::sync::RwLock::new(SuccessionStore::poisoned(
            "corrupt".into(),
        ))));
    assert_eq!(
        fix.trust
            .try_owner_certificate(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await,
        NonblockingEval::Done(OwnerCertificate::Invalid)
    );
    assert!(
        !fix.trust
            .is_owner_trusted(&fix.cache, &fix.revocations, &fix.agent_id, &fix.machine_id)
            .await
    );
}
