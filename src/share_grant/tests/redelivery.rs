//! #926 owner-side grant redelivery outbox. The "network" here is a switch
//! in front of the receiving daemon's REAL #924 delivery path
//! ([`handle_share_grant_dm`] into its [`ShareGrantStore`]): a send succeeds
//! only when that handler verified and stored the grant, exactly as the
//! durable v2 ACK does in production. Each negative case would pass (and so
//! fail its assertion) if the check it guards were removed.

use super::super::outbox::{
    retry_delay_secs, GrantRedeliveryOutbox, OutboxError, PendingGrantDelivery, MAX_OUTBOX_ENTRIES,
    MAX_OUTBOX_ENTRIES_PER_GRANTEE, OUTBOX_ENTRY_TTL_SECS,
};
use super::*;
use crate::identity::{AgentKeypair, MachineId, UserKeypair};
use crate::revocation::{RevocationRecord, RevokedSubject, ShareGrantRevocation};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

fn real_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The shared agent's daemon (A1) behind an on/off link.
struct Receiver {
    store: ShareGrantStore,
    online: AtomicBool,
    sends: AtomicUsize,
    request_ids: std::sync::Mutex<Vec<[u8; 16]>>,
}

impl Receiver {
    fn new(local: AgentId, owner: &UserKeypair) -> Self {
        Self {
            store: ShareGrantStore::in_memory(local, Some(owner.user_id())),
            online: AtomicBool::new(false),
            sends: AtomicUsize::new(0),
            request_ids: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// One durable typed-DM send: `Ok` only on the receiver's ACK, which
    /// `handle_share_grant_dm` releases once the grant is stored.
    async fn send(
        &self,
        _to: AgentId,
        payload: Vec<u8>,
        request_id: [u8; 16],
    ) -> Result<(), String> {
        self.sends.fetch_add(1, Ordering::SeqCst);
        self.request_ids.lock().unwrap().push(request_id);
        if !self.online.load(Ordering::SeqCst) {
            return Err("recipient offline".into());
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let typed = DmTypedPayload {
            sender: AgentId([0xA0; 32]),
            machine_id: MachineId([0xA1; 32]),
            payload,
            verified: true,
            trust_decision: None,
            received_at_unix_ms: 0,
            request_id,
            completion: Some(tx),
        };
        let _ = handle_share_grant_dm(Some(&self.store), typed).await;
        match rx.await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(e),
            Err(_) => Err("no completion".into()),
        }
    }
}

struct World {
    dir: tempfile::TempDir,
    owner: UserKeypair,
    a1: AgentId,
    b1: AgentId,
    mb: MachineId,
    bindings: AuthenticatedMachineBindings,
    cache: RwLock<HashMap<AgentId, DiscoveredAgent>>,
    revocations: RwLock<RevocationSet>,
    now: u64,
}

impl World {
    async fn new() -> Self {
        let now = real_now();
        let b1 = AgentKeypair::generate().unwrap().agent_id();
        let mb = MachineId([0xB0; 32]);
        let bindings = AuthenticatedMachineBindings::default();
        crate::dm_inbox::record_authenticated_machine_binding(&bindings, b1, mb, now).await;
        Self {
            dir: tempfile::tempdir().unwrap(),
            owner: UserKeypair::generate().unwrap(),
            a1: AgentKeypair::generate().unwrap().agent_id(),
            b1,
            mb,
            bindings,
            cache: RwLock::new(HashMap::new()),
            revocations: RwLock::new(RevocationSet::new()),
            now,
        }
    }

    /// Owner's grant to agent B1 over A1, valid `[now-60, now+ttl)`.
    fn grant(&self, id: u8, ttl: u64) -> ShareGrant {
        ShareGrant::sign(
            &self.owner,
            [id; 32],
            Grantee::Agent(self.b1),
            vec![self.a1],
            vec![ShareCap::Dm],
            self.now - 60,
            self.now + ttl,
        )
        .unwrap()
    }

    fn grant_to(&self, id: u8, grantee: Grantee) -> ShareGrant {
        ShareGrant::sign(
            &self.owner,
            [id; 32],
            grantee,
            vec![self.a1],
            vec![ShareCap::Dm],
            self.now - 60,
            self.now + 3_600,
        )
        .unwrap()
    }

    fn outbox_path(&self) -> std::path::PathBuf {
        self.dir
            .path()
            .join(super::super::outbox::SHARE_GRANT_OUTBOX_FILE)
    }

    async fn outbox(&self, now: u64) -> GrantRedeliveryOutbox {
        GrantRedeliveryOutbox::load(self.outbox_path(), Some(self.owner.user_id()), now).await
    }

    /// Does B1 (on its authenticated machine) reach A1 with DM rights?
    async fn b1_has_dm_on(&self, receiver: &Receiver) -> bool {
        evaluate_grant_access(
            &receiver.store,
            &self.bindings,
            &self.cache,
            &self.revocations,
            &self.b1,
            &self.mb,
            self.now,
        )
        .await
        .dm
    }

    /// The owner's revocation record for `grant` (what
    /// `revoke_share_grant` signs).
    fn revocation_record(&self, grant: &ShareGrant) -> RevocationRecord {
        RevocationRecord::sign(
            RevokedSubject::ShareGrant(ShareGrantRevocation {
                grant_id: grant.grant_id,
                owner: self.owner.user_id(),
                grant_expiry: grant.expiry,
            }),
            self.owner.public_key(),
            self.owner.secret_key(),
            self.now,
            None,
        )
        .unwrap()
    }

    /// A revocation recorded in memory only (as a gossiped revocation, or a
    /// crash before the outbox was rewritten, leaves it).
    async fn revoke_in_memory_only(&self, grant: &ShareGrant) {
        self.revocations
            .write()
            .await
            .verify_and_insert(self.revocation_record(grant), None)
            .unwrap();
    }

    /// The real local revocation path (`Agent::revoke_share_grant`'s core).
    async fn revoke(
        &self,
        grant: &ShareGrant,
        identity_dir: &std::path::Path,
        outbox: &GrantRedeliveryOutbox,
    ) -> Result<(), ShareGrantError> {
        record_local_share_grant_revocation(
            self.revocation_record(grant),
            &self.revocations,
            Some(identity_dir),
            Some(outbox),
        )
        .await
    }

    fn identity_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("identity")
    }
}

fn recipient(i: usize) -> AgentId {
    let mut id = [0u8; 32];
    id[..8].copy_from_slice(&(i as u64).to_le_bytes());
    id[31] = 0x5A;
    AgentId(id)
}

/// Issue-time delivery to A1 through the real queueing entry point.
async fn issue_to(
    world: &World,
    grant: &ShareGrant,
    outbox: &GrantRedeliveryOutbox,
    receiver: &Receiver,
) -> GrantDelivery {
    let mut out = deliver_grant_via(
        grant,
        &[world.a1],
        Some(outbox),
        &world.revocations,
        || world.now,
        |r, p, id| receiver.send(r, p, id),
    )
    .await;
    assert_eq!(out.len(), 1);
    out.remove(0)
}

/// WHY (#926 test a): a shared agent's daemon that was offline through every
/// issue-time attempt must gain the grant — and so the grantee's access —
/// once it is reachable again, WITHOUT the owner re-issuing. Before #926 the
/// failed delivery was only reported; nothing ever retried it.
#[tokio::test]
async fn offline_daemon_gains_the_grant_later_without_reissue() {
    let world = World::new().await;
    let outbox = world.outbox(world.now).await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(1, 3_600);

    let delivery = issue_to(&world, &grant, &outbox, &receiver).await;
    assert!(!delivery.delivered, "A1 is offline at issue time");
    assert!(
        delivery.queued,
        "a failed delivery must be queued: {delivery:?}"
    );
    assert!(
        !world.b1_has_dm_on(&receiver).await,
        "control: no grant yet"
    );

    // Still offline at the first retry: rescheduled, not dropped.
    let first_retry = world.now + retry_delay_secs(0);
    let report = outbox
        .step(first_retry, &world.revocations, |r, p, id| {
            receiver.send(r, p, id)
        })
        .await;
    assert_eq!((report.delivered, report.failed), (0, 1));
    assert_eq!(outbox.len(), 1, "an unACKed entry stays queued");
    let backoff_until = outbox.pending()[0].next_attempt_at;
    assert!(backoff_until > first_retry, "failed attempt backs off");
    let before = receiver.sends.load(Ordering::SeqCst);
    outbox
        .step(first_retry, &world.revocations, |r, p, id| {
            receiver.send(r, p, id)
        })
        .await;
    assert_eq!(
        receiver.sends.load(Ordering::SeqCst),
        before,
        "nothing is sent before the backoff elapses"
    );

    // A1 comes back; its machine connecting nudges the entry due at once.
    receiver.online.store(true, Ordering::SeqCst);
    assert!(outbox.nudge(&[world.a1], first_retry));
    let report = outbox
        .step(first_retry, &world.revocations, |r, p, id| {
            receiver.send(r, p, id)
        })
        .await;
    assert_eq!(report.delivered, 1, "{report:?}");
    assert!(outbox.is_empty(), "the ACK discharges the entry");
    assert!(
        receiver.store.issued(&grant.grant_id).is_some(),
        "stored via the #924 handler"
    );
    assert!(
        world.b1_has_dm_on(&receiver).await,
        "the grantee now reaches A1"
    );

    // Every attempt was the SAME logical request (idempotent at the receiver).
    let ids = receiver.request_ids.lock().unwrap().clone();
    assert!(
        ids.len() >= 3 && ids.iter().all(|id| *id == ids[0]),
        "{ids:?}"
    );
}

/// WHY (#926 test b): the obligation must survive a daemon restart — an
/// owner daemon restarted while A1 is offline must still deliver later.
#[tokio::test]
async fn queued_delivery_survives_restart() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(2, 3_600);
    {
        let outbox = world.outbox(world.now).await;
        assert!(issue_to(&world, &grant, &outbox, &receiver).await.queued);
    }
    let reloaded = world.outbox(world.now).await;
    assert!(reloaded.load_error().is_none());
    let pending = reloaded.pending();
    assert_eq!(pending.len(), 1, "the entry is on disk");
    assert_eq!(pending[0].grant, grant, "the exact signed grant");
    assert_eq!(pending[0].recipient, world.a1);

    receiver.online.store(true, Ordering::SeqCst);
    let report = reloaded
        .step(
            world.now + retry_delay_secs(0),
            &world.revocations,
            |r, p, id| receiver.send(r, p, id),
        )
        .await;
    assert_eq!(report.delivered, 1);
    assert!(world.b1_has_dm_on(&receiver).await);
    // The discharge itself is durable.
    assert!(world.outbox(world.now).await.is_empty());
}

/// WHY: a corrupt outbox must fail closed (nothing queued, writes refused)
/// rather than be silently replaced by an empty one.
#[tokio::test]
async fn corrupt_outbox_fails_closed() {
    let world = World::new().await;
    std::fs::write(world.outbox_path(), b"X0GOgarbage").unwrap();
    let outbox = world.outbox(world.now).await;
    assert!(outbox.load_error().is_some());
    assert!(outbox.is_empty());
    let err = outbox
        .enqueue(
            &world.grant(3, 3_600),
            world.a1,
            world.now,
            &world.revocations,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, OutboxError::Store(_)), "{err:?}");
    assert_eq!(std::fs::read(world.outbox_path()).unwrap(), b"X0GOgarbage");
}

/// WHY (#1101): when the durable outbox write fails AFTER the atomic
/// rename, the entry is already in `share-grant-outbox.bin`. The outbox
/// must keep it in memory (memory == disk, so a later persist cannot
/// silently drop a queued delivery) and still report the failure — the
/// write is not confirmed durable.
///
/// WHY (#1322 review P2): `Ok` from `enqueue` means "durably queued"
/// (ADR 0077). A duplicate of the retained, unconfirmed entry must not
/// return `Ok` until a write with a successful directory sync confirms
/// it. While the fault persists, both calls fail. After the fault
/// clears, the retry must write and sync before it reports success.
#[tokio::test]
async fn enqueue_post_rename_failure_keeps_entry_and_reload_agrees() {
    let world = World::new().await;
    let outbox = world.outbox(world.now).await;
    let grant = world.grant(0x7F, 3_600);

    let seam = crate::storage::arm_fail_parent_dir_fsync_for_testing(&world.outbox_path());
    let err = outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await
        .unwrap_err();
    assert!(matches!(err, OutboxError::Store(_)), "{err:?}");

    // Memory keeps the entry: it matches the advanced disk.
    let pending = outbox.pending();
    assert_eq!(pending.len(), 1, "the entry stays queued in memory");
    assert_eq!(pending[0].grant, grant);
    assert_eq!(pending[0].recipient, world.a1);

    // A reload from disk agrees with memory.
    let reloaded = world.outbox(world.now).await;
    assert_eq!(reloaded.pending().len(), 1, "the entry is on disk");
    assert_eq!(reloaded.pending()[0].grant, grant);

    // The same pair again, while the fault persists: still unconfirmed.
    let again = outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await;
    assert!(
        matches!(again, Err(OutboxError::Store(_))),
        "a duplicate must not confirm an unconfirmed write: {again:?}"
    );
    assert_eq!(outbox.pending().len(), 1, "the entry stays queued");

    // The fault clears. Then remove the file: this is what a power loss
    // can do to a rename whose directory was never synced.
    drop(seam);
    std::fs::remove_file(world.outbox_path()).expect("remove the unsynced outbox file");

    // The retry writes and syncs the entry before it reports success.
    let confirmed = outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await;
    assert_eq!(confirmed, Ok(false), "a confirmed duplicate");
    let after_retry = world.outbox(world.now).await;
    assert_eq!(
        after_retry.pending().len(),
        1,
        "the retry rewrote the entry to disk before its Ok"
    );
    assert_eq!(after_retry.pending()[0].grant, grant);
}

/// WHY (#1322 review P2): `GrantDelivery.queued` promises a durable
/// outbox entry. After a post-rename failure, neither the first POST nor
/// a retried POST of the same grant may claim it while the fault
/// persists. After the fault clears, a retry confirms the entry, and only
/// then reports `queued`.
#[tokio::test]
async fn delivery_is_not_reported_queued_until_the_outbox_write_is_durable() {
    let world = World::new().await;
    let outbox = world.outbox(world.now).await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(0x7E, 3_600);

    let seam = crate::storage::arm_fail_parent_dir_fsync_for_testing(&world.outbox_path());
    let first = issue_to(&world, &grant, &outbox, &receiver).await;
    assert!(!first.delivered, "A1 is offline");
    assert!(
        !first.queued,
        "an unconfirmed outbox write is not a durable queue entry: {first:?}"
    );
    let second = issue_to(&world, &grant, &outbox, &receiver).await;
    assert!(
        !second.queued,
        "a retried POST must not confirm the unconfirmed entry: {second:?}"
    );

    drop(seam);
    std::fs::remove_file(world.outbox_path()).expect("remove the unsynced outbox file");
    let third = issue_to(&world, &grant, &outbox, &receiver).await;
    assert!(
        third.queued,
        "after the fault clears, the retry confirms the entry: {third:?}"
    );
    assert_eq!(
        world.outbox(world.now).await.pending().len(),
        1,
        "the confirmed entry is on disk"
    );
}

/// WHY (#1322 review P3): after a post-rename failure the entry IS queued
/// (in memory and in the file; the worker retries it). The delivery error
/// must say that the entry is queued but not confirmed durable. It must
/// not say "not queued".
#[tokio::test]
async fn post_rename_outbox_failure_reports_the_entry_as_queued_not_absent() {
    let world = World::new().await;
    let outbox = world.outbox(world.now).await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(0x7D, 3_600);

    let _seam = crate::storage::arm_fail_parent_dir_fsync_for_testing(&world.outbox_path());
    let delivery = issue_to(&world, &grant, &outbox, &receiver).await;
    assert_eq!(outbox.pending().len(), 1, "the entry is queued in memory");
    let error = delivery.error.unwrap_or_default();
    assert!(
        !error.contains("not queued"),
        "the entry is queued, so the error must not say otherwise: {error}"
    );
    assert!(
        error.contains("queued for redelivery, but not confirmed durable"),
        "the error says the entry is queued but unconfirmed: {error}"
    );
}

/// WHY (#926 test c): revoking a queued grant removes the entry and nothing
/// is ever delivered — including after a restart.
#[tokio::test]
async fn revocation_removes_the_entry_and_nothing_is_delivered() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(4, 3_600);
    let outbox = world.outbox(world.now).await;
    assert!(issue_to(&world, &grant, &outbox, &receiver).await.queued);
    let sends_at_issue = receiver.sends.load(Ordering::SeqCst);

    world
        .revoke(&grant, &world.identity_dir(), &outbox)
        .await
        .unwrap();
    assert!(outbox.is_empty());
    assert!(
        world.outbox(world.now).await.is_empty(),
        "the removal is durable across restart"
    );

    receiver.online.store(true, Ordering::SeqCst);
    outbox
        .step(
            world.now + retry_delay_secs(0),
            &world.revocations,
            |r, p, id| receiver.send(r, p, id),
        )
        .await;
    assert_eq!(receiver.sends.load(Ordering::SeqCst), sends_at_issue);
    assert!(receiver.store.issued(&grant.grant_id).is_none());
    assert!(!world.b1_has_dm_on(&receiver).await);
}

/// WHY (coordinator b): a grant revoked WHILE queued must never be
/// redelivered even when the outbox file still holds it after a restart —
/// a crash between revoking and rewriting the outbox, or a revocation that
/// arrived by gossip from another owner install. The worker re-checks the
/// revocation set before every send and drops the entry durably.
#[tokio::test]
async fn revoked_while_queued_is_never_redelivered_across_restart() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(5, 3_600);
    {
        let outbox = world.outbox(world.now).await;
        assert!(issue_to(&world, &grant, &outbox, &receiver).await.queued);
    }
    // Revoked, but the outbox file was never rewritten.
    world.revoke_in_memory_only(&grant).await;
    let restarted = world.outbox(world.now).await;
    assert_eq!(restarted.len(), 1, "control: the stale entry is on disk");
    let sends_before = receiver.sends.load(Ordering::SeqCst);

    receiver.online.store(true, Ordering::SeqCst);
    assert!(restarted.nudge(&[world.a1], world.now));
    let report = restarted
        .step(world.now, &world.revocations, |r, p, id| {
            receiver.send(r, p, id)
        })
        .await;
    assert_eq!(report.dropped, 1, "{report:?}");
    assert_eq!(report.delivered, 0);
    assert_eq!(
        receiver.sends.load(Ordering::SeqCst),
        sends_before,
        "a revoked grant is never sent"
    );
    assert!(receiver.store.issued(&grant.grant_id).is_none());
    assert!(
        world.outbox(world.now).await.is_empty(),
        "the drop is durable: a second restart holds nothing"
    );
}

/// WHY (#926 test d): one grantee cannot fill the outbox — the cap is per
/// GRANTEE (the grant's `Grantee`), counted across every recipient agent its
/// entries are addressed to; a different grantee still queues.
#[tokio::test]
async fn per_grantee_bound_is_enforced() {
    let world = World::new().await;
    let outbox = GrantRedeliveryOutbox::in_memory(Some(world.owner.user_id()));
    let grant = world.grant(1, 3_600);
    for i in 0..MAX_OUTBOX_ENTRIES_PER_GRANTEE {
        // Each entry goes to a DIFFERENT recipient agent: a per-recipient
        // cap would never trip here.
        assert_eq!(
            outbox
                .enqueue(&grant, recipient(i), world.now, &world.revocations)
                .await,
            Ok(true)
        );
    }
    let second_grant_same_grantee = world.grant(2, 3_600);
    assert_eq!(
        outbox
            .enqueue(
                &second_grant_same_grantee,
                recipient(MAX_OUTBOX_ENTRIES_PER_GRANTEE),
                world.now,
                &world.revocations
            )
            .await,
        Err(OutboxError::GranteeFull)
    );
    assert_eq!(outbox.len(), MAX_OUTBOX_ENTRIES_PER_GRANTEE);
    let other_grantee = world.grant_to(3, Grantee::Agent(AgentId([0x77; 32])));
    assert_eq!(
        outbox
            .enqueue(&other_grantee, world.a1, world.now, &world.revocations)
            .await,
        Ok(true)
    );
    // Re-queueing the same (grant, recipient) is a no-op, not a new entry.
    assert_eq!(
        outbox
            .enqueue(&other_grantee, world.a1, world.now, &world.revocations)
            .await,
        Ok(false)
    );
}

/// WHY (#926 test d): the outbox as a whole is bounded, and past the bound a
/// new entry is refused and reported (never a silent eviction).
#[tokio::test]
async fn total_bound_is_enforced_and_reported() {
    let world = World::new().await;
    let outbox = GrantRedeliveryOutbox::in_memory(Some(world.owner.user_id()));
    let grantees = MAX_OUTBOX_ENTRIES / MAX_OUTBOX_ENTRIES_PER_GRANTEE;
    let mut n = 0;
    for g in 0..grantees {
        let grant = world.grant_to(
            u8::try_from(g).unwrap(),
            Grantee::Agent(AgentId([0xD0 + u8::try_from(g).unwrap(); 32])),
        );
        for _ in 0..MAX_OUTBOX_ENTRIES_PER_GRANTEE {
            assert_eq!(
                outbox
                    .enqueue(&grant, recipient(n), world.now, &world.revocations)
                    .await,
                Ok(true)
            );
            n += 1;
        }
    }
    assert_eq!(n, MAX_OUTBOX_ENTRIES);
    let grant = world.grant(0xEE, 3_600);
    assert_eq!(
        outbox
            .enqueue(&grant, world.a1, world.now, &world.revocations)
            .await,
        Err(OutboxError::Full)
    );
    // The issue path reports the refusal to the owner.
    let receiver = Receiver::new(world.a1, &world.owner);
    let delivery = issue_to(&world, &grant, &outbox, &receiver).await;
    assert!(!delivery.delivered && !delivery.queued);
    assert!(
        delivery
            .error
            .as_deref()
            .is_some_and(|e| e.contains("not queued for redelivery")),
        "{delivery:?}"
    );
    assert_eq!(outbox.len(), MAX_OUTBOX_ENTRIES, "nothing was evicted");
}

/// Write `entries` as an outbox file, bypassing `enqueue`'s checks.
fn write_raw_outbox(path: &std::path::Path, entries: &[PendingGrantDelivery]) {
    let mut bytes = b"X0GO".to_vec();
    bytes.extend_from_slice(&bincode::serialize(&entries.to_vec()).unwrap());
    std::fs::write(path, bytes).unwrap();
}

fn raw_entry(grant: &ShareGrant, to: AgentId, now: u64) -> PendingGrantDelivery {
    PendingGrantDelivery {
        recipient: to,
        grant: grant.clone(),
        queued_at: now,
        deadline: grant.expiry,
        next_attempt_at: now,
        attempts: 0,
        names: None,
        supersedes: None,
    }
}

/// WHY (review P2): an over-bound file must NOT be silently truncated to
/// the bound and then rewritten — it loads as empty with `load_error`, and
/// refuses writes so the file on disk is left exactly as found.
#[tokio::test]
async fn over_bound_file_fails_closed_and_is_never_truncated() {
    let world = World::new().await;
    let grant = world.grant(1, 3_600);
    let entries: Vec<_> = (0..=MAX_OUTBOX_ENTRIES_PER_GRANTEE)
        .map(|i| raw_entry(&grant, recipient(i), world.now))
        .collect();
    write_raw_outbox(&world.outbox_path(), &entries);
    let before = std::fs::read(world.outbox_path()).unwrap();

    let outbox = world.outbox(world.now).await;
    assert!(
        outbox
            .load_error()
            .is_some_and(|e| e.contains("one grantee")),
        "{:?}",
        outbox.load_error()
    );
    assert!(outbox.is_empty(), "nothing partial is held");
    assert!(matches!(
        outbox
            .enqueue(
                &world.grant(2, 3_600),
                world.a1,
                world.now,
                &world.revocations
            )
            .await,
        Err(OutboxError::Store(_))
    ));
    assert_eq!(std::fs::read(world.outbox_path()).unwrap(), before);

    // Control: exactly at the bound loads fine.
    write_raw_outbox(
        &world.outbox_path(),
        &entries[..MAX_OUTBOX_ENTRIES_PER_GRANTEE],
    );
    let at_bound = world.outbox(world.now).await;
    assert!(at_bound.load_error().is_none());
    assert_eq!(at_bound.len(), MAX_OUTBOX_ENTRIES_PER_GRANTEE);

    // A foreign-owner entry is also refused, not skipped.
    let stranger = UserKeypair::generate().unwrap();
    let foreign = ShareGrant::sign(
        &stranger,
        [9; 32],
        Grantee::Agent(world.b1),
        vec![world.a1],
        vec![ShareCap::Dm],
        world.now - 60,
        world.now + 3_600,
    )
    .unwrap();
    write_raw_outbox(
        &world.outbox_path(),
        &[
            raw_entry(&grant, world.a1, world.now),
            raw_entry(&foreign, world.a1, world.now),
        ],
    );
    let mixed = world.outbox(world.now).await;
    assert!(mixed.load_error().is_some());
    assert!(mixed.is_empty());
}

/// WHY (TTL): an entry lives at most `OUTBOX_ENTRY_TTL_SECS`, and never past
/// its grant's expiry — a dead entry is dropped, never sent, and frees its
/// slot.
#[tokio::test]
async fn entries_expire_at_ttl_or_grant_expiry() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    receiver.online.store(true, Ordering::SeqCst);
    let outbox = world.outbox(world.now).await;

    // Long-lived grant: the outbox TTL is the deadline.
    let long = world.grant(7, 30 * 24 * 3_600);
    assert!(outbox
        .enqueue(&long, world.a1, world.now, &world.revocations)
        .await
        .unwrap());
    assert_eq!(
        outbox.pending()[0].deadline,
        world.now + OUTBOX_ENTRY_TTL_SECS
    );
    // Short grant: its expiry is the deadline.
    let short = world.grant(8, 600);
    assert!(outbox
        .enqueue(&short, world.a1, world.now, &world.revocations)
        .await
        .unwrap());

    // A restart after the short grant expired drops it on load.
    let after_short = world.now + 600;
    let reloaded = world.outbox(after_short).await;
    assert_eq!(reloaded.len(), 1, "expired entry dropped on load");
    assert_eq!(reloaded.pending()[0].grant.grant_id, long.grant_id);

    // Past the TTL, the step drops it without sending.
    let sends_before = receiver.sends.load(Ordering::SeqCst);
    let report = outbox
        .step(
            world.now + OUTBOX_ENTRY_TTL_SECS,
            &world.revocations,
            |r, p, id| receiver.send(r, p, id),
        )
        .await;
    assert_eq!(report.dropped, 2, "{report:?}");
    assert_eq!(receiver.sends.load(Ordering::SeqCst), sends_before);
    assert!(outbox.is_empty());
    assert!(world.outbox(world.now).await.is_empty(), "drop is durable");

    // An expired grant is never queued.
    let expired = world.grant(9, 1);
    assert!(matches!(
        outbox
            .enqueue(&expired, world.a1, world.now + 1, &world.revocations)
            .await,
        Err(OutboxError::NotQueueable(_))
    ));
}

/// WHY: only grants signed by THIS install's owner are redelivered; the
/// outbox is not a relay for anyone else's grants.
#[tokio::test]
async fn foreign_grants_are_not_queued() {
    let world = World::new().await;
    let stranger = UserKeypair::generate().unwrap();
    let outbox = GrantRedeliveryOutbox::in_memory(Some(stranger.user_id()));
    assert!(matches!(
        outbox
            .enqueue(
                &world.grant(10, 3_600),
                world.a1,
                world.now,
                &world.revocations
            )
            .await,
        Err(OutboxError::NotQueueable(_))
    ));
}

/// A redelivery pass of `outbox` whose single send is paused in flight:
/// `entered` is set once the send started; it proceeds when `release` fires.
struct PausedSend {
    entered: AtomicBool,
    release: tokio::sync::Notify,
}

impl PausedSend {
    fn new() -> Self {
        Self {
            entered: AtomicBool::new(false),
            release: tokio::sync::Notify::new(),
        }
    }

    async fn send(
        &self,
        receiver: &Receiver,
        to: AgentId,
        payload: Vec<u8>,
        request_id: [u8; 16],
    ) -> Result<(), String> {
        self.entered.store(true, Ordering::SeqCst);
        self.release.notified().await;
        receiver.send(to, payload, request_id).await
    }
}

/// Shared body of the two race tests: with a send of `grant` paused in
/// flight, `revoke` must NOT be able to complete — it must park at the
/// #926 barrier until the pass has finished, so no new send or enqueue of
/// the grant can follow its return. The revoke is DRIVEN concurrently for
/// 250 ms, not poked with one poll: a single `Pending` poll proves nothing
/// here, because without the barrier the first poll parks in the persist
/// (the in-process write lock plus fs I/O on the blocking pool) and then
/// completes. With the barrier it can NEVER finish while the pass holds
/// the gate, however long it is driven; with the barrier removed (the
/// case-7 mutation: drop 6b, or the local barrier) it finishes during the
/// pause and the select panics.
///
/// `in_force_during_wait` pins what the drive did to the in-memory set: a
/// LOCAL revoke takes the gate BEFORE it records (ADR 0077), so the
/// revocation is NOT in force while it waits; a remote carrier (gossip or
/// the #1003 push) inserts in memory first and waits in step 6b
/// (ADR 0080 §4 / D139), so it IS already in force.
async fn assert_revoke_waits_for_in_flight_send<R>(
    world: &World,
    outbox: &GrantRedeliveryOutbox,
    receiver: &Receiver,
    grant: &ShareGrant,
    revoke: R,
    in_force_during_wait: bool,
) where
    R: std::future::Future<Output = ()>,
{
    use futures::FutureExt;
    let due = world.now + retry_delay_secs(0);
    let paused = PausedSend::new();
    let step = outbox.step(due, &world.revocations, |r, p, id| {
        paused.send(receiver, r, p, id)
    });
    tokio::pin!(step);
    assert!(step.as_mut().now_or_never().is_none());
    assert!(
        paused.entered.load(Ordering::SeqCst),
        "control: the send is in flight"
    );

    tokio::pin!(revoke);
    tokio::select! {
        () = revoke.as_mut() => {
            panic!("the revoke completed while a send of the grant was in flight")
        }
        () = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
    }
    assert_eq!(
        world
            .revocations
            .read()
            .await
            .is_share_grant_revoked(&grant.grant_id, &grant.owner),
        in_force_during_wait,
        "local: gate before record (ADR 0077); remote: in force in memory \
         during the 6b wait (ADR 0080 §4 / D139)"
    );

    paused.release.notify_one();
    let _ = step.await; // the in-flight send returns (the outcome is not the contract)
    revoke.await;
    assert!(world
        .revocations
        .read()
        .await
        .is_share_grant_revoked(&grant.grant_id, &grant.owner));

    // From here on nothing of this grant is ever sent.
    let sends = receiver.sends.load(Ordering::SeqCst);
    let other = AgentId([0x42; 32]);
    assert_eq!(
        outbox
            .enqueue(grant, other, world.now, &world.revocations)
            .await,
        Err(OutboxError::Revoked),
        "a revoked grant can no longer be queued"
    );
    assert!(outbox.is_empty());
    outbox.nudge(&[other], due);
    let report = outbox
        .step(due, &world.revocations, |r, p, id| receiver.send(r, p, id))
        .await;
    assert_eq!(report, Default::default(), "{report:?}");
    assert_eq!(receiver.sends.load(Ordering::SeqCst), sends);
}

/// WHY (review P1, race; r2 P2 deterministic): a LOCAL revoke that begins
/// while a redelivery of the grant is in flight must not take effect (and
/// so cannot return) until that send has completed, and no send may start
/// after it — otherwise `DELETE /grants/:id` could answer "revoked" and the
/// grant still be delivered afterwards.
#[tokio::test]
async fn local_revoke_is_ordered_after_an_in_flight_send() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    receiver.online.store(true, Ordering::SeqCst);
    let outbox = GrantRedeliveryOutbox::in_memory(Some(world.owner.user_id()));
    let grant = world.grant(1, 3_600);
    assert!(outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await
        .unwrap());
    let identity_dir = world.identity_dir();
    let revoke = async {
        world.revoke(&grant, &identity_dir, &outbox).await.unwrap();
    };
    assert_revoke_waits_for_in_flight_send(&world, &outbox, &receiver, &grant, revoke, false).await;
}

/// WHY (review r2 P1; re-pinned to D139 by #1003 review round 1): a
/// revocation delivered by GOSSIP (the `x0x.revocation.v3` carrier) runs
/// ADR 0080 §4 step 6's split — 6a inserts in memory at once (the
/// revocation is in force while the send is still in flight), then 6b
/// waits at the same `OwnerTrust` barrier, so the ingest cannot RETURN
/// until the in-flight pass has finished and no new send or enqueue of the
/// grant can follow it.
#[tokio::test]
async fn gossiped_revoke_is_ordered_after_an_in_flight_send() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    receiver.online.store(true, Ordering::SeqCst);
    let outbox = Arc::new(GrantRedeliveryOutbox::in_memory(Some(
        world.owner.user_id(),
    )));
    let grant = world.grant(1, 3_600);
    assert!(outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await
        .unwrap());
    let trust = OwnerTrust::new(
        Some(world.owner.user_id()),
        AuthenticatedMachineBindings::default(),
    );
    trust.install_share_grant_outbox(Arc::clone(&outbox));
    let payload = bincode::serialize(&vec![world.revocation_record(&grant)]).unwrap();
    let identity_dir = world.identity_dir();
    let revoke = async {
        assert!(
            crate::ingest_share_grant_revocations(
                &trust,
                &world.revocations,
                Some(identity_dir.clone()),
                &payload,
            )
            .await
        );
    };
    assert_revoke_waits_for_in_flight_send(&world, &outbox, &receiver, &grant, revoke, true).await;
    // The gossiped revocation is durable too.
    let bytes = std::fs::read(identity_dir.join(crate::SHARE_GRANT_REVOCATIONS_FILE)).unwrap();
    assert!(RevocationSet::from_bytes_v3(&bytes)
        .unwrap()
        .is_share_grant_revoked(&grant.grant_id, &grant.owner));
}

fn v3_bytes_revoking(world: &World, grants: &[&ShareGrant]) -> Vec<u8> {
    let mut set = RevocationSet::new();
    for grant in grants {
        set.verify_and_insert(world.revocation_record(grant), None)
            .unwrap();
    }
    set.to_bytes_v3().unwrap()
}

fn reload_v3(path: &std::path::Path) -> RevocationSet {
    RevocationSet::from_bytes_v3(&std::fs::read(path).unwrap()).unwrap()
}

/// WHY (review r2/r3 P1, lost update across daemons): two writers with
/// INDEPENDENT views — two daemons sharing one identity dir, each with its
/// own process-local state — must not lose each other's revocation. Each
/// writer here takes its own OS lock handle (no shared mutex; the
/// process-local mutex is bypassed by calling the core directly). Writer A
/// reads the file and pauses; writer B is released only once it has either
/// been refused the lock (correct) or already read the same stale file (no
/// lock). Without the cross-process lock both read the empty file and the
/// later rename erases the other's revoke — deterministically, whichever
/// order the renames land in.
#[tokio::test]
async fn concurrent_v3_writers_with_separate_lock_handles_both_survive() {
    let world = World::new().await;
    let path = world
        .identity_dir()
        .join(crate::SHARE_GRANT_REVOCATIONS_FILE);
    let (g1, g2) = (world.grant(1, 3_600), world.grant(2, 3_600));
    let (a_bytes, b_bytes) = (
        v3_bytes_revoking(&world, &[&g1]),
        v3_bytes_revoking(&world, &[&g2]),
    );
    let a_has_read_for_b = tokio::sync::Notify::new();
    let a_has_read_for_driver = tokio::sync::Notify::new();
    let a_go = tokio::sync::Notify::new();
    let b_progress = tokio::sync::Notify::new();

    let writer_a = crate::merge_write_share_grant_revocations(
        &path,
        &a_bytes,
        world.now,
        || {},
        || async {
            a_has_read_for_b.notify_one();
            a_has_read_for_driver.notify_one();
            a_go.notified().await;
        },
    );
    let writer_b = async {
        a_has_read_for_b.notified().await;
        crate::merge_write_share_grant_revocations(
            &path,
            &b_bytes,
            world.now,
            || b_progress.notify_one(),
            || async { b_progress.notify_one() },
        )
        .await
    };
    let driver = async {
        a_has_read_for_driver.notified().await;
        b_progress.notified().await; // B is blocked on the lock, or read stale
        a_go.notify_one();
    };
    let (a, b, ()) = tokio::join!(writer_a, writer_b, driver);
    a.unwrap();
    b.unwrap();

    let reloaded = reload_v3(&path);
    assert!(
        reloaded.is_share_grant_revoked(&g1.grant_id, &g1.owner),
        "A's revoke survives"
    );
    assert!(
        reloaded.is_share_grant_revoked(&g2.grant_id, &g2.owner),
        "B's revoke survives"
    );
}

/// WHY (review r3 P2): the disk union must not resurrect records the
/// retention rule has collected — a share-grant revocation is dropped once
/// its grant is past its GC horizon, in memory AND on the next write, while
/// live revocations are kept.
#[tokio::test]
async fn v3_merge_applies_the_gc_horizon() {
    let world = World::new().await;
    let path = world
        .identity_dir()
        .join(crate::SHARE_GRANT_REVOCATIONS_FILE);
    let dead_grant = ShareGrant::sign(
        &world.owner,
        [0xDD; 32],
        Grantee::Agent(world.b1),
        vec![world.a1],
        vec![ShareCap::Dm],
        1_000,
        2_000,
    )
    .unwrap();
    let live_grant = world.grant(1, 3_600);
    std::fs::create_dir_all(world.identity_dir()).unwrap();
    std::fs::write(&path, v3_bytes_revoking(&world, &[&dead_grant])).unwrap();
    assert!(
        reload_v3(&path).is_share_grant_revoked(&dead_grant.grant_id, &dead_grant.owner),
        "control: the long-dead revocation is on disk"
    );

    crate::merge_write_share_grant_revocations(
        &path,
        &v3_bytes_revoking(&world, &[&live_grant]),
        world.now,
        || {},
        || async {},
    )
    .await
    .unwrap();
    let reloaded = reload_v3(&path);
    assert!(
        !reloaded.is_share_grant_revoked(&dead_grant.grant_id, &dead_grant.owner),
        "a collected revocation is not resurrected by the union"
    );
    assert!(reloaded.is_share_grant_revoked(&live_grant.grant_id, &live_grant.owner));
}

/// WHY (review r3 P2): a share-grant revocation that arrives ONLY on a
/// legacy carrier (v1 `x0x.revocation`, v2 bindings) is enforced in memory,
/// but the legacy files cannot hold it — so it must also be written to
/// `revocations-v3.bin`, or a restart forgets it and the outbox could
/// redeliver the grant. Functional half: the v3 writer persists a record
/// inserted the way the legacy handlers insert it, and it survives a reload
/// while the legacy encodings drop it. Wiring half: each legacy listener
/// reaches its apply helper, and that helper calls the v3 writer. The
/// handlers cannot be driven without a network, so this half is a source check.
#[tokio::test]
async fn share_grant_revocation_from_a_legacy_carrier_survives_restart() {
    let world = World::new().await;
    let grant = world.grant(1, 3_600);
    world.revoke_in_memory_only(&grant).await; // as the v1/v2 handler inserts
    {
        let set = world.revocations.read().await;
        for reloaded in [
            RevocationSet::from_bytes(&set.to_bytes().unwrap()).unwrap(),
            RevocationSet::from_bytes_v2(&set.to_bytes_v2().unwrap()).unwrap(),
        ] {
            assert!(
                !reloaded.is_share_grant_revoked(&grant.grant_id, &grant.owner),
                "control: the legacy files cannot carry it"
            );
        }
    }
    let identity_dir = world.identity_dir();
    crate::persist_share_grant_revocations(&world.revocations, Some(&identity_dir)).await;
    let path = identity_dir.join(crate::SHARE_GRANT_REVOCATIONS_FILE);
    assert!(reload_v3(&path).is_share_grant_revoked(&grant.grant_id, &grant.owner));

    let lib = include_str!("../../lib.rs");
    // The v1/v2 listener arms call these helpers (directly on a cache hit,
    // and through `track_cert_recovery` when a fetch is still required).
    // `track_cert_recovery` queues that batch. `spawn_cert_recovery_task`
    // applies it. The helpers own the v3 write.
    let track = rust_fn_body(lib, "fn track_cert_recovery(");
    assert!(
        track.contains("track_cert_recovery_with_catchup_wake("),
        "track_cert_recovery must delegate to track_cert_recovery_with_catchup_wake"
    );
    let track_catchup = rust_fn_body(lib, "fn track_cert_recovery_from_catchup(");
    assert!(
        track_catchup.contains("track_cert_recovery_with_catchup_wake("),
        "track_cert_recovery_from_catchup must delegate to track_cert_recovery_with_catchup_wake"
    );
    let track_inner = rust_fn_body(lib, "fn track_cert_recovery_with_catchup_wake(");
    assert!(
        track_inner.contains("spawn_cert_recovery_task("),
        "tracked recovery must start the batch that applies records"
    );
    let spawned = rust_fn_body(lib, "fn spawn_cert_recovery_task(");
    assert!(
        spawned.contains("apply_legacy_revocation_records_notifying("),
        "tracked recovery must apply a v1 batch through apply_legacy_revocation_records_notifying"
    );
    assert!(
        spawned.contains("apply_v2_revocation_records("),
        "tracked recovery must apply a v2 batch through apply_v2_revocation_records"
    );
    for (arm, next, helper) in [
        (
            "DiscoveryMessage::Revocation(msg) => {",
            "DiscoveryMessage::RevocationV2(msg) => {",
            "apply_legacy_revocation_records_notifying(",
        ),
        (
            "DiscoveryMessage::RevocationV2(msg) => {",
            "DiscoveryMessage::RevocationV3(msg) => {",
            "apply_v2_revocation_records(",
        ),
    ] {
        let body = lib
            .split(arm)
            .nth(1)
            .and_then(|rest| rest.split(next).next())
            .unwrap_or_default();
        assert!(body.contains(helper), "{arm} must apply through {helper}");
        assert!(
            body.contains("track_cert_recovery("),
            "{arm} must send a fetch batch through track_cert_recovery"
        );
        let helper_body = rust_fn_body(lib, &format!("async fn {helper}"));
        assert!(
            helper_body.contains("persist_share_grant_revocations("),
            "{helper} must persist share-grant revocations to v3"
        );
    }
}

/// The body of the first `signature` in `lib`, including its braces.
/// Format-string braces in these handlers are balanced, so the depth count
/// ends at the function's closing brace.
fn rust_fn_body<'a>(lib: &'a str, signature: &str) -> &'a str {
    let Some(rest) = lib.split(signature).nth(1) else {
        return "";
    };
    let Some(open) = rest.find('{') else {
        return "";
    };
    let mut depth = 0;
    for (index, ch) in rest[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &rest[open..=open + index];
                }
            }
            _ => {}
        }
    }
    ""
}

/// WHY (review P1, fail loud): if `revocations-v3.bin` cannot be written
/// durably the revoke must fail (5xx), never report success that a restart
/// would forget — after which the reloaded outbox would redeliver the
/// grant. A retry once the disk is writable succeeds and is durable.
#[tokio::test]
async fn revoke_fails_when_the_revocation_is_not_durable() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(1, 3_600);
    let outbox = world.outbox(world.now).await;
    assert!(issue_to(&world, &grant, &outbox, &receiver).await.queued);

    // The identity dir cannot be created: a file sits where it should be.
    let blocked = world.dir.path().join("blocked");
    std::fs::write(&blocked, b"not a dir").unwrap();
    let err = world
        .revoke(&grant, &blocked.join("identity"), &outbox)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ShareGrantError::Store(ref m) if m.contains("revocations-v3")),
        "{err:?}"
    );
    // In force for this run (fail closed) even though not durable.
    assert!(world
        .revocations
        .read()
        .await
        .is_share_grant_revoked(&grant.grant_id, &grant.owner));

    // Retry with a writable identity dir: durable on disk.
    world
        .revoke(&grant, &world.identity_dir(), &outbox)
        .await
        .unwrap();
    let bytes = std::fs::read(
        world
            .identity_dir()
            .join(crate::SHARE_GRANT_REVOCATIONS_FILE),
    )
    .unwrap();
    assert!(RevocationSet::from_bytes_v3(&bytes)
        .unwrap()
        .is_share_grant_revoked(&grant.grant_id, &grant.owner));
    assert!(world.outbox(world.now).await.is_empty());
}

/// WHY (review P1, fail loud): if the outbox removal cannot be written the
/// revoke must fail too — and a retry must REWRITE the outbox even though
/// the entry is already gone from memory, or a restart would reload it.
#[tokio::test]
async fn revoke_fails_when_the_outbox_removal_is_not_durable() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    let grant = world.grant(1, 3_600);
    let dir = world.dir.path().join("o");
    let path = dir.join(super::super::outbox::SHARE_GRANT_OUTBOX_FILE);
    let outbox =
        GrantRedeliveryOutbox::load(path.clone(), Some(world.owner.user_id()), world.now).await;
    assert!(issue_to(&world, &grant, &outbox, &receiver).await.queued);

    // Make the outbox directory unwritable by swapping a file in its place.
    let parked = world.dir.path().join("o.parked");
    std::fs::rename(&dir, &parked).unwrap();
    std::fs::write(&dir, b"not a dir").unwrap();
    let err = world
        .revoke(&grant, &world.identity_dir(), &outbox)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ShareGrantError::Store(ref m) if m.contains("outbox")),
        "{err:?}"
    );

    // The disk comes back holding the stale entry.
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&parked, &dir).unwrap();
    assert_eq!(
        GrantRedeliveryOutbox::load(path.clone(), Some(world.owner.user_id()), world.now)
            .await
            .len(),
        1,
        "control: the file still holds the revoked entry"
    );
    world
        .revoke(&grant, &world.identity_dir(), &outbox)
        .await
        .unwrap();
    assert!(
        GrantRedeliveryOutbox::load(path, Some(world.owner.user_id()), world.now)
            .await
            .is_empty(),
        "the retry rewrote the outbox"
    );
}

/// WHY (#983 post-merge P1): `POST /grants` stores the grant, then awaits its
/// initial DM. A `DELETE /grants/:id` that completes while that DM is still
/// pending finds nothing queued to remove. When the DM then fails, the POST
/// must NOT queue the (now revoked) grant — otherwise the worker would
/// deliver it after DELETE returned success. Deterministic: the DM is
/// paused on a notify, the DELETE is issued (and queues on the send gate),
/// then the DM fails; the DELETE records the revocation before the POST can
/// queue. Nothing may ever be queued or sent.
#[tokio::test]
async fn revoke_during_the_initial_dm_is_never_undone_by_the_post() {
    use futures::FutureExt;
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner); // offline: DM fails
    let outbox = world.outbox(world.now).await;
    let grant = world.grant(1, 3_600);
    let identity_dir = world.identity_dir();

    let paused = PausedSend::new();
    let recipients = [world.a1];
    let post = deliver_grant_via(
        &grant,
        &recipients,
        Some(&outbox),
        &world.revocations,
        || world.now,
        |r, p, id| paused.send(&receiver, r, p, id),
    );
    tokio::pin!(post);
    assert!(post.as_mut().now_or_never().is_none());
    assert!(
        paused.entered.load(Ordering::SeqCst),
        "control: the initial DM is in flight"
    );

    // DELETE is issued while the POST's DM is pending (it waits for the
    // DM: #994 r1). It is queued on the send gate BEFORE the DM resolves,
    // so it records the revocation before the POST can try to queue.
    let delete = world.revoke(&grant, &identity_dir, &outbox);
    tokio::pin!(delete);
    assert!(delete.as_mut().now_or_never().is_none());

    // The DM fails.
    paused.release.notify_one();
    let (mut deliveries, deleted) = tokio::join!(post, delete);
    deleted.unwrap();
    let delivery = deliveries.remove(0);
    assert!(!delivery.delivered);
    assert!(
        !delivery.queued,
        "a grant revoked during its initial DM must never be queued: {delivery:?}"
    );
    assert!(outbox.is_empty());
    assert!(world.outbox(world.now).await.is_empty(), "nothing on disk");

    // However long the worker runs afterwards, nothing is sent.
    receiver.online.store(true, Ordering::SeqCst);
    let sends = receiver.sends.load(Ordering::SeqCst);
    for later in [world.now, world.now + 60, world.now + 3_000] {
        let report = outbox
            .step(later, &world.revocations, |r, p, id| {
                receiver.send(r, p, id)
            })
            .await;
        assert_eq!(report.delivered, 0, "{report:?}");
    }
    assert_eq!(receiver.sends.load(Ordering::SeqCst), sends);
    assert!(receiver.store.issued(&grant.grant_id).is_none());
}

fn typed_delivery_of(
    grant: &ShareGrant,
) -> (
    DmTypedPayload,
    tokio::sync::oneshot::Receiver<DmTypedPayloadCompletionResult>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    (
        DmTypedPayload {
            sender: AgentId([0xA0; 32]),
            machine_id: MachineId([0xA1; 32]),
            payload: grant.to_dm_payload().unwrap(),
            verified: true,
            trust_decision: None,
            received_at_unix_ms: 0,
            request_id: [0; 16],
            completion: Some(tx),
        },
        rx,
    )
}

/// WHY (#983 post-merge P1, defence in depth): a daemon that already knows
/// a grant is revoked must refuse to store a delivery of it (ACK withheld),
/// even if a sender raced the revocation.
#[tokio::test]
async fn receiver_refuses_a_grant_it_knows_is_revoked() {
    let world = World::new().await;
    let grant = world.grant(1, 3_600);
    let store = ShareGrantStore::in_memory(world.a1, Some(world.owner.user_id()));

    world.revoke_in_memory_only(&grant).await;
    let (typed, rx) = typed_delivery_of(&grant);
    assert!(
        handle_share_grant_dm_checked(Some(&store), Some(&world.revocations), typed)
            .await
            .is_err()
    );
    assert!(matches!(rx.await, Ok(Err(_))), "ACK withheld");
    assert!(store.issued(&grant.grant_id).is_none(), "not stored");

    // Control: an unrevoked grant on the same path is stored.
    let other = world.grant(2, 3_600);
    let (typed, _rx) = typed_delivery_of(&other);
    assert!(
        handle_share_grant_dm_checked(Some(&store), Some(&world.revocations), typed)
            .await
            .is_ok()
    );
    assert!(store.issued(&other.grant_id).is_some());
}

/// WHY (#983 post-merge P2): after a failed write the outbox is dirty; the
/// next worker pass must retry the write even when nothing is due, or a
/// removed (e.g. revoked) entry lingers on disk until some other mutation.
#[tokio::test]
async fn idle_worker_retries_a_dirty_outbox_write() {
    let world = World::new().await;
    let grant = world.grant(1, 3_600);
    let dir = world.dir.path().join("o");
    let path = dir.join(super::super::outbox::SHARE_GRANT_OUTBOX_FILE);
    let outbox =
        GrantRedeliveryOutbox::load(path.clone(), Some(world.owner.user_id()), world.now).await;
    assert!(outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await
        .unwrap());

    // The removal's write fails: memory is empty, the file still holds it.
    let parked = world.dir.path().join("o.parked");
    std::fs::rename(&dir, &parked).unwrap();
    std::fs::write(&dir, b"not a dir").unwrap();
    assert!(outbox.remove_grant(&grant.grant_id).await.is_err());
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&parked, &dir).unwrap();
    assert_eq!(
        GrantRedeliveryOutbox::load(path.clone(), Some(world.owner.user_id()), world.now)
            .await
            .len(),
        1,
        "control: the stale entry is on disk"
    );

    // An idle pass (nothing queued, nothing due) repairs the file.
    let receiver = Receiver::new(world.a1, &world.owner);
    let report = outbox
        .step(world.now, &world.revocations, |r, p, id| {
            receiver.send(r, p, id)
        })
        .await;
    assert_eq!(report, Default::default());
    assert!(
        GrantRedeliveryOutbox::load(path, Some(world.owner.user_id()), world.now)
            .await
            .is_empty(),
        "the dirty write was retried"
    );
}

/// WHY (#994 r1/r2, contract 1): a `DELETE /grants/:id` issued while the
/// POST's initial DM is in flight must not record the revocation until that
/// send has returned, and once it has, the owner makes no new send or
/// enqueue of the grant. (Whether the in-flight DM lands is contract 2, the
/// receiver's job — see `stored_grant_stops_granting_when_the_revocation_arrives`.)
/// Deterministic: the DM is paused on a notify and the DELETE is polled
/// exactly once; without the POST holding the send gate, that single poll
/// records the revocation (before any I/O) and the assertion fails.
#[tokio::test]
async fn delete_waits_for_an_in_flight_initial_send_then_nothing_new_is_sent() {
    use futures::FutureExt;
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    receiver.online.store(true, Ordering::SeqCst); // the DM will succeed
    let outbox = GrantRedeliveryOutbox::in_memory(Some(world.owner.user_id()));
    let grant = world.grant(1, 3_600);
    let identity_dir = world.identity_dir();

    let paused = PausedSend::new();
    let recipients = [world.a1];
    let post = deliver_grant_via(
        &grant,
        &recipients,
        Some(&outbox),
        &world.revocations,
        || world.now,
        |r, p, id| paused.send(&receiver, r, p, id),
    );
    tokio::pin!(post);
    assert!(post.as_mut().now_or_never().is_none());
    assert!(
        paused.entered.load(Ordering::SeqCst),
        "control: the initial DM is in flight"
    );

    let delete = world.revoke(&grant, &identity_dir, &outbox);
    tokio::pin!(delete);
    assert!(
        delete.as_mut().now_or_never().is_none(),
        "DELETE must block while the initial DM is in flight"
    );
    assert!(
        !world
            .revocations
            .read()
            .await
            .is_share_grant_revoked(&grant.grant_id, &grant.owner),
        "the revocation took effect while the initial DM was in flight"
    );

    paused.release.notify_one();
    let _ = post.await; // the in-flight send returns (its outcome is contract 2)
    delete.await.unwrap();
    assert!(world
        .revocations
        .read()
        .await
        .is_share_grant_revoked(&grant.grant_id, &grant.owner));

    // After DELETE returned: no new send and no new enqueue, by any path.
    let sends = receiver.sends.load(Ordering::SeqCst);
    let again = deliver_grant_via(
        &grant,
        &recipients,
        Some(&outbox),
        &world.revocations,
        || world.now,
        |r, p, id| receiver.send(r, p, id),
    )
    .await;
    assert!(!again[0].delivered && !again[0].queued, "{again:?}");
    assert_eq!(
        outbox
            .enqueue(&grant, world.a1, world.now, &world.revocations)
            .await,
        Err(OutboxError::Revoked)
    );
    assert!(outbox.is_empty());
    let report = outbox
        .step(world.now + 3_000, &world.revocations, |r, p, id| {
            receiver.send(r, p, id)
        })
        .await;
    assert_eq!(report, Default::default());
    assert_eq!(receiver.sends.load(Ordering::SeqCst), sends, "no new send");
}

/// WHY (#994 r2, contract 2): a DM already on the wire when DELETE returns
/// may still be stored by its recipient. That recipient must STOP granting
/// access the moment the revocation reaches it by gossip — the real access
/// decision (`evaluate_grant_access`), not just a flag — and must refuse any
/// later redelivery of the grant.
#[tokio::test]
async fn stored_grant_stops_granting_when_the_revocation_arrives() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    receiver.online.store(true, Ordering::SeqCst);
    let grant = world.grant(1, 3_600);

    // The in-flight DM lands and is stored before the revocation arrives.
    let payload = grant.to_dm_payload().unwrap();
    receiver
        .send(world.a1, payload.clone(), [7; 16])
        .await
        .unwrap();
    assert!(receiver.store.issued(&grant.grant_id).is_some());
    assert!(world.b1_has_dm_on(&receiver).await, "control: honoured");

    // The revocation arrives on the v3 gossip carrier.
    let v3 = bincode::serialize(&vec![world.revocation_record(&grant)]).unwrap();
    assert!(
        crate::ingest_share_grant_revocations(
            &OwnerTrust::default(),
            &world.revocations,
            Some(world.identity_dir()),
            &v3,
        )
        .await
    );
    assert!(
        !world.b1_has_dm_on(&receiver).await,
        "a stored grant stops granting once its revocation arrives"
    );

    // And a later redelivery of it is refused on the checked route.
    let fresh = ShareGrantStore::in_memory(world.a1, Some(world.owner.user_id()));
    let (typed, _rx) = typed_delivery_of(&grant);
    assert!(
        handle_share_grant_dm_checked(Some(&fresh), Some(&world.revocations), typed)
            .await
            .is_err()
    );
    assert!(fresh.issued(&grant.grant_id).is_none());
}

/// WHY (#1004 P3 a): an entry that expired while the daemon was down must
/// leave the outbox FILE on load, not only memory. Otherwise it stays on
/// disk until some unrelated write happens. Here the file is loaded again
/// at a time when that entry was still live: without the rewrite the stale
/// entry would come back.
#[tokio::test]
async fn expired_entries_are_pruned_from_disk_on_load() {
    let world = World::new().await;
    let short = world.grant(0x31, 100);
    let long = world.grant(0x32, 3_600);
    {
        let outbox = world.outbox(world.now).await;
        for grant in [&short, &long] {
            assert!(outbox
                .enqueue(grant, world.a1, world.now, &world.revocations)
                .await
                .unwrap());
        }
    }
    assert_eq!(
        world.outbox(world.now).await.len(),
        2,
        "control: both entries are on disk"
    );

    // Restart after the short grant's deadline: it is dropped on load.
    let restarted = world.outbox(world.now + 200).await;
    assert!(restarted.load_error().is_none());
    assert_eq!(restarted.len(), 1);
    drop(restarted);

    // Read the file back at a time when the short entry would still be
    // live: only a rewritten file lacks it.
    let reread = world.outbox(world.now).await;
    let ids: Vec<[u8; 32]> = reread.pending().iter().map(|e| e.grant.grant_id).collect();
    assert_eq!(
        ids,
        vec![long.grant_id],
        "the entry that expired while down must be gone from share-grant-outbox.bin"
    );
}

/// WHY (#1004 P3 b): when the grantee's machine reconnects, the nudge must
/// cover every queued delivery to it, including one that is ALREADY due. It
/// used to count only entries it moved earlier, so for an overdue entry it
/// reported nothing and did not wake the worker, and the retry waited for
/// the next poll.
#[tokio::test]
async fn reconnect_nudge_includes_already_due_entries() {
    use futures::FutureExt;
    let world = World::new().await;
    let outbox = GrantRedeliveryOutbox::in_memory(Some(world.owner.user_id()));
    let grant = world.grant(0x33, 3_600);
    assert!(outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await
        .unwrap());
    // Consume the wake-up left by the enqueue.
    assert!(outbox.notified().now_or_never().is_some());
    assert!(
        outbox.notified().now_or_never().is_none(),
        "control: no wake-up pending"
    );

    // The entry is overdue when A1's machine connects again.
    let later = world.now + retry_delay_secs(0) + 10;
    let scheduled = outbox.pending()[0].next_attempt_at;
    assert!(scheduled < later, "control: the entry is already due");

    assert!(
        outbox.nudge(&[world.a1], later),
        "a nudge must include a delivery that is already due"
    );
    assert!(
        outbox.notified().now_or_never().is_some(),
        "the nudge must wake the worker for an already-due delivery"
    );
    assert_eq!(
        outbox.pending()[0].next_attempt_at,
        scheduled,
        "an overdue entry keeps its earlier schedule"
    );

    // A peer with nothing queued is still not nudged.
    assert!(!outbox.nudge(&[AgentId([0x42; 32])], later));
    assert!(outbox.notified().now_or_never().is_none());
}

/// WHY (#1116): a revocation-store hold must not send a queued grant and
/// must not delete it. Delivery resumes after the hold clears.
#[tokio::test]
async fn revocation_resync_hold_keeps_queued_grant_delivery() {
    let world = World::new().await;
    let receiver = Receiver::new(world.a1, &world.owner);
    receiver.online.store(true, Ordering::SeqCst);
    let outbox = GrantRedeliveryOutbox::in_memory(Some(world.owner.user_id()));
    let grant = world.grant(0x44, 3_600);
    assert!(outbox
        .enqueue(&grant, world.a1, world.now, &world.revocations)
        .await
        .unwrap());
    *world.revocations.write().await = crate::revocation::RevocationSet::quarantined_carrier(
        crate::revocation::REVOCATION_CARRIER_V3,
    );
    let due = world.now + retry_delay_secs(0);
    let held = outbox
        .step(due, &world.revocations, |recipient, payload, request_id| {
            receiver.send(recipient, payload, request_id)
        })
        .await;
    assert_eq!(held.dropped, 0, "the hold is not a revocation");
    assert_eq!(held.delivered, 0, "the hold does not send");
    assert_eq!(receiver.sends.load(Ordering::SeqCst), 0);
    assert_eq!(outbox.len(), 1, "the queued grant stays");
    *world.revocations.write().await = crate::revocation::RevocationSet::new();
    let resumed = outbox
        .step(due, &world.revocations, |recipient, payload, request_id| {
            receiver.send(recipient, payload, request_id)
        })
        .await;
    assert_eq!(resumed.delivered, 1, "{resumed:?}");
    assert!(outbox.is_empty());
}

/// WHY (ADR 0079): a pre-0079 outbox file — entries with no `names` field —
/// still loads (migrated in memory, rewritten in the current format on the
/// next persist), while a tampered names attachment fails the file closed.
#[tokio::test]
async fn pre_adr0079_outbox_file_loads_and_a_tampered_names_attachment_fails_closed() {
    let world = World::new().await;
    let grant = world.grant(1, 3_600);
    // Legacy on-disk layout: positional bincode without the trailing
    // `names` Option (field order of the pre-0079 struct).
    let legacy = vec![(
        world.a1,
        grant.clone(),
        world.now,
        world.now + 600,
        world.now,
        0u32,
    )];
    let mut bytes = b"X0GO".to_vec();
    bytes.extend_from_slice(&bincode::serialize(&legacy).unwrap());
    std::fs::write(world.outbox_path(), bytes).unwrap();
    let outbox = world.outbox(world.now).await;
    assert!(outbox.load_error().is_none(), "{:?}", outbox.load_error());
    let pending = outbox.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].recipient, world.a1);
    assert_eq!(pending[0].names, None, "legacy entries migrate as v1");

    // A names attachment that does not verify against its grant fails the
    // whole file closed (nothing silently dropped or rewritten).
    let bogus = super::super::names::SignedGrantNames {
        names: super::super::names::GrantNames {
            owner_name: Some("Mallory".to_string()),
            machines: Vec::new(),
        },
        signature: vec![0u8; 4],
    };
    let entry = PendingGrantDelivery {
        recipient: world.a1,
        grant: grant.clone(),
        queued_at: world.now,
        deadline: world.now + 600,
        next_attempt_at: world.now,
        attempts: 0,
        names: Some(bogus),
        supersedes: None,
    };
    write_raw_outbox(&world.outbox_path(), &[entry]);
    let outbox = world.outbox(world.now).await;
    assert!(
        outbox
            .load_error()
            .is_some_and(|e| e.contains("names attachment")),
        "{:?}",
        outbox.load_error()
    );
    assert!(outbox.pending().is_empty());
}

/// WHY (#1831 review nit): a pre-0079 outbox file with several entries
/// loads every entry in order, each migrated as v1.
#[tokio::test]
async fn pre_adr0079_outbox_file_with_several_entries_migrates_all() {
    let world = World::new().await;
    let first = world.grant(1, 3_600);
    let second = world.grant(2, 3_600);
    let other = recipient(9);
    let legacy = vec![
        (
            world.a1,
            first.clone(),
            world.now,
            world.now + 600,
            world.now,
            0u32,
        ),
        (
            other,
            second.clone(),
            world.now,
            world.now + 600,
            world.now,
            2u32,
        ),
    ];
    let mut bytes = b"X0GO".to_vec();
    bytes.extend_from_slice(&bincode::serialize(&legacy).unwrap());
    std::fs::write(world.outbox_path(), bytes).unwrap();
    let outbox = world.outbox(world.now).await;
    assert!(outbox.load_error().is_none(), "{:?}", outbox.load_error());
    let pending = outbox.pending();
    assert_eq!(pending.len(), 2);
    let find = |grant: &ShareGrant| {
        pending
            .iter()
            .find(|p| p.grant == *grant)
            .cloned()
            .expect("entry migrated")
    };
    let a = find(&first);
    assert_eq!(
        (a.recipient, a.attempts, a.names.clone()),
        (world.a1, 0, None)
    );
    let b = find(&second);
    assert_eq!((b.recipient, b.attempts, b.names.clone()), (other, 2, None));
}

/// WHY (#1831 review nit): a valid v2 entry reloaded from disk retries with
/// the exact v2 bytes and request id the first send used.
#[tokio::test]
async fn reloaded_v2_entry_retries_with_the_exact_v2_bytes() {
    let world = World::new().await;
    let grant = world.grant(3, 3_600);
    let envelope = super::super::names::ShareGrantV2::sign(
        &world.owner,
        grant.clone(),
        super::super::names::GrantNames {
            owner_name: Some("Bob Smith".to_string()),
            machines: Vec::new(),
        },
    )
    .unwrap();
    let (expected_payload, expected_id) =
        super::super::names::grant_delivery_request_v2(&envelope).unwrap();
    let mut entry = raw_entry(&grant, world.a1, world.now);
    entry.names = Some(envelope.attachment());
    write_raw_outbox(&world.outbox_path(), &[entry]);

    let outbox = world.outbox(world.now).await;
    assert!(outbox.load_error().is_none(), "{:?}", outbox.load_error());
    assert_eq!(outbox.pending().len(), 1);
    let sent: std::sync::Mutex<Vec<(Vec<u8>, [u8; 16])>> = std::sync::Mutex::new(Vec::new());
    let report = outbox
        .step(world.now, &world.revocations, |_to, payload, id| {
            sent.lock().unwrap().push((payload, id));
            async { Ok::<(), String>(()) }
        })
        .await;
    assert_eq!(report.delivered, 1, "{report:?}");
    let sent = sent.into_inner().unwrap();
    assert_eq!(sent, vec![(expected_payload, expected_id)]);
    assert!(outbox.is_empty());
}

/// XX-312 G4: a refusal is final. The entry leaves the outbox (and its file),
/// the report names it, and no later pass sends it again. A transient failure
/// on the same pass keeps its entry.
#[tokio::test]
async fn a_refused_delivery_leaves_the_outbox_and_is_never_retried() {
    let world = World::new().await;
    let outbox = world.outbox(world.now).await;
    let grant = world.grant(1, 3_600);
    let (full, offline) = (recipient(1), recipient(2));
    for to in [full, offline] {
        outbox
            .enqueue(&grant, to, world.now, &world.revocations)
            .await
            .unwrap();
    }
    let sends = std::sync::Mutex::new(Vec::new());
    let send = |to: AgentId, _payload: Vec<u8>, _id: [u8; 16]| {
        sends.lock().unwrap().push(to);
        async move {
            Err::<(), GrantSendError>(if to == full {
                crate::dm::DmError::RecipientRefusedPayload {
                    code: "recipient_store_full".into(),
                }
                .into()
            } else {
                GrantSendError::Failed("offline".into())
            })
        }
    };
    let due = world.now + retry_delay_secs(0);
    let report = outbox.step(due, &world.revocations, send).await;
    assert_eq!(
        report.refused,
        vec![RefusedGrantDelivery {
            grant_id: grant.grant_id,
            recipient: full,
            refusal: GrantRefusal::RecipientStoreFull,
        }]
    );
    assert_eq!(report.delivered, 0);
    for held in [&outbox, &world.outbox(due).await] {
        let left: Vec<AgentId> = held.pending().iter().map(|e| e.recipient).collect();
        assert_eq!(left, vec![offline]);
    }
    outbox.step(due + 3_000, &world.revocations, send).await;
    let sent = sends.into_inner().unwrap();
    assert_eq!(sent.iter().filter(|to| **to == full).count(), 1, "{sent:?}");
    assert_eq!(sent.iter().filter(|to| **to == offline).count(), 2);
}

/// XX-312 G5: one refusal ends the wait for a recipient that does not answer.
/// Only the unanswered delivery is queued; the refused one is final.
#[tokio::test(start_paused = true)]
async fn a_refusal_returns_promptly_and_queues_only_the_unanswered_delivery() {
    let world = World::new().await;
    let outbox = GrantRedeliveryOutbox::in_memory(Some(world.owner.user_id()));
    let grant = world.grant(1, 3_600);
    let (full, silent) = (recipient(1), recipient(2));
    let started = tokio::time::Instant::now();
    let out = deliver_grant_via(
        &grant,
        &[silent, full],
        Some(&outbox),
        &world.revocations,
        || world.now,
        |to, _payload, _id| async move {
            if to == full {
                return Err(GrantSendError::Refused(GrantRefusal::RecipientStoreFull));
            }
            std::future::pending().await
        },
    )
    .await;
    assert!(
        started.elapsed() <= GRANT_REFUSAL_GRACE + std::time::Duration::from_millis(100),
        "waited {:?}",
        started.elapsed()
    );
    assert!(out[0].queued && !out[0].delivered && out[0].refused.is_none());
    assert_eq!(out[1].refused, Some(GrantRefusal::RecipientStoreFull));
    assert!(!out[1].queued && !out[1].delivered);
    let pending: Vec<AgentId> = outbox.pending().iter().map(|e| e.recipient).collect();
    assert_eq!(pending, vec![silent]);
}

/// XX-312 G3: a queued v3 delivery keeps its link across a restart, so the
/// retry resends the same bytes. An outbox without a link keeps the X0GO
/// format that older daemons read.
#[tokio::test]
async fn a_queued_link_survives_restart_and_an_outbox_without_one_keeps_its_format() {
    let world = World::new().await;
    let grant = world.grant(1, 3_600);
    let link = SignedSupersedes::sign(&world.owner, &grant, [9; 32]).unwrap();
    let sections = GrantSections {
        names: None,
        supersedes: Some(link),
    };
    let outbox = world.outbox(world.now).await;
    outbox
        .enqueue(&grant, recipient(1), world.now, &world.revocations)
        .await
        .unwrap();
    assert!(std::fs::read(world.outbox_path())
        .unwrap()
        .starts_with(b"X0GO"));
    assert!(outbox
        .enqueue_reporting(&grant, &sections, world.a1, world.now, &world.revocations)
        .await
        .is_ok());
    assert!(std::fs::read(world.outbox_path())
        .unwrap()
        .starts_with(b"X0G2"));

    let reloaded = world.outbox(world.now).await;
    assert!(
        reloaded.load_error().is_none(),
        "{:?}",
        reloaded.load_error()
    );
    assert_eq!(reloaded.len(), 2);
    let sent = std::sync::Mutex::new(HashMap::new());
    reloaded
        .step(
            world.now + retry_delay_secs(0),
            &world.revocations,
            |to, p, id| {
                sent.lock().unwrap().insert(to, (p, id));
                async { Ok::<(), String>(()) }
            },
        )
        .await;
    let sent = sent.into_inner().unwrap();
    assert_eq!(sent[&world.a1], sections.request(&grant).unwrap());
    assert!(sent[&world.a1]
        .0
        .starts_with(supersedes::SHARE_GRANT_V3_DM_PREFIX));
    assert_eq!(sent[&recipient(1)], grant_delivery_request(&grant).unwrap());
}
