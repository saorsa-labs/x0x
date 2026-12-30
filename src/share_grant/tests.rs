//! ADR-0070 slice 3 intent tests for the ShareGrant model, wire and store.
//! Each negative case would pass (and so fail its assertion) if the check it
//! guards were loosened or removed.

use super::*;
use crate::identity::{AgentKeypair, UserKeypair};
use tokio::sync::oneshot;

const NOW: u64 = 1_800_000_000;

fn agent(byte: u8) -> AgentId {
    AgentId([byte; 32])
}

fn grant_by(owner: &UserKeypair, grantee: Grantee, agents: Vec<AgentId>) -> ShareGrant {
    ShareGrant::sign(
        owner,
        [0x42; 32],
        grantee,
        agents,
        vec![ShareCap::Dm, ShareCap::Connect { ports: vec![22] }],
        NOW - 60,
        NOW + 3_600,
    )
    .expect("sign grant")
}

/// As [`grant_by`], valid around the REAL clock: for tests that go through
/// the typed DM handler, which accepts at the real time. A grant around the
/// fixed [`NOW`] (2027) would start too far ahead (#1350 follow-up).
fn live_grant_by(owner: &UserKeypair, grantee: Grantee, agents: Vec<AgentId>) -> ShareGrant {
    let now = unix_now_secs();
    let mut grant = grant_by(owner, grantee, agents);
    grant.not_before = now - 60;
    grant.expiry = now + 3_600;
    let signature = sign_with_ml_dsa(owner.secret_key(), &grant.signed_bytes()).unwrap();
    grant.signature = signature.as_bytes().to_vec();
    grant
}

fn typed(
    payload: Vec<u8>,
) -> (
    DmTypedPayload,
    oneshot::Receiver<DmTypedPayloadCompletionResult>,
) {
    let (tx, rx) = oneshot::channel();
    (
        DmTypedPayload {
            sender: agent(0xEE),
            machine_id: crate::identity::MachineId([0xEF; 32]),
            payload,
            verified: true,
            trust_decision: None,
            received_at_unix_ms: 0,
            request_id: [0; 16],
            completion: Some(tx),
        },
        rx,
    )
}

/// WHY: the grant is the authority; its signature must bind every field.
#[test]
fn signed_grant_verifies_and_any_field_change_breaks_it() {
    let owner = UserKeypair::generate().unwrap();
    let grant = grant_by(
        &owner,
        Grantee::User(UserId([9; 32])),
        vec![agent(2), agent(1)],
    );
    grant.verify().expect("fresh grant verifies");
    assert_eq!(
        grant.agents,
        vec![agent(1), agent(2)],
        "agents canonicalised"
    );

    let mut widened = grant.clone();
    widened.caps.insert(ShareCap::Exec);
    assert!(matches!(
        widened.verify(),
        Err(ShareGrantError::BadSignature(_))
    ));

    let mut extended = grant.clone();
    extended.expiry += 1;
    assert!(extended.verify().is_err());

    let mut more_agents = grant.clone();
    more_agents.agents.push(agent(3));
    assert!(more_agents.verify().is_err());

    let mut regrantee = grant;
    regrantee.grantee = Grantee::User(UserId([8; 32]));
    assert!(regrantee.verify().is_err());
}

/// WHY: authority is the owner key only. A grant naming owner A but signed
/// by B (with B's key embedded, or with A's key and B's signature) is
/// rejected.
#[test]
fn non_owner_signature_is_rejected() {
    let owner = UserKeypair::generate().unwrap();
    let impostor = UserKeypair::generate().unwrap();
    let by_impostor = grant_by(&impostor, Grantee::Agent(agent(7)), vec![agent(1)]);

    let mut claims_owner = by_impostor.clone();
    claims_owner.owner = owner.user_id();
    assert!(
        matches!(claims_owner.verify(), Err(ShareGrantError::BadSignature(_))),
        "owner id must hash from the embedded key"
    );

    let mut owner_key_impostor_sig = by_impostor;
    owner_key_impostor_sig.owner = owner.user_id();
    owner_key_impostor_sig.owner_public_key = owner.public_key().as_bytes().to_vec();
    assert!(matches!(
        owner_key_impostor_sig.verify(),
        Err(ShareGrantError::BadSignature(_))
    ));
}

/// WHY: structurally meaningless grants are refused before signing.
#[test]
fn invalid_grants_are_refused() {
    let owner = UserKeypair::generate().unwrap();
    let sign = |agents: Vec<AgentId>, caps: Vec<ShareCap>, nb: u64, exp: u64, grantee| {
        ShareGrant::sign(&owner, [1; 32], grantee, agents, caps, nb, exp)
    };
    let stranger = Grantee::User(UserId([5; 32]));
    assert!(sign(vec![], vec![ShareCap::Dm], 0, 10, stranger).is_err());
    assert!(sign(vec![agent(1)], vec![], 0, 10, stranger).is_err());
    assert!(sign(vec![agent(1)], vec![ShareCap::Dm], 10, 10, stranger).is_err());
    assert!(sign(
        vec![agent(1)],
        vec![ShareCap::Connect { ports: vec![0] }],
        0,
        10,
        stranger
    )
    .is_err());
    assert!(sign(
        vec![agent(1)],
        vec![ShareCap::Dm],
        0,
        10,
        Grantee::User(owner.user_id())
    )
    .is_err());
    assert!(sign(
        vec![agent(1)],
        vec![ShareCap::Dm],
        0,
        10,
        Grantee::Agent(agent(1))
    )
    .is_err());
    // Two Connect caps merge into one sorted set.
    let merged = sign(
        vec![agent(1)],
        vec![
            ShareCap::Connect {
                ports: vec![443, 22],
            },
            ShareCap::Connect {
                ports: vec![22, 80],
            },
        ],
        0,
        10,
        stranger,
    )
    .unwrap();
    assert!(merged.caps.contains(&ShareCap::Connect {
        ports: vec![22, 80, 443]
    }));
}

/// WHY: the wire decoder is strict — no prefix, junk, truncation or
/// trailing bytes ever yields a grant.
#[test]
fn wire_decoding_is_strict() {
    let owner = UserKeypair::generate().unwrap();
    let grant = grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);
    let payload = grant.to_dm_payload().unwrap();
    assert_eq!(ShareGrant::from_dm_payload(&payload).unwrap(), grant);

    let body = &payload[SHARE_GRANT_DM_PREFIX.len()..];
    assert!(
        ShareGrant::from_dm_payload(body).is_err(),
        "prefix required"
    );
    let mut trailing = payload.clone();
    trailing.push(0);
    assert!(ShareGrant::from_dm_payload(&trailing).is_err());
    assert!(ShareGrant::from_dm_payload(&payload[..payload.len() - 3]).is_err());
    let mut junk = SHARE_GRANT_DM_PREFIX.to_vec();
    junk.extend_from_slice(b"not a grant");
    assert!(ShareGrant::from_dm_payload(&junk).is_err());
}

/// WHY (decision 3): a malformed grant completes with Err — the durable ACK
/// is withheld — and nothing is stored.
#[tokio::test]
async fn malformed_grant_withholds_ack_and_is_not_stored() {
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(agent(1), Some(owner.user_id()));
    let mut payload = SHARE_GRANT_DM_PREFIX.to_vec();
    payload.extend_from_slice(&[0xFF; 40]);
    let (t, rx) = typed(payload);
    assert!(handle_share_grant_dm(Some(&store), t).await.is_err());
    assert!(
        rx.await.expect("completion resolved").is_err(),
        "ACK withheld"
    );
    assert!(store.grants(GrantRole::Issued).is_empty());
    assert!(store.grants(GrantRole::Received).is_empty());

    // A forged (bad-signature) grant is refused the same way.
    let mut forged = grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);
    forged.caps.insert(ShareCap::Exec);
    let (t, rx) = typed(forged.to_dm_payload().unwrap());
    assert!(handle_share_grant_dm(Some(&store), t).await.is_err());
    assert!(rx.await.unwrap().is_err());
    assert!(store.grants(GrantRole::Issued).is_empty());
}

/// WHY: a valid grant is stored in the right role and only then acked;
/// replays are idempotent; an unrelated grant is refused.
#[tokio::test]
async fn valid_grant_is_stored_then_acked_and_replays_are_duplicates() {
    let owner = UserKeypair::generate().unwrap();
    let grantee_owner = UserKeypair::generate().unwrap();
    let grant = live_grant_by(
        &owner,
        Grantee::User(grantee_owner.user_id()),
        vec![agent(1)],
    );

    // Shared-agent daemon (same owner): issued role.
    let shared_side = ShareGrantStore::in_memory(agent(1), Some(owner.user_id()));
    let (t, rx) = typed(grant.to_dm_payload().unwrap());
    assert_eq!(
        handle_share_grant_dm(Some(&shared_side), t).await,
        Ok(DmTypedPayloadCompletion::Inserted)
    );
    assert_eq!(rx.await.unwrap(), Ok(DmTypedPayloadCompletion::Inserted));
    assert_eq!(shared_side.grants(GrantRole::Issued), vec![grant.clone()]);
    let (t, _rx) = typed(grant.to_dm_payload().unwrap());
    assert_eq!(
        handle_share_grant_dm(Some(&shared_side), t).await,
        Ok(DmTypedPayloadCompletion::Duplicate)
    );

    // Grantee daemon: received role.
    let grantee_side = ShareGrantStore::in_memory(agent(9), Some(grantee_owner.user_id()));
    let (t, _rx) = typed(grant.to_dm_payload().unwrap());
    assert!(handle_share_grant_dm(Some(&grantee_side), t).await.is_ok());
    assert_eq!(grantee_side.grants(GrantRole::Received).len(), 1);
    assert!(grantee_side.grants(GrantRole::Issued).is_empty());

    // A third install: not for us, refused, nothing stored.
    let third = ShareGrantStore::in_memory(agent(5), Some(UserId([3; 32])));
    let (t, rx) = typed(grant.to_dm_payload().unwrap());
    assert!(handle_share_grant_dm(Some(&third), t).await.is_err());
    assert!(rx.await.unwrap().is_err());
    assert!(third.grants(GrantRole::Received).is_empty());

    // No store installed: refused, ACK withheld.
    let (t, rx) = typed(grant.to_dm_payload().unwrap());
    assert!(handle_share_grant_dm(None, t).await.is_err());
    assert!(rx.await.unwrap().is_err());
}

/// WHY: an already-expired grant is never stored; a same-id grant with
/// different content is a conflict, not an overwrite.
#[tokio::test]
async fn expired_and_conflicting_grants_are_refused() {
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(agent(1), Some(owner.user_id()));
    let grant = grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);
    assert_eq!(
        store.accept(grant.clone(), grant.expiry).await,
        Err(ShareGrantError::Expired)
    );
    assert!(store.grants(GrantRole::Issued).is_empty());

    store.accept(grant.clone(), NOW).await.unwrap();
    let other = ShareGrant::sign(
        &owner,
        grant.grant_id,
        Grantee::Agent(agent(8)),
        vec![agent(1)],
        vec![ShareCap::Dm],
        NOW - 60,
        NOW + 60,
    )
    .unwrap();
    assert_eq!(
        store.accept(other, NOW).await,
        Err(ShareGrantError::Conflict)
    );
    assert_eq!(store.grants(GrantRole::Issued), vec![grant]);
}

/// WHY: grants survive restart, the file is private (0600), and a corrupt
/// file is never silently replaced (writes refused, nothing held).
#[tokio::test]
async fn store_persists_privately_and_refuses_writes_over_a_corrupt_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let owner = UserKeypair::generate().unwrap();
    let grant = grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);

    let store = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    store.accept(grant.clone(), NOW).await.unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let reloaded = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    assert_eq!(reloaded.grants(GrantRole::Issued), vec![grant.clone()]);

    std::fs::write(&path, b"garbage").unwrap();
    let corrupt = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    assert!(corrupt.load_error().is_some());
    assert!(corrupt.grants(GrantRole::Issued).is_empty());
    assert!(matches!(
        corrupt.accept(grant, NOW).await,
        Err(ShareGrantError::Store(_))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), b"garbage");
}

/// WHY: a grant's agents must be the signer's own. A key pair that is not
/// the owner cannot produce a grant a same-owner daemon accepts as issued.
#[tokio::test]
async fn grant_signed_by_grantee_over_owner_agent_is_not_issued_here() {
    let owner_a = UserKeypair::generate().unwrap();
    let user_b = UserKeypair::generate().unwrap();
    let a1 = AgentKeypair::generate().unwrap().agent_id();
    // B "grants" itself access to A's agent A1.
    let by_b = ShareGrant::sign(
        &user_b,
        [7; 32],
        Grantee::User(UserId([0xCC; 32])),
        vec![a1],
        vec![ShareCap::Dm],
        NOW - 1,
        NOW + 60,
    )
    .unwrap();
    let a1_daemon = ShareGrantStore::in_memory(a1, Some(owner_a.user_id()));
    assert_eq!(a1_daemon.classify(&by_b), None);
    assert_eq!(
        a1_daemon.accept(by_b, NOW).await,
        Err(ShareGrantError::NotForUs)
    );
}

/// WHY (omp #924 finding 2): `X0SG || valid body || garbage` is corruption.
/// It must fail closed into `load_error` — no grant honoured, no write that
/// would erase the evidence — exactly like any other unreadable file.
#[tokio::test]
async fn store_with_trailing_garbage_fails_closed_and_is_left_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let owner = UserKeypair::generate().unwrap();
    let grant = grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);
    let store = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    store.accept(grant.clone(), NOW).await.unwrap();

    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(b"trailing-garbage");
    std::fs::write(&path, &bytes).unwrap();

    let reloaded = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    assert!(
        reloaded.load_error().is_some(),
        "trailing bytes are corruption"
    );
    assert!(reloaded.grants(GrantRole::Issued).is_empty());
    assert!(reloaded.candidates_for_local_agent(NOW).is_empty());
    assert!(matches!(
        reloaded.accept(grant, NOW).await,
        Err(ShareGrantError::Store(_))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), bytes, "file left untouched");
}

/// WHY (omp #924 finding 3): the store's write releases a v2 ACK meaning
/// "stored", so it must go through the fsyncing durable writer, not the
/// rename-only one. Source guard: fails if the store is switched back.
#[test]
fn grant_store_persists_through_the_durable_writer() {
    let src = include_str!("../share_grant.rs");
    let persist = src
        .split("async fn persist(&self)")
        .nth(1)
        .and_then(|rest| rest.split("\n    }\n").next())
        .expect("persist() present");
    // #1101: the typed form of the same fsyncing writer.
    assert!(persist.contains("write_private_bytes_durable_typed("));
    assert!(!persist.contains("save_private_bytes_to("));
}

/// WHY (omp #924 note 5a): a failed clock read maps to 0; a grant whose
/// window contains 0 must not come back to life — evaluation fails closed.
#[tokio::test]
async fn zero_clock_yields_no_access() {
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(agent(1), Some(owner.user_id()));
    let grant = ShareGrant::sign(
        &owner,
        [9; 32],
        Grantee::Agent(agent(7)),
        vec![agent(1)],
        vec![ShareCap::Dm],
        0,
        10,
    )
    .unwrap();
    store.accept(grant, 5).await.unwrap();
    let bindings = AuthenticatedMachineBindings::default();
    let machine = crate::identity::MachineId([7; 32]);
    crate::dm_inbox::record_authenticated_machine_binding(&bindings, agent(7), machine, 5).await;
    let cache = RwLock::new(HashMap::new());
    let revocations = RwLock::new(RevocationSet::new());
    let requester = agent(7);
    assert!(
        evaluate_grant_access(
            &store,
            &bindings,
            &cache,
            &revocations,
            &requester,
            &machine,
            5
        )
        .await
        .dm,
        "control: live inside its window"
    );
    assert!(
        evaluate_grant_access(
            &store,
            &bindings,
            &cache,
            &revocations,
            &requester,
            &machine,
            0
        )
        .await
        .is_empty(),
        "clock failure fails closed"
    );
}

/// WHY (#1101): when the durable store write fails AFTER the atomic
/// rename, the grant is already in `share-grants.bin`. The store must
/// keep it in memory (memory == disk), refuse further writes until a
/// reload, and still withhold the durable ACK — never roll memory back
/// below an advanced disk, which made a restart enforce a grant whose
/// ACK was reported refused.
#[tokio::test]
async fn accept_post_rename_failure_keeps_grant_poisons_and_reload_agrees() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    let grant = grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);

    let _seam = crate::storage::arm_fail_parent_dir_fsync_for_testing(&path);
    let outcome = store.accept(grant.clone(), NOW).await;
    // The durable ACK is withheld either way. The public enum gets no new
    // variant (additive API for a patch release): the refusal is `Store`,
    // and `poisoned_reason` tells it apart from a pre-rename failure.
    assert!(
        matches!(&outcome, Err(ShareGrantError::Store(msg)) if msg.contains("not durable")),
        "post-rename failure must not ACK: {outcome:?}"
    );
    assert!(store.poisoned_reason().is_some(), "the store is poisoned");

    // Memory keeps the grant: it matches the advanced disk.
    assert_eq!(store.grants(GrantRole::Issued), vec![grant.clone()]);

    // A reload from disk agrees with memory — the grant really is stored.
    let reloaded = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    assert_eq!(reloaded.grants(GrantRole::Issued), vec![grant.clone()]);

    // The store is poisoned: with the transient fault cleared, a further
    // accept is still refused (mirrors OwnerSyncStore).
    drop(_seam);
    let second = ShareGrant::sign(
        &owner,
        [0x43; 32],
        Grantee::Agent(agent(8)),
        vec![agent(2)],
        vec![ShareCap::Dm],
        NOW - 60,
        NOW + 3_600,
    )
    .unwrap();
    assert!(
        store.accept(second.clone(), NOW).await.is_err(),
        "poisoned store refuses writes until a fresh load"
    );

    // A fresh load clears the poison: the reloaded store accepts again.
    let fresh = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    assert!(fresh.poisoned_reason().is_none());
    fresh
        .accept(second, NOW)
        .await
        .expect("reload clears poison");
}

/// WHY (#1101 counterweight): a failure BEFORE the rename leaves the OLD
/// bytes on disk — the rollback must stay, because a grant that is not
/// durable must never be reported as stored.
#[tokio::test]
#[cfg(unix)]
async fn accept_pre_rename_failure_rolls_back_grant_and_disk() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    let kept = grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);
    store.accept(kept.clone(), NOW).await.expect("seed grant");

    // Parent dir without the write bit: the temp file cannot even be
    // created — a BeforeRename failure.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let refused = store
        .accept(
            ShareGrant::sign(
                &owner,
                [0x44; 32],
                Grantee::Agent(agent(8)),
                vec![agent(2)],
                vec![ShareCap::Dm],
                NOW - 60,
                NOW + 3_600,
            )
            .unwrap(),
            NOW,
        )
        .await;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        matches!(refused, Err(ShareGrantError::Store(_))),
        "a grant that is not durable is refused, never ACKed: {refused:?}"
    );
    assert!(
        store.poisoned_reason().is_none(),
        "a pre-rename failure rolls back and does not poison"
    );
    // Memory rolled back: only the seeded grant remains …
    assert_eq!(store.grants(GrantRole::Issued), vec![kept.clone()]);
    // … and a reload from disk agrees (the file was never replaced).
    let reloaded = ShareGrantStore::load(path, agent(1), Some(owner.user_id())).await;
    assert_eq!(reloaded.grants(GrantRole::Issued), vec![kept]);
}

/// A byte buffer that a thread-local fmt subscriber writes into.
#[derive(Clone, Default)]
struct LogCapture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogCapture {
    /// Everything logged since the last call.
    fn take(&self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut *self.0.lock().unwrap())).into_owned()
    }
}

/// A thread-local INFO-level subscriber writing into a [`LogCapture`].
/// `#[tokio::test]` runs the body on one thread, so the handler's events
/// land in the buffer and no other test sees them.
fn capture_info_logs() -> (LogCapture, tracing::subscriber::DefaultGuard) {
    let capture = LogCapture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (capture, tracing::subscriber::set_default(subscriber))
}

/// WHY (#1322 review P3): after a post-rename failure the received grant
/// IS held (in memory and in the file), so the DM handler must not log it
/// as "not stored". The sender retries while the ACK is withheld; the
/// poisoned store refuses the retry, but the grant is still held. Only a
/// grant that is really absent is logged as "not stored". The ACK is
/// withheld in every case.
#[tokio::test]
async fn post_rename_dm_failure_is_logged_as_held_not_absent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::load(path.clone(), agent(1), Some(owner.user_id())).await;
    let grant = live_grant_by(&owner, Grantee::Agent(agent(7)), vec![agent(1)]);
    let (logs, _subscriber) = capture_info_logs();

    let _seam = crate::storage::arm_fail_parent_dir_fsync_for_testing(&path);
    let (t, rx) = typed(grant.to_dm_payload().unwrap());
    assert!(handle_share_grant_dm(Some(&store), t).await.is_err());
    assert!(matches!(rx.await, Ok(Err(_))), "the ACK is withheld");
    assert_eq!(
        store.grants(GrantRole::Issued),
        vec![grant.clone()],
        "the grant is held"
    );
    let first = logs.take();
    assert!(
        !first.contains("not stored"),
        "the grant is held, so the log must not say otherwise: {first}"
    );

    // The sender retries the same grant: refused, and still held.
    let (t, rx) = typed(grant.to_dm_payload().unwrap());
    let err = handle_share_grant_dm(Some(&store), t).await.unwrap_err();
    assert!(err.contains("this grant is held"), "{err}");
    assert!(matches!(rx.await, Ok(Err(_))), "the ACK is still withheld");
    let retry = logs.take();
    assert!(
        !retry.contains("not stored"),
        "the retried grant is still held: {retry}"
    );

    // A different grant: the poisoned store refuses it, and it is absent.
    let other = ShareGrant::sign(
        &owner,
        [0x45; 32],
        Grantee::Agent(agent(8)),
        vec![agent(1)],
        vec![ShareCap::Dm],
        unix_now_secs() - 60,
        unix_now_secs() + 3_600,
    )
    .unwrap();
    let (t, rx) = typed(other.to_dm_payload().unwrap());
    let err = handle_share_grant_dm(Some(&store), t).await.unwrap_err();
    assert!(
        err.contains("this grant is refused and not stored"),
        "a later refusal must not read as if this grant was applied: {err}"
    );
    assert!(matches!(rx.await, Ok(Err(_))), "no ACK for the other grant");
    assert_eq!(
        store.grants(GrantRole::Issued),
        vec![grant],
        "the other grant is absent"
    );
    let absent = logs.take();
    assert!(
        absent.contains("not stored"),
        "an absent grant is logged as not stored: {absent}"
    );
}

// ── ShareCap::Data (#1094) ───────────────────────────────────────────────

fn data_cap(group: &str, store: &str, access: DataAccess) -> ShareCap {
    ShareCap::Data {
        group: group.to_string(),
        store: store.to_string(),
        access,
    }
}

fn grant_with_caps(
    owner: &UserKeypair,
    caps: Vec<ShareCap>,
) -> Result<ShareGrant, ShareGrantError> {
    ShareGrant::sign(
        owner,
        [0x43; 32],
        Grantee::User(UserId([9; 32])),
        vec![agent(1)],
        caps,
        NOW - 60,
        NOW + 3_600,
    )
}

/// WHY: issue #1094 — the Data cap names exactly one store of one group;
/// unbounded or empty names would make the grant unenforceable.
#[test]
fn data_cap_validation_bounds_group_and_store() {
    let owner = UserKeypair::generate().unwrap();
    grant_with_caps(&owner, vec![data_cap("gid", "scratch", DataAccess::Ro)])
        .expect("a bounded data cap signs");
    let long = "g".repeat(MAX_GRANT_DATA_FIELD_BYTES + 1);
    for (group, store) in [
        ("", "scratch"),
        ("gid", ""),
        (long.as_str(), "scratch"),
        ("gid", long.as_str()),
        ("x0x/group/gid", "scratch"),
        ("gid", "kv/scratch"),
    ] {
        let err = grant_with_caps(&owner, vec![data_cap(group, store, DataAccess::Rw)])
            .expect_err("invalid data cap must be refused");
        assert!(
            matches!(err, ShareGrantError::Invalid(_)),
            "({group:?},{store:?}): {err}"
        );
    }
}

/// WHY: the signature must bind the Data cap's fields — two grants that
/// differ only in access level (or store) must never share signed bytes.
#[test]
fn data_cap_signed_bytes_bind_fields() {
    let owner = UserKeypair::generate().unwrap();
    let ro = grant_with_caps(&owner, vec![data_cap("g", "scratch", DataAccess::Ro)]).unwrap();
    let rw = grant_with_caps(&owner, vec![data_cap("g", "scratch", DataAccess::Rw)]).unwrap();
    let other = grant_with_caps(&owner, vec![data_cap("g", "notes", DataAccess::Ro)]).unwrap();
    assert_ne!(ro.signed_bytes(), rw.signed_bytes());
    assert_ne!(ro.signed_bytes(), other.signed_bytes());
    ro.verify().expect("ro grant verifies");
    rw.verify().expect("rw grant verifies");
}

/// WHY: issue #1094 acceptance — an `ro` grantee must not evaluate as a
/// writer, an absent cap confers nothing, and overlapping grants take
/// the stronger level.
#[test]
fn data_cap_access_evaluation_is_level_exact() {
    let mut access = GrantAccess::default();
    access.absorb(
        &[data_cap("g", "scratch", DataAccess::Ro)]
            .into_iter()
            .collect(),
    );
    assert!(access.allows_data_read("g", "scratch"));
    assert!(
        !access.allows_data_write("g", "scratch"),
        "ro must not write"
    );
    assert!(!access.allows_data_read("g", "notes"), "store-exact");
    assert!(!access.allows_data_read("h", "scratch"), "group-exact");

    // Rw wins over Ro when grants overlap, in either absorb order.
    access.absorb(
        &[data_cap("g", "scratch", DataAccess::Rw)]
            .into_iter()
            .collect(),
    );
    assert!(access.allows_data_write("g", "scratch"));
    access.absorb(
        &[data_cap("g", "scratch", DataAccess::Ro)]
            .into_iter()
            .collect(),
    );
    assert!(
        access.allows_data_write("g", "scratch"),
        "a later ro grant must not downgrade rw"
    );
    assert!(!GrantAccess::default().allows_data_read("g", "scratch"));
}

/// WHY: the REST surface speaks serde JSON; the cap's shape is part of
/// the API contract.
#[test]
fn data_cap_json_round_trips() {
    let cap = data_cap("gid", "scratch", DataAccess::Rw);
    let json = serde_json::to_value(&cap).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"data":{"group":"gid","store":"scratch","access":"rw"}})
    );
    let back: ShareCap = serde_json::from_value(json).unwrap();
    assert_eq!(back, cap);
}

mod enforcement;

mod redelivery;

/// A grant with the window `[NOW - 60, NOW - 60 + lifetime)`, signed over
/// its bytes directly, as an older peer (with no lifetime rule) signs it.
fn legacy_signed_grant(owner: &UserKeypair, lifetime: u64) -> ShareGrant {
    let mut grant = grant_by(owner, Grantee::Agent(agent(7)), vec![agent(1)]);
    grant.expiry = grant.not_before + lifetime;
    let signature = sign_with_ml_dsa(owner.secret_key(), &grant.signed_bytes()).unwrap();
    grant.signature = signature.as_bytes().to_vec();
    grant
        .verify()
        .expect("structurally valid and correctly signed");
    grant
}

/// WHY (#1350, D35): a share grant lasts at most 90 days. `sign` refuses a
/// longer window; exactly 90 days signs.
#[test]
fn issue1350_sign_refuses_a_grant_longer_than_90_days() {
    let owner = UserKeypair::generate().unwrap();
    let sign = |lifetime: u64| {
        ShareGrant::sign(
            &owner,
            [0x43; 32],
            Grantee::Agent(agent(7)),
            vec![agent(1)],
            vec![ShareCap::Dm],
            NOW,
            NOW + lifetime,
        )
    };
    assert_eq!(MAX_SHARE_GRANT_LIFETIME_SECS, 90 * 86_400);
    let grant = sign(MAX_SHARE_GRANT_LIFETIME_SECS).expect("exactly 90 days signs");
    grant.check_lifetime().expect("within the cap");
    assert!(matches!(
        sign(MAX_SHARE_GRANT_LIFETIME_SECS + 1),
        Err(ShareGrantError::Invalid(m)) if m.contains("90 days")
    ));
    assert!(matches!(
        sign(u64::MAX - NOW),
        Err(ShareGrantError::Invalid(_))
    ));
}

#[test]
fn client_and_cli_default_dm_grant_ttl_match_core_max() {
    assert_eq!(
        x0x_client::MAX_SHARE_GRANT_LIFETIME_SECS,
        MAX_SHARE_GRANT_LIFETIME_SECS
    );
    assert_eq!(
        crate::cli::commands::grant::DEFAULT_DM_GRANT_TTL_SECS,
        MAX_SHARE_GRANT_LIFETIME_SECS
    );
}

/// WHY (#1350): a longer grant from an older peer verifies (its signature
/// is good) but is not accepted as is. The store refuses it, the typed DM
/// completes with `Err` (no ACK), and nothing is stored. A 90-day grant
/// from the same peer is accepted.
#[tokio::test]
async fn issue1350_store_refuses_a_received_grant_longer_than_90_days() {
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(agent(1), Some(owner.user_id()));
    let long = legacy_signed_grant(&owner, MAX_SHARE_GRANT_LIFETIME_SECS + 1);
    assert!(matches!(
        store.accept(long.clone(), NOW).await,
        Err(ShareGrantError::Invalid(m)) if m.contains("90 days")
    ));
    let (t, rx) = typed(long.to_dm_payload().unwrap());
    assert!(handle_share_grant_dm(Some(&store), t).await.is_err());
    assert!(rx.await.unwrap().is_err(), "ACK withheld");
    assert!(store.grants(GrantRole::Issued).is_empty());

    let ok = legacy_signed_grant(&owner, MAX_SHARE_GRANT_LIFETIME_SECS);
    store
        .accept(ok.clone(), NOW)
        .await
        .expect("90 days accepted");
    assert_eq!(store.grants(GrantRole::Issued), vec![ok]);
}

/// WHY (#1350, compatibility): a grant stored before the rule, with a
/// longer window, still loads and still runs to its own expiry. The rule
/// refuses NEW grants; it does not silently drop held ones on upgrade.
#[tokio::test]
async fn issue1350_a_stored_longer_grant_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let owner = UserKeypair::generate().unwrap();
    let long = legacy_signed_grant(&owner, 365 * 86_400);
    let file = StoreFile {
        issued: vec![long.clone()],
        received: Vec::new(),
    };
    let mut bytes = STORE_MAGIC.to_vec();
    bytes.extend_from_slice(&bincode::serialize(&file).unwrap());
    std::fs::write(&path, bytes).unwrap();
    let store = ShareGrantStore::load(path, agent(1), Some(owner.user_id())).await;
    assert!(store.load_error().is_none(), "{:?}", store.load_error());
    assert_eq!(store.grants(GrantRole::Issued), vec![long.clone()]);
    assert!(long.is_active_at(NOW + 200 * 86_400));
}

/// WHY (#1350 follow-up): a chain of pre-signed future grants, each within
/// the 90-day cap, must not hand out access for years. A store refuses a
/// grant that starts more than 600 s after its clock, and accepts one that
/// starts exactly at the allowance.
#[tokio::test]
async fn issue1350_store_refuses_a_grant_that_starts_far_in_the_future() {
    let owner = UserKeypair::generate().unwrap();
    let store = ShareGrantStore::in_memory(agent(1), Some(owner.user_id()));
    let sign = |id: u8, not_before: u64| {
        ShareGrant::sign(
            &owner,
            [id; 32],
            Grantee::Agent(agent(7)),
            vec![agent(1)],
            vec![ShareCap::Dm],
            not_before,
            not_before + MAX_SHARE_GRANT_LIFETIME_SECS,
        )
        .expect("each grant is within the cap")
    };
    // The second link of a pre-signed chain: valid only after the first.
    let next = sign(0x51, NOW + MAX_SHARE_GRANT_LIFETIME_SECS);
    assert!(matches!(
        store.accept(next.clone(), NOW).await,
        Err(ShareGrantError::Invalid(m)) if m.contains("in the future")
    ));
    let (t, rx) = typed(next.to_dm_payload().unwrap());
    assert!(handle_share_grant_dm(Some(&store), t).await.is_err());
    assert!(rx.await.unwrap().is_err(), "ACK withheld");
    let just_over = sign(0x52, NOW + MAX_SHARE_GRANT_START_LEAD_SECS + 1);
    assert!(store.accept(just_over, NOW).await.is_err());
    assert!(store.grants(GrantRole::Issued).is_empty());

    let at_allowance = sign(0x53, NOW + MAX_SHARE_GRANT_START_LEAD_SECS);
    store
        .accept(at_allowance.clone(), NOW)
        .await
        .expect("clock skew is allowed");
    // The same far-future grant is accepted once its start is near.
    store
        .accept(next.clone(), next.not_before)
        .await
        .expect("accepted when it is due");
    assert_eq!(store.grants(GrantRole::Issued).len(), 2);
}

#[tokio::test]
async fn issue2470_unaccepted_received_grant_does_not_raise_standing_or_dm_allowance() {
    let local_owner = UserKeypair::generate().expect("local owner");
    let foreign_owner = UserKeypair::generate().expect("foreign owner");
    let local_agent = AgentKeypair::generate().expect("local agent").agent_id();
    let stranger = AgentKeypair::generate().expect("stranger");
    let stranger_cert =
        crate::identity::AgentCertificate::issue(&foreign_owner, &stranger).expect("cert");

    let store = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));
    let foreign_grant = ShareGrant::sign(
        &foreign_owner,
        [0x71; 32],
        Grantee::Agent(local_agent),
        vec![stranger.agent_id()],
        vec![ShareCap::Dm],
        NOW - 10,
        NOW + 3_600,
    )
    .expect("sign foreign grant");
    store
        .accept(foreign_grant, NOW)
        .await
        .expect("store received grant");
    assert_eq!(store.grants(GrantRole::Received).len(), 1);
    assert!(
        store.candidates_for_local_agent(NOW).is_empty(),
        "received grant must create zero inbound DM allowance"
    );
    let revoked = RevocationSet::new();
    assert!(
        !store.evidence_related(stranger.agent_id(), Some(&stranger_cert), &revoked, NOW),
        "unaccepted foreign received grant must not raise evidence/attribution standing"
    );
}

#[tokio::test]
async fn issue2470_stranger_share_grant_rate_cap_and_per_owner_received_cap() {
    let now = unix_now_secs();
    let local_owner = UserKeypair::generate().expect("local owner");
    let foreign_owner = UserKeypair::generate().expect("foreign owner");
    let local_agent = AgentKeypair::generate().expect("local agent").agent_id();
    let stranger = AgentKeypair::generate().expect("stranger");
    let store = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));

    // Stranger typed-DM rate cap (burst 4): first 4 succeed, 5th is rate-limited.
    let mut accepted = 0usize;
    let mut rate_limited = 0usize;
    for i in 0..6u8 {
        let mut grant_id = [0x80; 32];
        grant_id[0] = i;
        let g = ShareGrant::sign(
            &foreign_owner,
            grant_id,
            Grantee::Agent(local_agent),
            vec![stranger.agent_id()],
            vec![ShareCap::Dm],
            now - 5,
            now + 3_600,
        )
        .expect("sign");
        let typed = DmTypedPayload {
            sender: stranger.agent_id(),
            machine_id: MachineId([0xCC; 32]),
            payload: g.to_dm_payload().expect("encode"),
            verified: true,
            trust_decision: Some(crate::trust::TrustDecision::Unknown),
            received_at_unix_ms: now * 1000,
            request_id: [i; 16],
            completion: None,
        };
        match handle_share_grant_dm(Some(&store), typed).await {
            Ok(_) => accepted += 1,
            Err(reason) if reason.contains("rate limit") => rate_limited += 1,
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(accepted, 4);
    assert_eq!(rate_limited, 2);

    // Per-foreign-owner received cap (32) inside MAX_STORED_GRANTS.
    let store2 = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));
    for i in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
        let mut grant_id = [0u8; 32];
        grant_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let g = ShareGrant::sign(
            &foreign_owner,
            grant_id,
            Grantee::Agent(local_agent),
            vec![stranger.agent_id()],
            vec![ShareCap::Dm],
            now - 5,
            now + 3_600,
        )
        .expect("sign");
        store2.accept(g, now).await.expect("accept within cap");
    }
    let overflow = ShareGrant::sign(
        &foreign_owner,
        [0xFF; 32],
        Grantee::Agent(local_agent),
        vec![stranger.agent_id()],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("overflow");
    assert!(
        store2.accept(overflow, now).await.is_err(),
        "33rd received grant from same foreign owner must be rejected"
    );

    // Stranger class cap (256) inside MAX_STORED_GRANTS (1024): 8 stranger
    // owners x 32 grants fills the stranger budget, a 9th stranger owner is
    // rejected, and an accepted/trusted grantor still fits in the reserved slots.
    let store3 = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));
    let owners_needed = MAX_STRANGER_RECEIVED_GRANTS / MAX_RECEIVED_GRANTS_PER_OWNER;
    for owner_idx in 0..owners_needed {
        let owner = UserKeypair::generate().expect("stranger owner");
        for i in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
            let mut grant_id = [0u8; 32];
            grant_id[..4].copy_from_slice(&(owner_idx as u32).to_be_bytes());
            grant_id[4..8].copy_from_slice(&(i as u32).to_be_bytes());
            let g = ShareGrant::sign(
                &owner,
                grant_id,
                Grantee::Agent(local_agent),
                vec![stranger.agent_id()],
                vec![ShareCap::Dm],
                now - 5,
                now + 3_600,
            )
            .expect("sign");
            store3
                .accept_reporting_with_class(g, now, true)
                .await
                .expect("accept within stranger class cap");
        }
    }
    let extra_stranger_owner = UserKeypair::generate().expect("extra stranger owner");
    let extra_stranger_grant = ShareGrant::sign(
        &extra_stranger_owner,
        [0xFE; 32],
        Grantee::Agent(local_agent),
        vec![stranger.agent_id()],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("sign");
    assert!(
        store3
            .accept_reporting_with_class(extra_stranger_grant, now, true)
            .await
            .is_err(),
        "stranger received grants must stop at MAX_STRANGER_RECEIVED_GRANTS"
    );
    let trusted_owner = UserKeypair::generate().expect("trusted owner");
    let trusted_grant = ShareGrant::sign(
        &trusted_owner,
        [0xFD; 32],
        Grantee::Agent(local_agent),
        vec![stranger.agent_id()],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("sign");
    store3
        .accept_reporting_with_class(trusted_grant, now, false)
        .await
        .expect("trusted grantor must still fit after stranger class cap is full");
}

fn discovered_with_cert(
    agent: &AgentKeypair,
    cert: crate::identity::AgentCertificate,
    now_secs: u64,
) -> crate::DiscoveredAgent {
    crate::DiscoveredAgent {
        agent_id: agent.agent_id(),
        machine_id: crate::identity::MachineId([0x44; 32]),
        user_id: cert.user_id().ok(),
        addresses: Vec::new(),
        announced_at: now_secs,
        last_seen: now_secs,
        machine_public_key: Vec::new(),
        agent_public_key: agent.public_key().0.to_vec(),
        nat_type: None,
        can_receive_direct: None,
        is_relay: None,
        is_coordinator: None,
        reachable_via: Vec::new(),
        relay_candidates: Vec::new(),
        cert_not_after: cert.not_after(),
        cert_digest: None,
        agent_certificate: Some(cert),
        self_name: None,
    }
}

#[tokio::test]
async fn issue2470_stranger_received_cap_survives_restart_and_excludes_trusted_grantors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let local_agent = agent(1);
    let now = unix_now_secs();
    let stranger_agent = AgentKeypair::generate().expect("stranger agent").agent_id();
    let trusted_kp = AgentKeypair::generate().expect("trusted agent");
    let trusted_agent = trusted_kp.agent_id();

    let store = ShareGrantStore::load(path.clone(), local_agent, None).await;
    let owners_needed = MAX_STRANGER_RECEIVED_GRANTS / MAX_RECEIVED_GRANTS_PER_OWNER;
    for owner_idx in 0..owners_needed {
        let stranger_owner = UserKeypair::generate().expect("stranger owner");
        for slot in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
            let mut id = [0u8; 32];
            id[0] = owner_idx as u8 + 1;
            id[1] = slot as u8 + 1;
            let g = ShareGrant::sign(
                &stranger_owner,
                id,
                Grantee::Agent(local_agent),
                vec![stranger_agent],
                vec![ShareCap::Dm],
                now - 5,
                now + 3_600,
            )
            .expect("sign");
            store
                .accept_reporting_with_class(g, now, true)
                .await
                .expect("accept within stranger cap");
        }
    }
    let trusted_owner = UserKeypair::generate().expect("trusted owner");
    let trusted_grant_1 = ShareGrant::sign(
        &trusted_owner,
        [0xE1; 32],
        Grantee::Agent(local_agent),
        vec![trusted_agent],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("sign");
    store
        .accept_reporting_with_class(trusted_grant_1, now, false)
        .await
        .expect("trusted grant stored");

    let reloaded = ShareGrantStore::load(path, local_agent, None).await;
    let mut contacts = crate::contacts::ContactStore::new(dir.path().join("contacts.json"));
    contacts.set_trust(&trusted_agent, crate::contacts::TrustLevel::Trusted);
    let trusted_cert =
        crate::identity::AgentCertificate::issue(&trusted_owner, &trusted_kp).expect("cert");
    let mut discovery_cache = std::collections::HashMap::new();
    discovery_cache.insert(
        trusted_agent,
        discovered_with_cert(&trusted_kp, trusted_cert, now),
    );
    let revocations = crate::revocation::RevocationSet::new();
    reloaded.reclassify_stranger_received(&contacts, &discovery_cache, &revocations, now);

    let extra_stranger_owner = UserKeypair::generate().expect("extra stranger");
    let extra_stranger_grant = ShareGrant::sign(
        &extra_stranger_owner,
        [0xE2; 32],
        Grantee::Agent(local_agent),
        vec![stranger_agent],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("sign");
    assert!(
        reloaded
            .accept_reporting_with_class(extra_stranger_grant, now, true)
            .await
            .is_err(),
        "stranger received grant cap must remain enforced after restart"
    );

    let trusted_grant_2 = ShareGrant::sign(
        &trusted_owner,
        [0xE3; 32],
        Grantee::Agent(local_agent),
        vec![trusted_agent],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("sign");
    reloaded
        .accept_reporting_with_class(trusted_grant_2, now, false)
        .await
        .expect("trusted grantor remains outside stranger cap after restart");
}

#[tokio::test]
async fn issue2470_stranger_grant_naming_trusted_agent_stays_capped_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let local_agent = agent(1);
    let now = unix_now_secs();
    let trusted_kp = AgentKeypair::generate().expect("trusted agent");
    let trusted_agent = trusted_kp.agent_id();
    let trusted_owner = UserKeypair::generate().expect("trusted owner");

    let store = ShareGrantStore::load(path.clone(), local_agent, None).await;
    let owners_needed = MAX_STRANGER_RECEIVED_GRANTS / MAX_RECEIVED_GRANTS_PER_OWNER;
    for owner_idx in 0..owners_needed {
        let stranger_owner = UserKeypair::generate().expect("stranger owner");
        for slot in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
            let mut id = [0u8; 32];
            id[0] = owner_idx as u8 + 10;
            id[1] = slot as u8 + 1;
            let g = ShareGrant::sign(
                &stranger_owner,
                id,
                Grantee::Agent(local_agent),
                vec![trusted_agent],
                vec![ShareCap::Dm],
                now - 5,
                now + 3_600,
            )
            .expect("sign");
            store
                .accept_reporting_with_class(g, now, true)
                .await
                .expect("accept spoofed-agents stranger grant within cap");
        }
    }

    let reloaded = ShareGrantStore::load(path, local_agent, None).await;
    let mut contacts = crate::contacts::ContactStore::new(dir.path().join("contacts.json"));
    contacts.set_trust(&trusted_agent, crate::contacts::TrustLevel::Trusted);
    let trusted_cert =
        crate::identity::AgentCertificate::issue(&trusted_owner, &trusted_kp).expect("cert");
    let mut discovery_cache = std::collections::HashMap::new();
    discovery_cache.insert(
        trusted_agent,
        discovered_with_cert(&trusted_kp, trusted_cert, now),
    );
    let revocations = crate::revocation::RevocationSet::new();
    reloaded.reclassify_stranger_received(&contacts, &discovery_cache, &revocations, now);

    let extra_stranger_owner = UserKeypair::generate().expect("extra stranger");
    let extra_stranger_grant = ShareGrant::sign(
        &extra_stranger_owner,
        [0xF9; 32],
        Grantee::Agent(local_agent),
        vec![trusted_agent],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("sign");
    assert!(
        reloaded
            .accept_reporting_with_class(extra_stranger_grant, now, true)
            .await
            .is_err(),
        "stranger grants naming a Trusted contact's AgentId must stay inside the 256 cap after restart"
    );

    let mut revoked_set = crate::revocation::RevocationSet::new();
    let rev_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(trusted_agent),
        trusted_kp.public_key(),
        trusted_kp.secret_key(),
        now,
        None,
    )
    .expect("sign revocation");
    revoked_set
        .verify_and_insert(rev_rec, None)
        .expect("insert revocation");
    let trusted_grant = ShareGrant::sign(
        &trusted_owner,
        [0xFA; 32],
        Grantee::Agent(local_agent),
        vec![trusted_agent],
        vec![ShareCap::Dm],
        now - 5,
        now + 3_600,
    )
    .expect("sign");
    reloaded
        .accept_reporting_with_class(trusted_grant, now, false)
        .await
        .expect("trusted grant stored");
    reloaded.reclassify_stranger_received(&contacts, &discovery_cache, &revoked_set, now);
    assert!(
        reloaded
            .read_state()
            .stranger_received_ids
            .contains(&[0xFA; 32]),
        "revoked Trusted contact certificate must not exempt grant from stranger class"
    );
}

#[tokio::test]
async fn resolve_own_grant_agents_selects_certified_daemons_and_reports_skipped() {
    let dir = tempfile::tempdir().expect("tempdir");
    let user = UserKeypair::from_seed(&[0x44; 32]).expect("user key");
    let user_id = user.user_id();
    let agent = crate::Agent::builder()
        .with_identity_dir(dir.path().join("identity"))
        .with_machine_key(dir.path().join("machine.key"))
        .with_agent_key_path(dir.path().join("agent.key"))
        .with_agent_cert_path(dir.path().join("agent.cert"))
        .with_user_key(user)
        .with_contact_store_path(dir.path().join("contacts.json"))
        .build()
        .await
        .expect("build agent");

    let owner = UserKeypair::from_seed(&[0x44; 32]).expect("owner key");
    let now = unix_now_secs();
    let cached_kp = AgentKeypair::generate().expect("cached kp");
    let offline_kp = AgentKeypair::generate().expect("offline kp");
    let rider_kp = AgentKeypair::generate().expect("rider kp");
    let revoked_kp = AgentKeypair::generate().expect("revoked kp");

    let cached_cert = crate::identity::AgentCertificate::issue(&owner, &cached_kp).expect("cert");
    let offline_cert = crate::identity::AgentCertificate::issue(&owner, &offline_kp).expect("cert");
    let rider_cert = crate::identity::AgentCertificate::issue(&owner, &rider_kp).expect("cert");
    let revoked_cert = crate::identity::AgentCertificate::issue(&owner, &revoked_kp).expect("cert");

    agent
        .insert_discovered_agent_for_testing(discovered_with_cert(&cached_kp, cached_cert, now))
        .await;
    agent
        .insert_discovered_agent_for_testing(discovered_with_cert(&revoked_kp, revoked_cert, now))
        .await;

    let jp = agent.cert_journal_path().expect("journal path");
    for (cert, mode) in [
        (&offline_cert, crate::profile::CertMode::Acp),
        (&rider_cert, crate::profile::CertMode::Rider),
    ] {
        let rec = crate::profile::IssuedCertRecord::from_cert_with_mode(
            &user_id,
            cert,
            mode,
            Some("test".to_string()),
        )
        .expect("record");
        crate::profile::IssuedCertRecord::append(jp, &rec)
            .await
            .expect("append journal");
    }

    let rev_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(revoked_kp.agent_id()),
        revoked_kp.public_key(),
        revoked_kp.secret_key(),
        now,
        None,
    )
    .expect("sign revocation");
    agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev_rec, None)
        .expect("insert revocation");

    let resolved = agent.resolve_own_grant_agents().await.expect("resolve");
    let mut expected_agents = vec![agent.agent_id(), cached_kp.agent_id()];
    expected_agents.sort_by_key(|a| a.0);
    assert_eq!(resolved.agents, expected_agents);

    let skipped_map: BTreeMap<String, String> = resolved
        .skipped
        .into_iter()
        .map(|s| (s.agent_id, s.reason))
        .collect();
    assert_eq!(
        skipped_map.get(&hex::encode(offline_kp.agent_id().as_bytes())),
        Some(&"certificate_not_in_cache".to_string())
    );
    assert_eq!(
        skipped_map.get(&hex::encode(rider_kp.agent_id().as_bytes())),
        Some(&"rider_excluded".to_string())
    );
    assert_eq!(
        skipped_map.get(&hex::encode(revoked_kp.agent_id().as_bytes())),
        Some(&"revoked".to_string())
    );
}

#[tokio::test]
async fn received_dm_candidates_filters_by_target_survives_reload_and_fails_busy_under_contention()
{
    let dir = tempfile::tempdir().expect("tempdir");
    let store_path = dir.path().join("share-grants.bin");
    let local_agent = agent(1);
    let local_owner = UserKeypair::generate().expect("local owner");
    let grantor = UserKeypair::generate().expect("grantor");
    let target_daemon = agent(2);
    let other_daemon = agent(3);
    let now = unix_now_secs();
    let store = Arc::new(
        ShareGrantStore::load(store_path.clone(), local_agent, Some(local_owner.user_id())).await,
    );

    let grant = ShareGrant::sign(
        &grantor,
        [0xE1; 32],
        Grantee::User(local_owner.user_id()),
        vec![target_daemon],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign dm grant");
    let exec_grant = ShareGrant::sign(
        &grantor,
        [0xE2; 32],
        Grantee::User(local_owner.user_id()),
        vec![target_daemon],
        vec![ShareCap::Exec],
        now - 10,
        now + 3_600,
    )
    .expect("sign exec grant");

    let (mut dm_typed, dm_rx) = typed(grant.to_dm_payload().expect("encode dm grant"));
    dm_typed.sender = target_daemon;
    dm_typed.trust_decision = Some(crate::trust::TrustDecision::AcceptWithFlag);
    dm_typed.received_at_unix_ms = now.saturating_mul(1_000);
    dm_typed.request_id = [1; 16];
    let res = handle_share_grant_dm_checked(Some(&store), None, dm_typed).await;
    assert_eq!(res, Ok(DmTypedPayloadCompletion::Inserted));
    assert_eq!(
        dm_rx.await.expect("completion"),
        Ok(DmTypedPayloadCompletion::Inserted)
    );

    let (mut exec_typed, exec_rx) = typed(exec_grant.to_dm_payload().expect("encode exec grant"));
    exec_typed.sender = target_daemon;
    exec_typed.trust_decision = Some(crate::trust::TrustDecision::AcceptWithFlag);
    exec_typed.received_at_unix_ms = now.saturating_mul(1_000);
    exec_typed.request_id = [2; 16];
    let res = handle_share_grant_dm_checked(Some(&store), None, exec_typed).await;
    assert_eq!(res, Ok(DmTypedPayloadCompletion::Inserted));
    assert_eq!(
        exec_rx.await.expect("completion"),
        Ok(DmTypedPayloadCompletion::Inserted)
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    assert_eq!(
        store
            .received_dm_candidates_before(target_daemon, now, deadline)
            .await
            .expect("snapshot succeeds"),
        vec![grant.clone()],
        "wire-delivered received Dm grant must be returned regardless of stranger_received_ids; Exec-only grant excluded"
    );
    assert!(
        store
            .received_dm_candidates_before(other_daemon, now, deadline)
            .await
            .expect("snapshot succeeds")
            .is_empty(),
        "target filter must exclude grants that do not cover other_daemon"
    );

    let reloaded =
        ShareGrantStore::load(store_path, local_agent, Some(local_owner.user_id())).await;
    assert_eq!(
        reloaded
            .received_dm_candidates_before(target_daemon, now, deadline)
            .await
            .expect("reloaded snapshot succeeds"),
        vec![grant.clone()],
        "ShareGrantStore::load must preserve received Dm candidates across restart"
    );

    let entered = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&entered);
    let (release, release_rx) = std::sync::mpsc::channel();
    let store_for_thread = Arc::clone(&store);
    let writer = std::thread::spawn(move || {
        let held = store_for_thread.hold_state_for_testing();
        signal.notify_one();
        let _ = release_rx.recv_timeout(std::time::Duration::from_secs(10));
        drop(held);
    });
    entered.notified().await;

    let contended = store
        .received_dm_candidates_before(
            target_daemon,
            now,
            tokio::time::Instant::now() + std::time::Duration::from_millis(50),
        )
        .await;
    let _ = release.send(());
    writer.join().expect("join holder thread");
    assert!(
        contended.is_err(),
        "held store lock past deadline must return Err(())"
    );

    assert_eq!(
        store
            .received_dm_candidates_before(
                target_daemon,
                now,
                tokio::time::Instant::now() + std::time::Duration::from_secs(2)
            )
            .await
            .expect("snapshot succeeds after contention clears"),
        vec![grant]
    );
}

fn revoke_grant_in(
    revocations: &mut RevocationSet,
    owner: &UserKeypair,
    grant: &ShareGrant,
    now: u64,
) {
    let record = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::ShareGrant(crate::revocation::ShareGrantRevocation {
            grant_id: grant.grant_id,
            owner: owner.user_id(),
            grant_expiry: grant.expiry,
        }),
        owner.public_key(),
        owner.secret_key(),
        now,
        Some("xx312 g1 test".to_string()),
    )
    .expect("sign share-grant revocation");
    revocations
        .verify_and_insert_at(record, None, now)
        .expect("insert revocation");
}

#[tokio::test]
async fn xx312_g1_per_owner_cap_evicts_revoked_received_and_refuses_live_and_replay() {
    let local_agent = agent(1);
    let local_owner = UserKeypair::generate().expect("local owner");
    let foreign_owner = UserKeypair::generate().expect("foreign owner");
    let shared_agent = agent(2);
    let now = unix_now_secs();
    let store = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));
    let revocations = RwLock::new(RevocationSet::new());

    let mut held_grants = Vec::with_capacity(MAX_RECEIVED_GRANTS_PER_OWNER);
    for i in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let g = ShareGrant::sign(
            &foreign_owner,
            id,
            Grantee::Agent(local_agent),
            vec![shared_agent],
            vec![ShareCap::Dm],
            now - 10,
            now + 3_600,
        )
        .expect("sign");
        let (dm, _rx) = typed(g.to_dm_payload().expect("encode"));
        assert_eq!(
            handle_share_grant_dm_checked(Some(&store), Some(&revocations), dm).await,
            Ok(DmTypedPayloadCompletion::Inserted)
        );
        held_grants.push(g);
    }

    let grant_33 = ShareGrant::sign(
        &foreign_owner,
        [0xAA; 32],
        Grantee::Agent(local_agent),
        vec![shared_agent],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign 33rd");
    let (dm_33_live, _rx) = typed(grant_33.to_dm_payload().expect("encode 33rd"));
    assert!(
        handle_share_grant_dm_checked(Some(&store), Some(&revocations), dm_33_live)
            .await
            .is_err(),
        "33rd grant must be refused when all 32 per-owner slots are live"
    );

    let revoked_grant = held_grants[0].clone();
    revoke_grant_in(
        &mut *revocations.write().await,
        &foreign_owner,
        &revoked_grant,
        now,
    );

    let (dm_33_after_revoke, _rx) = typed(grant_33.to_dm_payload().expect("encode 33rd"));
    assert_eq!(
        handle_share_grant_dm_checked(Some(&store), Some(&revocations), dm_33_after_revoke).await,
        Ok(DmTypedPayloadCompletion::Inserted),
        "33rd grant must be accepted after revoking one of the 32 per-owner grants"
    );

    let received = store.grants(GrantRole::Received);
    assert_eq!(received.len(), MAX_RECEIVED_GRANTS_PER_OWNER);
    assert!(
        !received
            .iter()
            .any(|g| g.grant_id == revoked_grant.grant_id),
        "revoked grant must have been evicted"
    );
    assert!(
        received.iter().any(|g| g.grant_id == grant_33.grant_id),
        "33rd grant must be stored"
    );

    let (replay_dm, _rx) = typed(revoked_grant.to_dm_payload().expect("encode replay"));
    let replay = handle_share_grant_dm_checked(Some(&store), Some(&revocations), replay_dm).await;
    assert!(
        matches!(&replay, Err(msg) if msg.contains("revoked")),
        "replaying an evicted revoked grant must be refused: {replay:?}"
    );
    assert!(
        !store
            .grants(GrantRole::Received)
            .iter()
            .any(|g| g.grant_id == revoked_grant.grant_id),
        "replayed revoked grant must not be re-inserted"
    );
}

#[tokio::test]
async fn xx312_g1_stranger_cap_evicts_revoked_received() {
    let local_agent = agent(1);
    let local_owner = UserKeypair::generate().expect("local owner");
    let shared_agent = agent(2);
    let now = unix_now_secs();
    let store = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));
    let revocations = RwLock::new(RevocationSet::new());

    let owners_needed = MAX_STRANGER_RECEIVED_GRANTS / MAX_RECEIVED_GRANTS_PER_OWNER;
    let mut first_owner_and_grant: Option<(UserKeypair, ShareGrant)> = None;
    for owner_idx in 0..owners_needed {
        let owner = UserKeypair::generate().expect("stranger owner");
        let mut captured_first = None;
        for slot in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&(owner_idx as u32).to_be_bytes());
            id[4..8].copy_from_slice(&(slot as u32).to_be_bytes());
            let g = ShareGrant::sign(
                &owner,
                id,
                Grantee::Agent(local_agent),
                vec![shared_agent],
                vec![ShareCap::Dm],
                now - 10,
                now + 3_600,
            )
            .expect("sign");
            store
                .accept_reporting_with_revocations(g.clone(), now, true, Some(&revocations))
                .await
                .expect("accept within stranger cap");
            if owner_idx == 0 && slot == 0 {
                captured_first = Some(g);
            }
        }
        if let Some(g) = captured_first {
            first_owner_and_grant = Some((owner, g));
        }
    }

    let extra_stranger_owner = UserKeypair::generate().expect("extra stranger owner");
    let extra_grant = ShareGrant::sign(
        &extra_stranger_owner,
        [0xE9; 32],
        Grantee::Agent(local_agent),
        vec![shared_agent],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign extra stranger grant");

    assert!(
        store
            .accept_reporting_with_revocations(extra_grant.clone(), now, true, Some(&revocations))
            .await
            .is_err(),
        "stranger cap must refuse when all 256 stranger grants are live"
    );

    let (first_owner, first_grant) = first_owner_and_grant.expect("first owner and grant");
    revoke_grant_in(
        &mut *revocations.write().await,
        &first_owner,
        &first_grant,
        now,
    );

    assert_eq!(
        store
            .accept_reporting_with_revocations(extra_grant.clone(), now, true, Some(&revocations))
            .await
            .expect("stranger grant accepted after revoking one stranger grant"),
        DmTypedPayloadCompletion::Inserted
    );
    let state = store.read_state();
    assert_eq!(state.received.len(), MAX_STRANGER_RECEIVED_GRANTS);
    assert_eq!(
        state.stranger_received_ids.len(),
        MAX_STRANGER_RECEIVED_GRANTS
    );
    assert!(!state.received.contains_key(&first_grant.grant_id));
    assert!(!state.stranger_received_ids.contains(&first_grant.grant_id));
    assert!(state.received.contains_key(&extra_grant.grant_id));
    assert!(state.stranger_received_ids.contains(&extra_grant.grant_id));
}

#[tokio::test]
async fn xx312_g1_global_cap_evicts_revoked_received() {
    let local_agent = agent(1);
    let local_owner = UserKeypair::generate().expect("local owner");
    let shared_agent = agent(2);
    let now = unix_now_secs();
    let store = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));
    let revocations = RwLock::new(RevocationSet::new());

    let owners_needed = MAX_STORED_GRANTS / MAX_RECEIVED_GRANTS_PER_OWNER;
    let first_owner = UserKeypair::generate().expect("first trusted owner");
    let mut first_grant = None;
    for owner_idx in 0..owners_needed {
        let generated;
        let owner = if owner_idx == 0 {
            &first_owner
        } else {
            generated = UserKeypair::generate().expect("trusted owner");
            &generated
        };
        for slot in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&(owner_idx as u32).to_be_bytes());
            id[4..8].copy_from_slice(&(slot as u32).to_be_bytes());
            let g = ShareGrant::sign(
                owner,
                id,
                Grantee::Agent(local_agent),
                vec![shared_agent],
                vec![ShareCap::Dm],
                now - 10,
                now + 3_600,
            )
            .expect("sign");
            if owner_idx == 0 && slot == 0 {
                first_grant = Some(g.clone());
            }
            store
                .accept_reporting_with_revocations(g, now, false, Some(&revocations))
                .await
                .expect("accept within global cap");
        }
    }

    let extra_owner = UserKeypair::generate().expect("33rd owner");
    let extra_grant = ShareGrant::sign(
        &extra_owner,
        [0xF7; 32],
        Grantee::Agent(local_agent),
        vec![shared_agent],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign extra grant");

    assert!(
        store
            .accept_reporting_with_revocations(extra_grant.clone(), now, false, Some(&revocations))
            .await
            .is_err(),
        "global cap must refuse when all 1024 received grants are live"
    );

    let first_grant = first_grant.expect("first grant");
    revoke_grant_in(
        &mut *revocations.write().await,
        &first_owner,
        &first_grant,
        now,
    );

    assert_eq!(
        store
            .accept_reporting_with_revocations(extra_grant.clone(), now, false, Some(&revocations))
            .await
            .expect("1025th received grant accepted after revoking one grant"),
        DmTypedPayloadCompletion::Inserted
    );
    assert_eq!(store.grants(GrantRole::Received).len(), MAX_STORED_GRANTS);
    assert!(!store
        .grants(GrantRole::Received)
        .iter()
        .any(|g| g.grant_id == first_grant.grant_id));
    assert!(store
        .grants(GrantRole::Received)
        .iter()
        .any(|g| g.grant_id == extra_grant.grant_id));
}

#[tokio::test]
async fn xx312_g1_issued_grants_are_never_evicted_when_revoked() {
    let local_agent = agent(1);
    let local_owner = UserKeypair::generate().expect("local owner");
    let foreign_owner = UserKeypair::generate().expect("foreign owner");
    let now = unix_now_secs();
    let store = ShareGrantStore::in_memory(local_agent, Some(local_owner.user_id()));
    let revocations = RwLock::new(RevocationSet::new());

    let mut revoked_issued = None;
    for i in 0..MAX_STORED_GRANTS {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let g = ShareGrant::sign(
            &local_owner,
            id,
            Grantee::Agent(agent(7)),
            vec![local_agent],
            vec![ShareCap::Dm],
            now - 10,
            now + 3_600,
        )
        .expect("sign issued");
        if i == 0 {
            revoked_issued = Some(g.clone());
        }
        store
            .accept_reporting_with_revocations(g, now, false, Some(&revocations))
            .await
            .expect("accept issued within cap");
    }

    let revoked_issued = revoked_issued.expect("first issued grant");
    revoke_grant_in(
        &mut *revocations.write().await,
        &local_owner,
        &revoked_issued,
        now,
    );

    let overflow_issued = ShareGrant::sign(
        &local_owner,
        [0xFE; 32],
        Grantee::Agent(agent(7)),
        vec![local_agent],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign overflow issued");
    assert!(
        store
            .accept_reporting_with_revocations(overflow_issued, now, false, Some(&revocations))
            .await
            .is_err(),
        "issued store must not evict revoked issued grants at cap"
    );
    assert_eq!(
        store.issued(&revoked_issued.grant_id),
        Some(revoked_issued.clone()),
        "revoked issued grant must remain held so retries keep its expiry"
    );

    // Received-side cap eviction must also leave issued grants untouched.
    let mut first_received = None;
    for i in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
        let mut id = [0x99; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let g = ShareGrant::sign(
            &foreign_owner,
            id,
            Grantee::Agent(local_agent),
            vec![agent(2)],
            vec![ShareCap::Dm],
            now - 10,
            now + 3_600,
        )
        .expect("sign received");
        if i == 0 {
            first_received = Some(g.clone());
        }
        store
            .accept_reporting_with_revocations(g, now, false, Some(&revocations))
            .await
            .expect("accept received");
    }
    let first_received = first_received.expect("first received");
    revoke_grant_in(
        &mut *revocations.write().await,
        &foreign_owner,
        &first_received,
        now,
    );
    let grant_33 = ShareGrant::sign(
        &foreign_owner,
        [0xDD; 32],
        Grantee::Agent(local_agent),
        vec![agent(2)],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign 33rd received");
    store
        .accept_reporting_with_revocations(grant_33, now, false, Some(&revocations))
        .await
        .expect("33rd received accepted");
    assert_eq!(store.grants(GrantRole::Issued).len(), MAX_STORED_GRANTS);
    assert_eq!(
        store.issued(&revoked_issued.grant_id),
        Some(revoked_issued),
        "issued grants must remain intact across received eviction"
    );
}

#[tokio::test]
#[cfg(unix)]
async fn xx312_g1_persist_failure_after_eviction_restores_evicted_rows() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join(SHARE_GRANT_STORE_FILE);
    let local_agent = agent(1);
    let local_owner = UserKeypair::generate().expect("local owner");
    let foreign_owner = UserKeypair::generate().expect("foreign owner");
    let shared_agent = agent(2);
    let now = unix_now_secs();
    let store = ShareGrantStore::load(path.clone(), local_agent, Some(local_owner.user_id())).await;
    let revocations = RwLock::new(RevocationSet::new());

    let mut revoked_grant = None;
    for i in 0..MAX_RECEIVED_GRANTS_PER_OWNER {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        let g = ShareGrant::sign(
            &foreign_owner,
            id,
            Grantee::Agent(local_agent),
            vec![shared_agent],
            vec![ShareCap::Dm],
            now - 10,
            now + 3_600,
        )
        .expect("sign");
        if i == 0 {
            revoked_grant = Some(g.clone());
        }
        store
            .accept_reporting_with_revocations(g, now, true, Some(&revocations))
            .await
            .expect("seed received grant");
    }

    let revoked_grant = revoked_grant.expect("revoked grant");
    revoke_grant_in(
        &mut *revocations.write().await,
        &foreign_owner,
        &revoked_grant,
        now,
    );

    let grant_33 = ShareGrant::sign(
        &foreign_owner,
        [0xCC; 32],
        Grantee::Agent(local_agent),
        vec![shared_agent],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign 33rd");

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).expect("chmod");
    let failed = store
        .accept_reporting_with_revocations(grant_33.clone(), now, true, Some(&revocations))
        .await;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("restore");

    assert!(
        matches!(failed, Err(refusal) if matches!(refusal.error, ShareGrantError::Store(_))),
        "pre-rename persist failure must return Store error"
    );
    assert!(store.poisoned_reason().is_none());

    {
        let state = store.read_state();
        assert_eq!(state.received.len(), MAX_RECEIVED_GRANTS_PER_OWNER);
        assert!(
            state.received.contains_key(&revoked_grant.grant_id),
            "evicted revoked grant must be restored on pre-rename persist failure"
        );
        assert!(
            state
                .stranger_received_ids
                .contains(&revoked_grant.grant_id),
            "stranger classification of restored grant must be preserved"
        );
        assert!(
            !state
                .evicted_revoked_received
                .contains(&(revoked_grant.grant_id, foreign_owner.user_id())),
            "pre-rename rollback must clear remembered eviction entry"
        );
        assert!(!state.received.contains_key(&grant_33.grant_id));
    }

    let reloaded =
        ShareGrantStore::load(path.clone(), local_agent, Some(local_owner.user_id())).await;
    assert_eq!(
        reloaded.grants(GrantRole::Received),
        store.grants(GrantRole::Received),
        "in-memory state must match disk after failed write rollback"
    );

    assert_eq!(
        store
            .accept_reporting_with_revocations(grant_33.clone(), now, true, Some(&revocations))
            .await
            .expect("retry succeeds once directory is writable"),
        DmTypedPayloadCompletion::Inserted
    );
    assert!(
        store.matches_received_for_revocation(&revoked_grant.grant_id, &foreign_owner.user_id()),
        "successful eviction must remain observable once for grant.revoked"
    );
    assert!(
        !store.matches_received_for_revocation(&revoked_grant.grant_id, &foreign_owner.user_id()),
        "remembered eviction entry must be consumed after matching once"
    );
    let reloaded_after =
        ShareGrantStore::load(path, local_agent, Some(local_owner.user_id())).await;
    assert!(!reloaded_after
        .grants(GrantRole::Received)
        .iter()
        .any(|g| g.grant_id == revoked_grant.grant_id));
    assert!(reloaded_after
        .grants(GrantRole::Received)
        .iter()
        .any(|g| g.grant_id == grant_33.grant_id));
}

#[test]
fn xx312_g1_evicted_revoked_received_tracking_is_bounded_and_single_use() {
    let store = ShareGrantStore::in_memory(agent(1), None);
    let owner = UserId([0x42; 32]);
    let total = MAX_EVICTED_REVOKED_RECEIVED + 16;
    {
        let mut state = store.write_state();
        for i in 0..total {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            state.record_evicted_revoked_received((id, owner));
        }
        assert_eq!(
            state.evicted_revoked_received.len(),
            MAX_EVICTED_REVOKED_RECEIVED
        );
        assert_eq!(
            state.evicted_revoked_received_order.len(),
            MAX_EVICTED_REVOKED_RECEIVED
        );
    }

    let mut oldest_id = [0u8; 32];
    oldest_id[..8].copy_from_slice(&0u64.to_be_bytes());
    assert!(
        !store.matches_received_for_revocation(&oldest_id, &owner),
        "oldest entries beyond cap must be FIFO-evicted"
    );

    let mut newest_id = [0u8; 32];
    newest_id[..8].copy_from_slice(&((total - 1) as u64).to_be_bytes());
    assert!(
        store.matches_received_for_revocation(&newest_id, &owner),
        "recent evicted revoked grant must match once"
    );
    assert!(
        !store.matches_received_for_revocation(&newest_id, &owner),
        "second lookup after consumption must return false"
    );
}

#[tokio::test]
async fn xx312_g1_restore_received_rows_tracks_concurrent_reclassify() {
    let local_agent = agent(1);
    let foreign_owner = UserKeypair::generate().expect("foreign owner");
    let foreign_agent_kp = crate::identity::AgentKeypair::generate().expect("foreign agent");
    let now = unix_now_secs();
    let store = ShareGrantStore::in_memory(local_agent, None);

    let grant = ShareGrant::sign(
        &foreign_owner,
        [0x55; 32],
        Grantee::Agent(local_agent),
        vec![foreign_agent_kp.agent_id()],
        vec![ShareCap::Dm],
        now - 10,
        now + 3_600,
    )
    .expect("sign");
    store
        .accept_reporting_with_class(grant.clone(), now, true)
        .await
        .expect("insert as stranger");

    // Simulate eviction before `persist().await` suspends.
    let (evicted, gen_before) = {
        let mut state = store.write_state();
        let gen_before = state.reclassify_gen;
        let mut evicted = Vec::new();
        evict_received_rows(&mut state, vec![grant.grant_id], None, &mut evicted);
        (evicted, gen_before)
    };
    assert_eq!(evicted.len(), 1);
    assert!(evicted[0].was_stranger);

    // While `persist().await` is suspended, `reclassify_stranger_received` promotes the owner.
    let dir = tempfile::tempdir().expect("tempdir");
    let mut contacts = crate::contacts::ContactStore::new(dir.path().join("contacts.json"));
    contacts.set_trust(
        &foreign_agent_kp.agent_id(),
        crate::contacts::TrustLevel::Trusted,
    );
    let cert =
        crate::identity::AgentCertificate::issue(&foreign_owner, &foreign_agent_kp).expect("cert");
    let mut discovery_cache = std::collections::HashMap::new();
    discovery_cache.insert(
        foreign_agent_kp.agent_id(),
        discovered_with_cert(&foreign_agent_kp, cert, now),
    );
    let revocations = RevocationSet::new();
    store.reclassify_stranger_received(&contacts, &discovery_cache, &revocations, now);

    // Now `persist().await` fails before rename and restores evicted rows.
    {
        let mut state = store.write_state();
        restore_received_rows(&mut state, evicted, gen_before);
        assert!(state.received.contains_key(&grant.grant_id));
        assert!(
            !state.stranger_received_ids.contains(&grant.grant_id),
            "restored grant must reflect concurrent reclassification to trusted owner"
        );
    }

    // Reverse case: trusted -> untrusted during a failing persist.
    let (evicted_trusted, gen_before_demote) = {
        let mut state = store.write_state();
        let gen_before = state.reclassify_gen;
        let mut evicted = Vec::new();
        evict_received_rows(&mut state, vec![grant.grant_id], None, &mut evicted);
        (evicted, gen_before)
    };
    assert!(!evicted_trusted[0].was_stranger);

    let empty_contacts = crate::contacts::ContactStore::new(dir.path().join("contacts2.json"));
    store.reclassify_stranger_received(&empty_contacts, &discovery_cache, &revocations, now);
    {
        let mut state = store.write_state();
        restore_received_rows(&mut state, evicted_trusted, gen_before_demote);
        assert!(state.received.contains_key(&grant.grant_id));
        assert!(
            state.stranger_received_ids.contains(&grant.grant_id),
            "restored grant must reflect concurrent reclassification back to stranger"
        );
    }
}
