#![cfg(test)]
//! #1107 Fix 4: the `DeviceEnrollment` kind (0x05), its record version
//! rule, SyncV1 protocol 3 with negotiation down to protocol 2 (PR 1), and
//! minting and applying the records (PR 2).

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::tests::{clock, cross_enroll_for_tests, machine, names_value, owner_kp};
use super::*;

const OWNER_SEED: u8 = 7;

fn enrolled(machine_id: MachineId, at_ms: u64) -> DeviceEnrollmentState {
    let owner = owner_kp(OWNER_SEED);
    DeviceEnrollmentState::Enrolled {
        enrollment: OwnerEnrollment::sign(machine_id, &owner, at_ms, None).expect("sign"),
    }
}

fn removed(at_ms: u64) -> DeviceEnrollmentState {
    DeviceEnrollmentState::Removed {
        deleted_at_ms: at_ms,
    }
}

fn version(state: &DeviceEnrollmentState) -> u64 {
    device_enrollment_version(state).expect("version fits")
}

/// A signed `DeviceEnrollment` record for `machine_id` at its rule version.
fn device_record(machine_id: MachineId, state: DeviceEnrollmentState) -> VersionedRecord {
    let owner = owner_kp(OWNER_SEED);
    let clock = RecordClock {
        version: version(&state),
        signed_at_ms: 1,
        writer_machine: machine(1).0,
    };
    VersionedRecord::sign(
        SyncKind::DeviceEnrollment,
        &hex::encode(machine_id.0),
        &SyncValue::DeviceEnrollment { state },
        clock,
        &owner,
    )
    .expect("sign")
}

fn names_record(key: &str) -> VersionedRecord {
    VersionedRecord::sign(
        SyncKind::MachineNames,
        key,
        &names_value("n"),
        clock(1, 1, 1),
        &owner_kp(OWNER_SEED),
    )
    .expect("sign")
}

#[test]
fn record_version_is_twice_the_time_plus_one_for_a_removal() {
    let m = machine(9);
    assert_eq!(version(&enrolled(m, 1_000)), 2_000);
    assert_eq!(version(&removed(1_000)), 2_001);
    assert_eq!(version(&enrolled(m, 0)), 0);
    assert_eq!(version(&removed(0)), 1);
}

#[test]
fn removal_wins_at_the_same_millisecond_and_a_re_enrollment_needs_a_newer_time() {
    let m = machine(9);
    // Same millisecond: the removal outranks the enrollment.
    assert!(version(&removed(5_000)) > version(&enrolled(m, 5_000)));
    // A re-enrollment at the removal's millisecond does not undo it.
    assert!(version(&enrolled(m, 5_000)) < version(&removed(5_000)));
    // A re-enrollment one millisecond later does.
    assert!(version(&enrolled(m, 5_001)) > version(&removed(5_000)));
    // A later removal outranks an earlier enrollment, and the reverse.
    assert!(version(&removed(5_001)) > version(&enrolled(m, 5_000)));
    assert!(version(&enrolled(m, 5_002)) > version(&removed(5_001)));
    // The same state minted twice gives the same version.
    assert_eq!(version(&removed(7)), version(&removed(7)));
}

#[test]
fn record_version_refuses_a_time_whose_double_does_not_fit() {
    let max_fit = u64::MAX / 2;
    assert_eq!(device_enrollment_version(&removed(max_fit)), Some(u64::MAX));
    assert_eq!(
        device_enrollment_version(&removed(max_fit + 1)),
        None,
        "2·t overflows"
    );
    assert_eq!(device_enrollment_version(&removed(u64::MAX)), None);
}

#[test]
fn new_kind_and_value_go_last_so_the_old_encodings_do_not_change() {
    let tag = |kind: SyncKind| bincode::serialize(&kind).expect("encode");
    assert_eq!(tag(SyncKind::OwnerProfile), 0u32.to_le_bytes());
    assert_eq!(tag(SyncKind::MachineNames), 1u32.to_le_bytes());
    assert_eq!(tag(SyncKind::HomePointer), 2u32.to_le_bytes());
    assert_eq!(tag(SyncKind::IssuanceJournal), 3u32.to_le_bytes());
    assert_eq!(tag(SyncKind::DeviceEnrollment), 4u32.to_le_bytes());
    assert_eq!(SyncKind::DeviceEnrollment.as_u8(), 0x05);
    assert_eq!(SyncKind::from_u8(0x05), Some(SyncKind::DeviceEnrollment));

    let variant = |value: &SyncValue| bincode::serialize(value).expect("encode")[..4].to_vec();
    assert_eq!(
        variant(&SyncValue::OwnerProfile { human_name: None }),
        0u32.to_le_bytes()
    );
    assert_eq!(variant(&names_value("n")), 1u32.to_le_bytes());
    assert_eq!(
        variant(&SyncValue::HomePointer {
            group_id: String::new(),
            policy: GroupPolicy::default(),
            roster: vec![],
            primary_agent: String::new(),
            provisioned_at_ms: 0,
        }),
        2u32.to_le_bytes()
    );
    assert_eq!(
        variant(&SyncValue::IssuanceJournal {
            agent_id: String::new(),
            cert_digest: String::new(),
            issued_at: 0,
            not_after: None,
        }),
        3u32.to_le_bytes()
    );
    assert_eq!(
        variant(&SyncValue::DeviceEnrollment { state: removed(1) }),
        4u32.to_le_bytes()
    );
    // The old bytes of a MachineNames value are exactly the protocol-2 bytes.
    assert_eq!(
        bincode::serialize(&names_value("n")).expect("encode"),
        [
            1u32.to_le_bytes().as_slice(),
            &[1],
            &1u64.to_le_bytes(),
            b"n",
            &[0]
        ]
        .concat()
    );
}

#[test]
fn protocol_negotiation_runs_at_the_lower_version_and_accepts_only_2_to_6() {
    assert_eq!(SYNC_PROTOCOL_VERSION, 6);
    assert_eq!(negotiated_protocol(5, 5), Some(5));
    assert_eq!(negotiated_protocol(5, 4), Some(4));
    assert_eq!(negotiated_protocol(4, 4), Some(4));
    assert_eq!(negotiated_protocol(4, 3), Some(3));
    assert_eq!(negotiated_protocol(4, 2), Some(2));
    assert_eq!(negotiated_protocol(3, 3), Some(3));
    assert_eq!(negotiated_protocol(3, 2), Some(2));
    assert_eq!(negotiated_protocol(2, 3), Some(2));
    assert_eq!(negotiated_protocol(2, 2), Some(2));
    assert_eq!(negotiated_protocol(5, 1), None);
    assert_eq!(negotiated_protocol(5, 6), Some(5));
    assert_eq!(negotiated_protocol(6, 5), Some(5));
    assert_eq!(negotiated_protocol(6, 6), Some(6));
    assert_eq!(negotiated_protocol(6, 7), None);
    assert!(SyncKind::UserTrust.carried_at(6));
    assert!(!SyncKind::UserTrust.carried_at(5));
    assert!(SyncKind::DeviceEnrollment.carried_at(3));
    assert!(!SyncKind::DeviceEnrollment.carried_at(2));
    assert!(SyncKind::IssuanceMode.carried_at(4));
    assert!(!SyncKind::IssuanceMode.carried_at(3));
    assert!(SyncKind::HarnessDirectory.carried_at(5));
    assert!(!SyncKind::HarnessDirectory.carried_at(4));
    for kind in SyncKind::ALL {
        if !matches!(
            kind,
            SyncKind::DeviceEnrollment
                | SyncKind::IssuanceMode
                | SyncKind::HarnessDirectory
                | SyncKind::UserTrust
        ) {
            assert!(kind.carried_at(2), "{kind:?} stays in protocol 2");
        }
    }
}

#[test]
fn a_device_record_must_follow_the_version_rule_and_name_its_key() {
    // Hex digits with letters, so the uppercase key differs.
    let m = MachineId([0xab; 32]);
    device_record(m, enrolled(m, 1_000))
        .verify()
        .expect("well-formed enrollment verifies");
    device_record(m, removed(1_000))
        .verify()
        .expect("well-formed removal verifies");

    let owner = owner_kp(OWNER_SEED);
    let sign = |key: &str, state: DeviceEnrollmentState, version: u64| {
        VersionedRecord::sign(
            SyncKind::DeviceEnrollment,
            key,
            &SyncValue::DeviceEnrollment { state },
            clock(version, 1, 1),
            &owner,
        )
        .expect("sign")
    };
    let key = hex::encode(m.0);
    // Version not from the timestamps (an enrollment claiming a removal's
    // rank).
    assert!(matches!(
        sign(&key, enrolled(m, 1_000), 2_001).verify(),
        Err(SyncError::MalformedFrame(_))
    ));
    // Enrollment of another machine under this key.
    assert!(matches!(
        sign(&key, enrolled(machine(8), 1_000), 2_000).verify(),
        Err(SyncError::MalformedFrame(_))
    ));
    // Key that is not a lowercase machine id hex.
    assert!(matches!(
        sign(&key.to_uppercase(), removed(1), 3).verify(),
        Err(SyncError::MalformedFrame(_))
    ));
    assert!(matches!(
        sign("home", removed(1), 3).verify(),
        Err(SyncError::MalformedFrame(_))
    ));
}

/// Two stores under one owner, cross-enrolled as machines 1 and 2.
async fn pair() -> (tempfile::TempDir, Arc<OwnerSyncStore>, Arc<OwnerSyncStore>) {
    let dir = tempfile::tempdir().expect("tmpdir");
    let a = Arc::new(
        OwnerSyncStore::load(&dir.path().join("a"))
            .await
            .expect("a"),
    );
    let b = Arc::new(
        OwnerSyncStore::load(&dir.path().join("b"))
            .await
            .expect("b"),
    );
    cross_enroll_for_tests(&a, &b, &owner_kp(OWNER_SEED)).await;
    (dir, a, b)
}

/// Run one session between `a` (machine 1) and `b` (machine 2).
async fn session(
    a: &Arc<OwnerSyncStore>,
    b: &Arc<OwnerSyncStore>,
) -> (
    Result<SessionSummary, SyncError>,
    Result<SessionSummary, SyncError>,
) {
    let (client, server) = tokio::io::duplex(256 * 1024);
    let (mut a_recv, mut a_send) = tokio::io::split(server);
    let (mut b_recv, mut b_send) = tokio::io::split(client);
    let budget = Duration::from_secs(10);
    let (a_owner, b_owner) = (owner_kp(OWNER_SEED), owner_kp(OWNER_SEED));
    let (m1, m2) = (machine(1), machine(2));
    let a_side = run_sync_session_with_timeout(
        budget,
        &mut a_send,
        &mut a_recv,
        a,
        &a_owner,
        &m1,
        &m2,
        |_| {},
    );
    let b_side = run_sync_session_with_timeout(
        budget,
        &mut b_send,
        &mut b_recv,
        b,
        &b_owner,
        &m2,
        &m1,
        |_| {},
    );
    tokio::join!(a_side, b_side)
}

fn device_keys(records: &[VersionedRecord]) -> usize {
    records
        .iter()
        .filter(|r| r.kind == SyncKind::DeviceEnrollment)
        .count()
}

#[tokio::test]
async fn protocol_3_peers_sync_a_device_enrollment_record() {
    let (_dir, a, b) = pair().await;
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    a.commit_batch(vec![device_record(m, enrolled(m, 1_000))], &owner_id)
        .await
        .expect("store record");

    let (ra, rb) = session(&a, &b).await;
    ra.expect("a completes");
    let rb = rb.expect("b completes");
    assert_eq!(rb.accepted, 1);
    let key = hex::encode(m.0);
    let held = b.stored_value(SyncKind::DeviceEnrollment, &key).await;
    assert!(held.is_some(), "b holds the record");
    assert_eq!(
        held,
        a.stored_value(SyncKind::DeviceEnrollment, &key).await,
        "b holds a's record unchanged"
    );
}

/// A node that speaks only protocol 2 refuses a `Hello` of version 3. The
/// protocol-3 side remembers the version 2 it received, so the next session
/// opens at 2 and completes. Only the four older kinds cross; the device
/// record stays on the protocol-3 side.
#[tokio::test]
async fn a_protocol_2_peer_still_completes_a_session() {
    let (_dir, a, b) = pair().await;
    b.speak_only_protocol_for_testing(2);
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    a.commit_batch(
        vec![
            device_record(m, enrolled(m, 1_000)),
            names_record(&hex::encode(machine(1).0)),
        ],
        &owner_id,
    )
    .await
    .expect("a records");
    b.commit_batch(vec![names_record(&hex::encode(machine(2).0))], &owner_id)
        .await
        .expect("b records");

    // First meeting: a opens at 3; the protocol-2 node refuses it.
    let (ra, rb) = session(&a, &b).await;
    assert!(
        matches!(
            rb,
            Err(SyncError::ProtocolVersion {
                local: 2,
                remote: SYNC_PROTOCOL_VERSION
            })
        ),
        "{rb:?}"
    );
    assert!(ra.is_err(), "the session fails on the first meeting");

    // Next session: a opens at 2 and the session completes both ways.
    let (ra, rb) = session(&a, &b).await;
    let ra = ra.expect("a completes at protocol 2");
    let rb = rb.expect("the protocol-2 peer completes");
    assert_eq!(ra.shipped, 1, "a ships only the names record");
    assert_eq!(rb.accepted, 1);
    assert_eq!(ra.accepted, 1, "a takes b's names record");
    let b_records = b.records_snapshot().await;
    assert_eq!(
        device_keys(&b_records),
        0,
        "kind 0x05 is never sent to a v2 peer"
    );
    assert_eq!(b_records.len(), 2);
    assert_eq!(device_keys(&a.records_snapshot().await), 1);
}

/// After the peer moves to protocol 3, the remembered version 2 lasts one
/// more session: that session runs at 2 and completes, so both sides
/// remember 3, and the next session runs at 3 and carries the device
/// record.
#[tokio::test]
async fn a_peer_that_moves_to_protocol_3_is_met_at_3_from_the_next_session() {
    let (dir, a, b) = pair().await;
    b.speak_only_protocol_for_testing(2);
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    a.commit_batch(vec![device_record(m, enrolled(m, 1_000))], &owner_id)
        .await
        .expect("a record");
    let _ = session(&a, &b).await; // a learns: b speaks 2

    // b "upgrades": a fresh protocol-3 store on the same files.
    drop(b);
    let b = Arc::new(
        OwnerSyncStore::load(&dir.path().join("b"))
            .await
            .expect("reload b"),
    );
    let (ra, rb) = session(&a, &b).await;
    rb.expect("b completes at 2");
    ra.expect("a completes at 2");
    assert_eq!(device_keys(&b.records_snapshot().await), 0);

    let (ra, rb) = session(&a, &b).await;
    ra.expect("a completes at 3");
    assert_eq!(rb.expect("b completes at 3").accepted, 1);
    assert_eq!(device_keys(&b.records_snapshot().await), 1);
}

/// A peer that opens at protocol 2 and then sends a kind 0x05 version entry
/// is refused: a protocol-2 session never carries the new kind.
#[tokio::test]
async fn a_protocol_2_session_refuses_a_device_enrollment_entry() {
    let (_dir, a, _b) = pair().await;
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (mut a_recv, mut a_send) = tokio::io::split(server);
    let (mut p_recv, mut p_send) = tokio::io::split(client);
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id().0;

    let peer = tokio::spawn(async move {
        let signer = owner_kp(OWNER_SEED);
        write_frame(
            &mut p_send,
            &SyncFrame::Hello {
                protocol_version: 2,
                machine_id: machine(2).0,
                owner_user_id: owner_id,
                nonce: fresh_nonce(),
            },
        )
        .await?;
        let a_nonce = match read_frame(&mut p_recv).await? {
            SyncFrame::Hello { nonce, .. } => nonce,
            other => return Err(SyncError::MalformedFrame(format!("{other:?}"))),
        };
        let msg = proof_message(&a_nonce, &machine(2).0, &machine(1).0, &owner_id);
        let sig = sign_with_ml_dsa(signer.secret_key(), &msg)
            .map_err(|e| SyncError::ChallengeFailed(format!("{e:?}")))?;
        write_frame(
            &mut p_send,
            &SyncFrame::Proof {
                signature: sig.as_bytes().to_vec(),
            },
        )
        .await?;
        let _ = read_frame(&mut p_recv).await?; // a's proof
        write_frame(
            &mut p_send,
            &SyncFrame::VersionVector {
                kinds: vec![KindVersions {
                    kind: SyncKind::DeviceEnrollment,
                    entries: vec![(hex::encode(machine(9).0), clock(2, 1, 2), [0; 32])],
                }],
            },
        )
        .await?;
        // Keep the pipe open while a refuses.
        while read_frame(&mut p_recv).await.is_ok() {}
        Ok::<(), SyncError>(())
    });

    let err = run_sync_session_with_timeout(
        Duration::from_secs(10),
        &mut a_send,
        &mut a_recv,
        &a,
        &owner,
        &machine(1),
        &machine(2),
        |_| {},
    )
    .await
    .expect_err("kind 0x05 in a protocol-2 session must be refused");
    assert!(matches!(err, SyncError::MalformedFrame(_)), "{err:?}");
    drop((a_send, a_recv));
    let _ = peer.await;
}

/// The record shape of a binary built before kind 0x05: the same
/// fields, with kind and value enums that end at `IssuanceJournal`.
#[derive(serde::Deserialize)]
#[allow(dead_code)]
pub(super) enum OldKind {
    OwnerProfile,
    MachineNames,
    HomePointer,
    IssuanceJournal,
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
pub(super) enum OldValue {
    OwnerProfile {
        human_name: Option<String>,
    },
    MachineNames {
        display_name: Option<String>,
        machine_name: Option<String>,
    },
    HomePointer {
        group_id: String,
        policy: GroupPolicy,
        roster: Vec<HomeRosterEntry>,
        primary_agent: String,
        provisioned_at_ms: u64,
    },
    IssuanceJournal {
        agent_id: String,
        cert_digest: String,
        issued_at: u64,
        not_after: Option<u64>,
    },
}
#[derive(serde::Deserialize)]
#[allow(dead_code)]
pub(super) struct OldRecord {
    kind: OldKind,
    key: String,
    value: OldValue,
    clock: RecordClock,
    owner_public_key: Vec<u8>,
    signature: Vec<u8>,
}
#[derive(serde::Deserialize)]
pub(super) struct OldPersisted {
    pub(super) records: Vec<OldRecord>,
}

/// After a kind 0x05 record is stored, `records.json` holds only the four
/// older kinds and still decodes with the four-kind decoder of a binary
/// built before 0x05; the record is in `enrollment_records.json`, and a
/// reload sees both files as one register.
#[tokio::test]
async fn records_json_stays_decodable_by_a_four_kind_binary() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let store = OwnerSyncStore::load(dir.path()).await.expect("store");
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    store
        .commit_batch(
            vec![
                device_record(m, enrolled(m, 1_000)),
                names_record(&hex::encode(machine(1).0)),
            ],
            &owner_id,
        )
        .await
        .expect("commit");
    // A later register write that changes only an older kind keeps the
    // device record out of records.json too.
    store
        .commit_batch(vec![names_record(&hex::encode(machine(2).0))], &owner_id)
        .await
        .expect("commit names");
    drop(store);

    let sync_dir = dir.path().join(SYNC_DIR);
    let bytes = std::fs::read(sync_dir.join(RECORDS_FILE)).expect("records.json");
    let old: OldPersisted =
        serde_json::from_slice(&bytes).expect("a four-kind binary decodes records.json");
    assert_eq!(old.records.len(), 2, "both names records, no device record");

    let enrollment: PersistedRecords = serde_json::from_slice(
        &std::fs::read(sync_dir.join(ENROLLMENT_RECORDS_FILE)).expect("enrollment file"),
    )
    .expect("decode");
    assert_eq!(enrollment.records.len(), 1);
    assert_eq!(enrollment.records[0].kind, SyncKind::DeviceEnrollment);

    let reloaded = OwnerSyncStore::load(dir.path()).await.expect("reload");
    let records = reloaded.records_snapshot().await;
    assert_eq!(records.len(), 3, "one register over both files");
    assert_eq!(device_keys(&records), 1);
}

/// Copy `from` into `to` under test control: pass the first `hello_len`
/// bytes once `release_hello` fires (sending `hello_seen` when they have
/// arrived), then send `rest_seen` when the next byte arrives and hold it
/// and everything after it until `release_rest` fires.
async fn gated_relay<R, W>(
    mut from: R,
    mut to: W,
    hello_len: usize,
    hello_seen: tokio::sync::oneshot::Sender<()>,
    release_hello: tokio::sync::oneshot::Receiver<()>,
    rest_seen: tokio::sync::oneshot::Sender<()>,
    release_rest: tokio::sync::oneshot::Receiver<()>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut hello = vec![0u8; hello_len];
    if from.read_exact(&mut hello).await.is_err() {
        return;
    }
    let _ = hello_seen.send(());
    let _ = release_hello.await;
    if to.write_all(&hello).await.is_err() {
        return;
    }
    let mut first = [0u8; 1];
    let got = from.read(&mut first).await.unwrap_or(0);
    let _ = rest_seen.send(());
    let _ = release_rest.await;
    if got == 1 && to.write_all(&first).await.is_ok() {
        let _ = tokio::io::copy(&mut from, &mut to).await;
    }
    let _ = to.shutdown().await;
}

/// Bytes of one `Hello` frame on the wire (length prefix included).
fn hello_frame_len() -> usize {
    4 + bincode::serialize(&SyncFrame::Hello {
        protocol_version: 0,
        machine_id: [0; 32],
        owner_user_id: [0; 32],
        nonce: [0; 32],
    })
    .expect("encode")
    .len()
}

/// The test controls of one direction of a gated session.
struct Gate {
    hello_seen: tokio::sync::oneshot::Receiver<()>,
    release_hello: tokio::sync::oneshot::Sender<()>,
    rest_seen: tokio::sync::oneshot::Receiver<()>,
    release_rest: tokio::sync::oneshot::Sender<()>,
}

/// One side of a session whose inbound bytes pass a [`gated_relay`]: the
/// side runs `run_sync_session` on `store` and returns its gate.
fn gated_side(
    store: &Arc<OwnerSyncStore>,
    local: MachineId,
    peer: MachineId,
) -> (
    Gate,
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<Result<SessionSummary, SyncError>>,
) {
    let hello_len = hello_frame_len();
    // `out_far` reads what this side sends; `in_far` feeds what it reads.
    let (out_near, out_far) = tokio::io::duplex(256 * 1024);
    let (in_near, in_far) = tokio::io::duplex(256 * 1024);
    let (hello_seen_tx, hello_seen) = tokio::sync::oneshot::channel();
    let (release_hello, release_hello_rx) = tokio::sync::oneshot::channel();
    let (rest_seen_tx, rest_seen) = tokio::sync::oneshot::channel();
    let (release_rest, release_rest_rx) = tokio::sync::oneshot::channel();
    let (relay_from, relay_to) = tokio::io::duplex(256 * 1024);
    tokio::spawn(gated_relay(
        relay_from,
        in_near,
        hello_len,
        hello_seen_tx,
        release_hello_rx,
        rest_seen_tx,
        release_rest_rx,
    ));
    let store = Arc::clone(store);
    let task = tokio::spawn(async move {
        let (mut recv, _unused) = tokio::io::split(in_far);
        let (_unused2, mut send) = tokio::io::split(out_near);
        run_sync_session_with_timeout(
            Duration::from_secs(30),
            &mut send,
            &mut recv,
            &store,
            &owner_kp(OWNER_SEED),
            &local,
            &peer,
            |_| {},
        )
        .await
    });
    (
        Gate {
            hello_seen,
            release_hello,
            rest_seen,
            release_rest,
        },
        out_far,
        relay_to,
        task,
    )
}

/// Two sessions on one pair run at the same time. Session S opens on both
/// sides at protocol 2 from stale memory, but completes only after session
/// T has moved both sides to 3. A completed session must not lower the
/// remembered version: both sides stay at 3. (On 9d7aad2e2 both sides
/// ended at 2 and stayed there.)
#[tokio::test]
async fn interleaved_sessions_do_not_leave_both_sides_at_protocol_2() {
    let (_dir, a, b) = pair().await;
    let (ma, mb) = (machine(1), machine(2));
    // a met b as a protocol-2 node: a remembers 2, b remembers nothing.
    b.speak_only_protocol_for_testing(2);
    let _ = session(&a, &b).await;
    b.speak_only_protocol_for_testing(0);
    assert_eq!(a.hello_protocol_for(&mb), 2);
    assert_eq!(b.hello_protocol_for(&ma), SYNC_PROTOCOL_VERSION);

    // Wire one gated side to another: what `x` sends goes to `y`'s relay.
    async fn wire(from: tokio::io::DuplexStream, to: tokio::io::DuplexStream) {
        let (mut r, _w) = tokio::io::split(from);
        let (_r2, mut w) = tokio::io::split(to);
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    }

    // S, side a: opens at 2. Hold its Hello here, so a has read its
    // memory before T starts.
    let (s_a_gate, mut s_a_out, s_a_in, s_a_task) = gated_side(&a, ma, mb);
    let mut s_a_hello = vec![0u8; hello_frame_len()];
    s_a_out
        .read_exact(&mut s_a_hello)
        .await
        .expect("S hello from a");

    // T, both sides, starts now: a sends 2, b sends 3.
    let (t_a_gate, t_a_out, t_a_in, t_a_task) = gated_side(&a, ma, mb);
    let (t_b_gate, t_b_out, t_b_in, t_b_task) = gated_side(&b, mb, ma);
    tokio::spawn(wire(t_a_out, t_b_in));
    tokio::spawn(wire(t_b_out, t_a_in));
    let _ = t_a_gate.release_hello.send(());
    let _ = t_b_gate.release_hello.send(());
    // Both sides of T have read the other's Hello once each wrote its
    // next frame: a = 3 (received 3), b = 2 (received 2 below its 3).
    let _ = t_a_gate.rest_seen.await;
    let _ = t_b_gate.rest_seen.await;
    assert_eq!(a.hello_protocol_for(&mb), SYNC_PROTOCOL_VERSION);
    assert_eq!(b.hello_protocol_for(&ma), 2);

    // S, side b: opens at 2 from that memory.
    let (s_b_gate, s_b_out, mut s_b_in, s_b_task) = gated_side(&b, mb, ma);
    s_b_in.write_all(&s_a_hello).await.expect("forward S hello");
    tokio::spawn(wire(s_a_out, s_b_in));
    tokio::spawn(wire(s_b_out, s_a_in));
    // Both S Hellos are at the gates, unread: b has read its memory (2).
    let _ = s_a_gate.hello_seen.await;
    let _ = s_b_gate.hello_seen.await;

    // T completes: both sides remember 3.
    let _ = t_a_gate.release_rest.send(());
    let _ = t_b_gate.release_rest.send(());
    t_a_task.await.expect("join").expect("T completes on a");
    t_b_task.await.expect("join").expect("T completes on b");
    assert_eq!(a.hello_protocol_for(&mb), SYNC_PROTOCOL_VERSION);
    assert_eq!(b.hello_protocol_for(&ma), SYNC_PROTOCOL_VERSION);

    // Now S, opened at 2 on both sides, runs and completes.
    let _ = s_a_gate.release_hello.send(());
    let _ = s_b_gate.release_hello.send(());
    let _ = s_a_gate.release_rest.send(());
    let _ = s_b_gate.release_rest.send(());
    s_a_task.await.expect("join").expect("S completes on a");
    s_b_task.await.expect("join").expect("S completes on b");
    let _ = (
        s_a_gate.rest_seen,
        s_b_gate.rest_seen,
        t_a_gate.hello_seen,
        t_b_gate.hello_seen,
    );

    assert_eq!(
        (a.hello_protocol_for(&mb), b.hello_protocol_for(&ma)),
        (SYNC_PROTOCOL_VERSION, SYNC_PROTOCOL_VERSION),
        "a completed session at protocol 2 must not lower a remembered 4"
    );
}

// ───────── PR 2: minting and applying ─────────

fn now_ms() -> u64 {
    now_unix_ms()
}

fn signed(machine_id: MachineId, at_ms: u64, expires_at_ms: Option<u64>) -> OwnerEnrollment {
    OwnerEnrollment::sign(machine_id, &owner_kp(OWNER_SEED), at_ms, expires_at_ms).expect("sign")
}

async fn mint(store: &OwnerSyncStore, local: MachineId) -> usize {
    store
        .mint_device_enrollments(&owner_kp(OWNER_SEED), local)
        .await
        .expect("mint")
}

fn device_hashes(records: &[VersionedRecord]) -> Vec<(String, [u8; 32])> {
    records
        .iter()
        .filter(|r| r.kind == SyncKind::DeviceEnrollment)
        .map(|r| (r.key.clone(), r.record_hash().expect("record hash")))
        .collect()
}

/// An enrollment made on device a reaches device b through one session.
/// Each device ignores the record about its own machine.
#[tokio::test]
async fn an_enrollment_minted_on_one_device_is_applied_on_the_other() {
    let (_dir, a, b) = pair().await;
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    a.enroll(signed(m, now_ms() - 1_000, None))
        .await
        .expect("a enrolls m");
    assert_eq!(mint(&a, machine(1)).await, 2, "machine 2 and m");
    assert_eq!(mint(&b, machine(2)).await, 1, "machine 1");
    assert!(!b.is_enrolled(&m, &owner_id).await);

    let (ra, rb) = session(&a, &b).await;
    ra.expect("a completes");
    rb.expect("b completes");
    assert!(b.is_enrolled(&m, &owner_id).await, "b applied m");
    let b_devices: Vec<[u8; 32]> = b
        .enrolled_devices()
        .await
        .iter()
        .map(|e| e.machine_id)
        .collect();
    assert!(
        !b_devices.contains(&machine(2).0),
        "b ignores the record about itself"
    );
    let a_devices: Vec<[u8; 32]> = a
        .enrolled_devices()
        .await
        .iter()
        .map(|e| e.machine_id)
        .collect();
    assert!(
        !a_devices.contains(&machine(1).0),
        "a ignores the record about itself"
    );
    // Applying made no new record: the versions come from the timestamps.
    assert_eq!(mint(&a, machine(1)).await, 0);
    assert_eq!(mint(&b, machine(2)).await, 0);
}

/// A removal on device a reaches device b and wins over an enrollment of
/// the same millisecond. A replayed older `Enrolled` record is refused
/// afterwards; a re-enrollment with a newer time admits the machine again.
#[tokio::test]
async fn a_removal_propagates_and_wins_at_equal_time_and_a_replay_is_refused() {
    let (_dir, a, b) = pair().await;
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    let t = now_ms() - 10_000;
    a.enroll(signed(m, t, None)).await.expect("a enrolls m");
    b.enroll(signed(m, t, None)).await.expect("b enrolls m");
    mint(&a, machine(1)).await;
    mint(&b, machine(2)).await;
    let (ra, rb) = session(&a, &b).await;
    ra.expect("a completes");
    rb.expect("b completes");
    assert!(b.is_enrolled(&m, &owner_id).await);

    // a removes m at the enrollment's own millisecond.
    assert!(a.unenroll_at(&m, t).await.expect("a removes m"));
    assert_eq!(mint(&a, machine(1)).await, 1, "the Removed record");
    let (ra, rb) = session(&a, &b).await;
    ra.expect("a completes");
    rb.expect("b completes");
    assert!(
        !b.is_enrolled(&m, &owner_id).await,
        "the removal wins at equal time"
    );
    assert!(!a.is_enrolled(&m, &owner_id).await);
    let key = hex::encode(m.0);
    assert_eq!(
        b.stored_value(SyncKind::DeviceEnrollment, &key).await,
        Some(SyncValue::DeviceEnrollment { state: removed(t) })
    );
    assert_eq!(
        mint(&b, machine(2)).await,
        0,
        "b's own state gives the same version"
    );
    assert_eq!(
        device_hashes(&a.records_snapshot().await),
        device_hashes(&b.records_snapshot().await),
        "both devices hold the same records"
    );

    // A replay of the older Enrolled record: the register keeps Removed,
    // and applying it does not admit m again.
    let replay = device_record(m, enrolled(m, t));
    let outcome = b
        .commit_batch(vec![replay.clone()], &owner_id)
        .await
        .expect("commit");
    assert!(
        outcome.accepted.is_empty(),
        "the older record is superseded"
    );
    b.apply_device_enrollments(&[replay], &owner_id, &machine(2))
        .await;
    assert!(
        !b.is_enrolled(&m, &owner_id).await,
        "the replay does not admit m"
    );

    // A re-enrollment needs a newer time than the removal.
    a.enroll(signed(m, t + 1, None)).await.expect("re-enroll");
    assert_eq!(mint(&a, machine(1)).await, 1);
    let (ra, rb) = session(&a, &b).await;
    ra.expect("a completes");
    rb.expect("b completes");
    assert!(
        b.is_enrolled(&m, &owner_id).await,
        "the newer enrollment admits m"
    );
}

/// A synced enrollment that has expired is stored but not applied, so the
/// machine stays denied.
#[tokio::test]
async fn an_expired_enrollment_stays_denied() {
    let (_dir, a, b) = pair().await;
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    let day = 86_400_000;
    a.enroll(signed(m, now_ms() - 2 * day, Some(now_ms() - day)))
        .await
        .expect("a stores the expired enrollment");
    assert_eq!(mint(&a, machine(1)).await, 2);
    let (ra, rb) = session(&a, &b).await;
    ra.expect("a completes");
    rb.expect("b completes");
    assert!(
        b.stored_value(SyncKind::DeviceEnrollment, &hex::encode(m.0))
            .await
            .is_some(),
        "b stores the record"
    );
    assert!(
        !b.is_enrolled(&m, &owner_id).await,
        "an expired enrollment stays denied"
    );
    assert!(
        !b.enrolled_devices()
            .await
            .iter()
            .any(|e| e.machine_id == m.0),
        "it is not applied"
    );
}

/// At start a device applies every stored kind 0x05 record (a device that
/// ran PR 1 stored them without applying them) and mints records for its
/// local device set. A restart after that mints nothing new.
#[tokio::test]
async fn a_restart_applies_stored_records_and_mints_nothing_new() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id();
    let (m, n, p, q) = (machine(9), machine(10), machine(11), machine(12));
    let path = dir.path().join("s");
    {
        let s = OwnerSyncStore::load(&path).await.expect("store");
        s.enroll(signed(n, 1_500, None)).await.expect("enroll n");
        s.enroll(signed(p, 3_000, None)).await.expect("enroll p");
        s.enroll(signed(q, 5_000, None)).await.expect("enroll q");
        // Stored as PR 1 stores them: in the register, not applied.
        s.commit_batch(
            vec![
                device_record(m, enrolled(m, 1_000)),
                device_record(n, removed(2_000)),
                // Older than q's local enrollment: it must not remove q.
                device_record(q, removed(4_000)),
            ],
            &owner_id,
        )
        .await
        .expect("commit");
        assert!(!s.is_enrolled(&m, &owner_id).await);
        assert!(s.is_enrolled(&n, &owner_id).await);
    }
    let s = OwnerSyncStore::load(&path).await.expect("restart");
    let minted = s
        .reconcile_device_enrollments(&owner, machine(1))
        .await
        .expect("reconcile");
    assert!(
        s.is_enrolled(&m, &owner_id).await,
        "the stored Enrolled is applied"
    );
    assert!(
        !s.is_enrolled(&n, &owner_id).await,
        "the stored Removed is applied"
    );
    assert!(s.is_enrolled(&p, &owner_id).await);
    assert!(
        s.is_enrolled(&q, &owner_id).await,
        "an older removal keeps q"
    );
    assert_eq!(
        minted, 2,
        "p had no record; q's enrollment is newer than its record"
    );
    assert_eq!(
        s.stored_value(SyncKind::DeviceEnrollment, &hex::encode(q.0))
            .await,
        Some(SyncValue::DeviceEnrollment {
            state: DeviceEnrollmentState::Enrolled {
                enrollment: signed_like(&s, q).await
            }
        })
    );
    let before = device_hashes(&s.records_snapshot().await);
    assert_eq!(before.len(), 4);
    drop(s);

    let s = OwnerSyncStore::load(&path).await.expect("second restart");
    let minted = s
        .reconcile_device_enrollments(&owner, machine(1))
        .await
        .expect("reconcile");
    assert_eq!(minted, 0, "a restart mints nothing new");
    assert_eq!(device_hashes(&s.records_snapshot().await), before);
}

/// At start, every stored kind 0x05 record is verified again before it is
/// applied. The records are written straight into the enrollment file, so
/// no ingest check runs on them: an expired enrollment, an inner enrollment
/// signed by another key, and an enrollment that names another machine than
/// its key are not admitted. A valid record in the same file is.
#[tokio::test]
async fn a_restart_does_not_admit_an_invalid_stored_record() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id();
    let (expired, foreign, wrong, valid) = (machine(9), machine(10), machine(11), machine(12));
    let named = machine(13);
    let day = 86_400_000;
    let at = now_ms() - 2 * day;
    let stranger = OwnerEnrollment::sign(foreign, &owner_kp(99), at, None).expect("sign");
    write_records(
        dir.path(),
        ENROLLMENT_RECORDS_FILE,
        vec![
            device_record(
                expired,
                DeviceEnrollmentState::Enrolled {
                    enrollment: signed(expired, at, Some(now_ms() - day)),
                },
            ),
            device_record(
                foreign,
                DeviceEnrollmentState::Enrolled {
                    enrollment: stranger,
                },
            ),
            // Key `wrong`, inner enrollment for `named`.
            device_record(
                wrong,
                DeviceEnrollmentState::Enrolled {
                    enrollment: signed(named, at, None),
                },
            ),
            device_record(valid, enrolled(valid, at)),
        ],
    );
    let s = OwnerSyncStore::load(dir.path()).await.expect("start");
    assert_eq!(device_hashes(&s.records_snapshot().await).len(), 4);
    s.reconcile_device_enrollments(&owner, machine(1))
        .await
        .expect("reconcile");
    let applied: Vec<[u8; 32]> = s
        .enrolled_devices()
        .await
        .iter()
        .map(|e| e.machine_id)
        .collect();
    assert_eq!(applied, vec![valid.0], "only the valid record is admitted");
    assert!(s.is_enrolled(&valid, &owner_id).await);
    for m in [expired, foreign, wrong, named] {
        assert!(!s.is_enrolled(&m, &owner_id).await);
    }
}

async fn signed_like(store: &OwnerSyncStore, machine_id: MachineId) -> OwnerEnrollment {
    store
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == machine_id.0)
        .expect("enrolled")
}

/// A `Hello` of a lower version lowers the remembered version; only a
/// durable commit raises it back to the version this side sent. A session
/// whose commit fails leaves it lowered.
#[tokio::test]
async fn a_failed_commit_does_not_raise_the_remembered_version() {
    let (dir, a, b) = pair().await;
    a.speak_only_protocol_for_testing(2);
    let _ = session(&a, &b).await; // b learns: a speaks 2
    let _ = session(&a, &b).await;
    assert_eq!(b.hello_protocol_for(&machine(1)), 2);

    // a "upgrades" (a fresh store remembers nothing, so it sends 3) and
    // b holds a record a lacks, so a has a batch to commit.
    drop(a);
    let a = Arc::new(
        OwnerSyncStore::load(&dir.path().join("a"))
            .await
            .expect("reload a"),
    );
    b.commit_batch(
        vec![names_record(&hex::encode(machine(2).0))],
        &owner_kp(OWNER_SEED).user_id(),
    )
    .await
    .expect("b record");
    a.fail_next_register_write
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (ra, rb) = session(&a, &b).await;
    assert!(ra.is_err(), "a's commit fails");
    rb.expect("b completes");
    assert_eq!(
        a.hello_protocol_for(&machine(2)),
        2,
        "b's Hello of 2 lowered it, and no durable commit raised it"
    );

    let (ra, _rb) = session(&a, &b).await;
    ra.expect("a completes");
    assert_eq!(
        a.hello_protocol_for(&machine(2)),
        SYNC_PROTOCOL_VERSION,
        "a durable commit raises it"
    );
}

fn write_records(dir: &Path, file: &str, records: Vec<VersionedRecord>) {
    let sync = dir.join(SYNC_DIR);
    std::fs::create_dir_all(&sync).expect("sync dir");
    std::fs::write(
        sync.join(file),
        serde_json::to_vec(&PersistedRecords { records }).expect("encode"),
    )
    .expect("write");
}

/// A key in both files keeps the record that wins, whichever file holds it.
#[tokio::test]
async fn load_keeps_the_winning_record_when_a_key_is_in_both_files() {
    let m = machine(9);
    let older = device_record(m, enrolled(m, 1_000));
    let newer = device_record(m, removed(1_000));
    for (in_records, in_enrollments) in [(&older, &newer), (&newer, &older)] {
        let dir = tempfile::tempdir().expect("tmpdir");
        write_records(dir.path(), RECORDS_FILE, vec![in_records.clone()]);
        write_records(
            dir.path(),
            ENROLLMENT_RECORDS_FILE,
            vec![in_enrollments.clone()],
        );
        let s = OwnerSyncStore::load(dir.path()).await.expect("load");
        assert_eq!(
            s.stored_value(SyncKind::DeviceEnrollment, &hex::encode(m.0))
                .await,
            Some(SyncValue::DeviceEnrollment {
                state: removed(1_000)
            })
        );
    }
}

/// Without the enrollment file a device loads the four older kinds; with a
/// corrupt one it refuses to start, as for every other state file.
#[tokio::test]
async fn a_missing_enrollment_file_loads_and_a_corrupt_one_refuses_to_start() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let m = machine(9);
    {
        let s = OwnerSyncStore::load(dir.path()).await.expect("store");
        s.commit_batch(
            vec![
                names_record(&hex::encode(machine(1).0)),
                device_record(m, enrolled(m, 1_000)),
            ],
            &owner_id,
        )
        .await
        .expect("commit");
    }
    let file = dir.path().join(SYNC_DIR).join(ENROLLMENT_RECORDS_FILE);
    std::fs::remove_file(&file).expect("remove");
    let s = OwnerSyncStore::load(dir.path())
        .await
        .expect("loads without the file");
    let records = s.records_snapshot().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].kind, SyncKind::MachineNames);
    drop(s);

    std::fs::write(&file, b"{not json").expect("corrupt");
    let err = OwnerSyncStore::load(dir.path())
        .await
        .err()
        .expect("a corrupt enrollment file refuses the start");
    assert!(err.to_string().contains(ENROLLMENT_RECORDS_FILE), "{err}");
}

/// A peer at protocol 2 that sends a kind 0x05 record in a records page is
/// refused, and nothing is committed.
#[tokio::test]
async fn a_protocol_2_session_refuses_a_device_enrollment_record_page() {
    let (_dir, a, _b) = pair().await;
    let (client, server) = tokio::io::duplex(256 * 1024);
    let (mut a_recv, mut a_send) = tokio::io::split(server);
    let (mut p_recv, mut p_send) = tokio::io::split(client);
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id().0;
    let m = machine(9);
    let record = device_record(m, enrolled(m, 1_000));

    let peer = tokio::spawn(async move {
        let signer = owner_kp(OWNER_SEED);
        write_frame(
            &mut p_send,
            &SyncFrame::Hello {
                protocol_version: 2,
                machine_id: machine(2).0,
                owner_user_id: owner_id,
                nonce: fresh_nonce(),
            },
        )
        .await?;
        let a_nonce = match read_frame(&mut p_recv).await? {
            SyncFrame::Hello { nonce, .. } => nonce,
            other => return Err(SyncError::MalformedFrame(format!("{other:?}"))),
        };
        let msg = proof_message(&a_nonce, &machine(2).0, &machine(1).0, &owner_id);
        let sig = sign_with_ml_dsa(signer.secret_key(), &msg)
            .map_err(|e| SyncError::ChallengeFailed(format!("{e:?}")))?;
        write_frame(
            &mut p_send,
            &SyncFrame::Proof {
                signature: sig.as_bytes().to_vec(),
            },
        )
        .await?;
        let _ = read_frame(&mut p_recv).await?; // a's proof
        write_frame(&mut p_send, &SyncFrame::VersionVector { kinds: vec![] }).await?;
        write_frame(&mut p_send, &SyncFrame::VectorEnd).await?;
        write_frame(
            &mut p_send,
            &SyncFrame::Records {
                records: vec![record],
            },
        )
        .await?;
        write_frame(&mut p_send, &SyncFrame::Done).await?;
        while read_frame(&mut p_recv).await.is_ok() {}
        Ok::<(), SyncError>(())
    });

    let err = run_sync_session_with_timeout(
        Duration::from_secs(10),
        &mut a_send,
        &mut a_recv,
        &a,
        &owner,
        &machine(1),
        &machine(2),
        |_| {},
    )
    .await
    .expect_err("a kind 0x05 record in a protocol-2 session must be refused");
    assert!(matches!(err, SyncError::MalformedFrame(_)), "{err:?}");
    assert_eq!(
        device_keys(&a.records_snapshot().await),
        0,
        "nothing committed"
    );
    assert!(!a.is_enrolled(&m, &owner.user_id()).await);
    drop((a_send, a_recv));
    let _ = peer.await;
}

/// The service applies the stored kind 0x05 records when it starts, before
/// any session, and its reconcile pass mints a record for an enrollment
/// made after the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_service_applies_stored_records_at_start_and_its_pass_mints() {
    super::tests::install_loopback_socket_boundary();
    let dir = tempfile::tempdir().expect("tmpdir");
    let seed = OWNER_SEED;
    let owner_id = owner_kp(seed).user_id();
    let (m, n) = (machine(9), machine(10));
    {
        let s = OwnerSyncStore::load(&dir.path().join("alice"))
            .await
            .expect("store");
        s.commit_batch(vec![device_record(m, enrolled(m, 1_000))], &owner_id)
            .await
            .expect("stored, not applied");
        assert!(!s.is_enrolled(&m, &owner_id).await);
    }
    let (_agent, service) = super::tests::live_owner_device(dir.path(), "alice", [seed; 32]).await;
    let store = service.store();
    assert!(store.is_enrolled(&m, &owner_id).await, "applied at start");

    store
        .enroll(signed(n, now_ms() - 1_000, None))
        .await
        .expect("enroll n");
    let key = hex::encode(n.0);
    assert!(store
        .stored_value(SyncKind::DeviceEnrollment, &key)
        .await
        .is_none());
    service.reconcile_local_state().await.expect("pass");
    assert!(
        store
            .stored_value(SyncKind::DeviceEnrollment, &key)
            .await
            .is_some(),
        "the pass mints the record"
    );
}

/// A kind 0x05 record whose time is more than the enrollment clock skew
/// (`ENROLL_EXPIRY_SKEW_MS`, 300 s) in the future is not stored; the other
/// records of its batch commit. A time within the skew is stored.
#[tokio::test]
async fn a_device_enrollment_record_from_the_future_is_not_stored() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let s = OwnerSyncStore::load(dir.path()).await.expect("store");
    let owner_id = owner_kp(OWNER_SEED).user_id();
    let (m, n, p) = (machine(9), machine(10), machine(11));
    let now = now_ms();
    let outcome = s
        .commit_batch(
            vec![
                device_record(m, enrolled(m, now + ENROLL_EXPIRY_SKEW_MS + 60_000)),
                device_record(n, removed(now + ENROLL_EXPIRY_SKEW_MS + 60_000)),
                device_record(p, removed(now + 60_000)),
                names_record(&hex::encode(machine(1).0)),
            ],
            &owner_id,
        )
        .await
        .expect("commit");
    assert_eq!(outcome.accepted.len(), 2, "p's record and the names record");
    for (machine_id, stored) in [(m, false), (n, false), (p, true)] {
        assert_eq!(
            s.stored_value(SyncKind::DeviceEnrollment, &hex::encode(machine_id.0))
                .await
                .is_some(),
            stored,
            "{machine_id:?}"
        );
    }
}

fn unsigned_names(key: &str) -> VersionedRecord {
    VersionedRecord {
        kind: SyncKind::MachineNames,
        key: key.to_string(),
        value: names_value("n"),
        clock: clock(1, 1, 1),
        owner_public_key: Vec::new(),
        signature: Vec::new(),
    }
}

/// The two register files share one limit of `MAX_STORED_RECORDS`: a new
/// key of either kind is refused at the limit, by a commit and by a mint,
/// and a newer record of a stored key is still accepted.
#[tokio::test]
async fn the_store_limit_counts_both_files() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(OWNER_SEED);
    let owner_id = owner.user_id();
    let m = machine(9);
    // Loaded records are not verified, so unsigned fillers will do.
    let fillers: Vec<VersionedRecord> = (0..MAX_STORED_RECORDS - 2)
        .map(|i| unsigned_names(&format!("filler-{i}")))
        .collect();
    write_records(dir.path(), RECORDS_FILE, fillers);
    write_records(
        dir.path(),
        ENROLLMENT_RECORDS_FILE,
        vec![device_record(m, enrolled(m, 1_000))],
    );
    let s = OwnerSyncStore::load(dir.path()).await.expect("load");
    assert_eq!(s.records_snapshot().await.len(), MAX_STORED_RECORDS - 1);

    // The last free slot takes a kind 0x05 record.
    let n = machine(10);
    let outcome = s
        .commit_batch(vec![device_record(n, enrolled(n, 1_000))], &owner_id)
        .await
        .expect("the last slot");
    assert_eq!(outcome.accepted.len(), 1);

    // At the limit a new key is refused, whatever its kind.
    let p = machine(11);
    for record in [
        device_record(p, enrolled(p, 1_000)),
        names_record(&hex::encode(machine(1).0)),
    ] {
        let err = s
            .commit_batch(vec![record], &owner_id)
            .await
            .expect_err("a new key at the limit");
        assert!(matches!(err, SyncError::StoreLimit(_)), "{err:?}");
    }
    s.enroll(signed(p, 1_000, None)).await.expect("enroll p");
    let err = s
        .mint_device_enrollments(&owner, machine(1))
        .await
        .expect_err("a mint of a new key at the limit");
    assert!(matches!(err, SyncError::StoreLimit(_)), "{err:?}");

    // A newer record of a stored key still replaces it.
    let outcome = s
        .commit_batch(vec![device_record(m, removed(1_000))], &owner_id)
        .await
        .expect("a stored key at the limit");
    assert_eq!(outcome.accepted.len(), 1);
    assert_eq!(s.records_snapshot().await.len(), MAX_STORED_RECORDS);
}

fn writer_of(rows: &[(OwnerEnrollment, Option<[u8; 32]>)], m: MachineId) -> Option<[u8; 32]> {
    rows.iter()
        .find(|(e, _)| e.machine_id == m.0)
        .and_then(|(_, w)| *w)
}

/// `enrolled_devices_with_writers` names a writer only for the enrollment
/// its stored 0x05 record holds: a newer local re-enrollment has no writer
/// until it is minted.
#[tokio::test]
async fn a_re_enrollment_has_no_writer_until_it_is_minted() {
    let (_dir, a, _b) = pair().await;
    let m = machine(9);
    let at = now_ms() - 10_000;
    a.enroll(signed(m, at, None)).await.expect("enroll m");
    mint(&a, machine(1)).await;
    let rows = a.enrolled_devices_with_writers().await;
    assert_eq!(writer_of(&rows, m), Some(machine(1).0));

    a.enroll(signed(m, at + 1, None))
        .await
        .expect("re-enroll m");
    let rows = a.enrolled_devices_with_writers().await;
    let (enrollment, writer) = rows
        .iter()
        .find(|(e, _)| e.machine_id == m.0)
        .expect("m is listed");
    assert_eq!(enrollment.enrolled_at_ms, at + 1, "the new enrollment");
    assert_eq!(*writer, None, "no stale writer for the new enrollment");

    mint(&a, machine(1)).await;
    let rows = a.enrolled_devices_with_writers().await;
    assert_eq!(writer_of(&rows, m), Some(machine(1).0));
}

/// Re-enrollments running while `GET /sync/devices` reads the device set
/// never pair the writer of the minted record with a newer enrollment:
/// both maps are read under one lock pair.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_re_enrollment_never_pairs_a_stale_writer() {
    let (_dir, a, _b) = pair().await;
    let m = machine(9);
    let at = now_ms() - 100_000;
    a.enroll(signed(m, at, None)).await.expect("enroll m");
    mint(&a, machine(1)).await;
    let enroller = {
        let a = Arc::clone(&a);
        tokio::spawn(async move {
            for i in 1..=200u64 {
                a.enroll(signed(m, at + i, None)).await.expect("re-enroll");
                tokio::task::yield_now().await;
            }
        })
    };
    while !enroller.is_finished() {
        for (enrollment, writer) in a.enrolled_devices_with_writers().await {
            if enrollment.machine_id == m.0 && writer.is_some() {
                assert_eq!(
                    enrollment.enrolled_at_ms, at,
                    "writer pairs only the minted one"
                );
            }
        }
        tokio::task::yield_now().await;
    }
    enroller.await.expect("enroller");
}

async fn offline_agent_with_optional_owner(
    dir: &std::path::Path,
    name: &str,
    owner: Option<UserKeypair>,
) -> Arc<crate::Agent> {
    let mut builder = crate::Agent::builder()
        .with_machine_key(dir.join(format!("{name}-machine.key")))
        .with_agent_key_path(dir.join(format!("{name}-agent.key")))
        .with_agent_cert_path(dir.join(format!("{name}-agent.cert")))
        .with_contact_store_path(dir.join(format!("{name}-contacts.json")));
    if let Some(kp) = owner {
        builder = builder.with_user_key(kp);
    }
    Arc::new(builder.build().await.expect("build offline agent"))
}

fn discovered_with_cert(
    agent: &crate::identity::AgentKeypair,
    machine_id: MachineId,
    cert: Option<crate::identity::AgentCertificate>,
) -> crate::DiscoveredAgent {
    let now = now_ms() / 1000;
    crate::DiscoveredAgent {
        agent_id: agent.agent_id(),
        machine_id,
        user_id: cert.as_ref().and_then(|c| c.user_id().ok()),
        addresses: Vec::new(),
        announced_at: now,
        last_seen: now,
        machine_public_key: Vec::new(),
        agent_public_key: agent.public_key().0.to_vec(),
        nat_type: None,
        can_receive_direct: None,
        is_relay: None,
        is_coordinator: None,
        reachable_via: Vec::new(),
        relay_candidates: Vec::new(),
        cert_not_after: cert.as_ref().and_then(|c| c.not_after()),
        cert_digest: None,
        agent_certificate: cert,
        self_name: None,
    }
}

#[tokio::test]
async fn same_owner_autolink_auto_enrolls_machine_and_caps_ttl_at_cert_expiry() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x31);
    let agent = offline_agent_with_optional_owner(dir.path(), "local", Some(owner_kp(0x31))).await;
    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));

    let peer_agent = crate::identity::AgentKeypair::generate().expect("peer agent");
    let peer_machine = crate::identity::MachineKeypair::generate().expect("peer machine");
    let ttl_not_after = (now_ms() / 1000) + 3_600;
    let cert = crate::identity::AgentCertificate::issue_with_expiry(
        &owner,
        &peer_agent,
        Some(ttl_not_after),
    )
    .expect("issue ttl cert");

    agent
        .record_authenticated_machine_binding_for_testing(
            peer_agent.agent_id(),
            peer_machine.machine_id(),
        )
        .await;
    let mut limiter = ReannounceLimiter::new(OWNER_AUTO_ENROLL_MIN_INTERVAL);
    assert!(
        service
            .try_auto_enroll_same_owner(peer_agent.agent_id(), Some(cert), &mut limiter)
            .await
    );
    assert!(
        service
            .store()
            .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
            .await
    );
    let enrolled = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == peer_machine.machine_id().0)
        .expect("enrolled device");
    assert_eq!(
        enrolled.expires_at_ms,
        Some(ttl_not_after.saturating_mul(1000)),
        "auto-enrollment expiry must be capped at the sender cert not_after when earlier"
    );

    // Cert with no expiry -> Some(~ now + AUTO_ENROLL_TTL).
    let no_exp_agent = crate::identity::AgentKeypair::generate().expect("no_exp agent");
    let no_exp_machine = crate::identity::MachineKeypair::generate().expect("no_exp machine");
    let no_exp_cert =
        crate::identity::AgentCertificate::issue(&owner, &no_exp_agent).expect("cert");
    assert_eq!(no_exp_cert.not_after(), None);
    agent
        .record_authenticated_machine_binding_for_testing(
            no_exp_agent.agent_id(),
            no_exp_machine.machine_id(),
        )
        .await;
    let ttl_ms = u64::try_from(AUTO_ENROLL_TTL.as_millis()).expect("ttl fits u64");
    let before_ms = now_ms();
    assert!(
        service
            .try_auto_enroll_same_owner(no_exp_agent.agent_id(), Some(no_exp_cert), &mut limiter)
            .await
    );
    let after_ms = now_ms();
    let no_exp_enrolled = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == no_exp_machine.machine_id().0)
        .expect("no_exp enrolled device");
    assert_eq!(
        no_exp_enrolled.expires_at_ms,
        Some(no_exp_enrolled.enrolled_at_ms.saturating_add(ttl_ms)),
        "cert with no expiry must receive AUTO_ENROLL_TTL cap"
    );
    assert!(
        no_exp_enrolled.expires_at_ms >= Some(before_ms.saturating_add(ttl_ms))
            && no_exp_enrolled.expires_at_ms <= Some(after_ms.saturating_add(ttl_ms))
    );

    // Cert with expiry beyond AUTO_ENROLL_TTL -> capped at now + AUTO_ENROLL_TTL.
    let far_agent = crate::identity::AgentKeypair::generate().expect("far agent");
    let far_machine = crate::identity::MachineKeypair::generate().expect("far machine");
    let far_not_after = (now_ms() / 1000) + (90 * 24 * 60 * 60);
    let far_cert = crate::identity::AgentCertificate::issue_with_expiry(
        &owner,
        &far_agent,
        Some(far_not_after),
    )
    .expect("far cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            far_agent.agent_id(),
            far_machine.machine_id(),
        )
        .await;
    assert!(
        service
            .try_auto_enroll_same_owner(far_agent.agent_id(), Some(far_cert), &mut limiter)
            .await
    );
    let far_enrolled = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == far_machine.machine_id().0)
        .expect("far enrolled device");
    assert_eq!(
        far_enrolled.expires_at_ms,
        Some(far_enrolled.enrolled_at_ms.saturating_add(ttl_ms)),
        "cert expiry beyond AUTO_ENROLL_TTL must be capped at AUTO_ENROLL_TTL"
    );
}

#[tokio::test]
async fn same_owner_autolink_live_subscriber_enrolls_when_binding_arrives_after_cached_cert() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x36);
    let agent =
        offline_agent_with_optional_owner(dir.path(), "binding-late", Some(owner_kp(0x36))).await;
    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));

    let peer_agent = crate::identity::AgentKeypair::generate().expect("peer agent");
    let peer_machine = crate::identity::MachineKeypair::generate().expect("peer machine");
    let cert = crate::identity::AgentCertificate::issue(&owner, &peer_agent).expect("cert");

    // Cache the cert directly without emitting a cert event or recording a binding.
    agent.identity_discovery_cache().write().await.insert(
        peer_agent.agent_id(),
        discovered_with_cert(&peer_agent, peer_machine.machine_id(), Some(cert)),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !service
            .store()
            .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
            .await
    );

    // Trigger only the binding_events select! arm.
    agent
        .record_authenticated_machine_binding_for_testing(
            peer_agent.agent_id(),
            peer_machine.machine_id(),
        )
        .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !service
        .store()
        .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
        .await
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "binding_events arm must auto-enroll when cert is already cached"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn same_owner_autolink_live_subscriber_enrolls_on_cert_and_binding() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x32);
    let agent = offline_agent_with_optional_owner(dir.path(), "live", Some(owner_kp(0x32))).await;
    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));

    let peer_agent = crate::identity::AgentKeypair::generate().expect("peer agent");
    let peer_machine = crate::identity::MachineKeypair::generate().expect("peer machine");
    let cert = crate::identity::AgentCertificate::issue(&owner, &peer_agent).expect("cert");

    agent
        .insert_discovered_agent_for_testing(discovered_with_cert(
            &peer_agent,
            peer_machine.machine_id(),
            Some(cert),
        ))
        .await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !service
        .store()
        .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
        .await
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "background auto-enroll task must enroll machine once cert + binding land"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn same_owner_autolink_auto_enroll_guards_foreign_tombstoned_revoked_blocked_expired_unattested_local_and_rate_limit(
) {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x33);
    let foreign_owner = owner_kp(0x34);
    let agent = offline_agent_with_optional_owner(dir.path(), "guards", Some(owner_kp(0x33))).await;
    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));
    let mut limiter = ReannounceLimiter::new(OWNER_AUTO_ENROLL_MIN_INTERVAL);

    // 1. Foreign cert -> no enroll.
    let foreign_agent = crate::identity::AgentKeypair::generate().expect("foreign agent");
    let foreign_machine = crate::identity::MachineKeypair::generate().expect("foreign machine");
    let foreign_cert =
        crate::identity::AgentCertificate::issue(&foreign_owner, &foreign_agent).expect("cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            foreign_agent.agent_id(),
            foreign_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(foreign_agent.agent_id(), Some(foreign_cert), &mut limiter,)
            .await
    );
    assert!(
        !service
            .store()
            .is_enrolled(&foreign_machine.machine_id(), &owner.user_id())
            .await
    );

    // 2. Unauthenticated discovery claim (no binding or evidence) -> no enroll.
    let unattested_agent = crate::identity::AgentKeypair::generate().expect("unattested");
    let unattested_machine = crate::identity::MachineKeypair::generate().expect("unattested m");
    let unattested_cert =
        crate::identity::AgentCertificate::issue(&owner, &unattested_agent).expect("cert");
    agent.identity_discovery_cache().write().await.insert(
        unattested_agent.agent_id(),
        discovered_with_cert(
            &unattested_agent,
            unattested_machine.machine_id(),
            Some(unattested_cert.clone()),
        ),
    );
    assert!(
        !service
            .try_auto_enroll_same_owner(
                unattested_agent.agent_id(),
                Some(unattested_cert),
                &mut limiter,
            )
            .await
    );
    assert!(
        !service
            .store()
            .is_enrolled(&unattested_machine.machine_id(), &owner.user_id())
            .await
    );

    // 3. Tombstoned machine -> no re-enroll.
    let tomb_agent = crate::identity::AgentKeypair::generate().expect("tomb agent");
    let tomb_machine = crate::identity::MachineKeypair::generate().expect("tomb machine");
    let tomb_cert = crate::identity::AgentCertificate::issue(&owner, &tomb_agent).expect("cert");
    service
        .store()
        .unenroll(&tomb_machine.machine_id())
        .await
        .expect("tombstone");
    assert!(
        service
            .store()
            .has_unenroll_tombstone(&tomb_machine.machine_id())
            .await
    );
    agent
        .record_authenticated_machine_binding_for_testing(
            tomb_agent.agent_id(),
            tomb_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(tomb_agent.agent_id(), Some(tomb_cert), &mut limiter)
            .await
    );
    assert!(
        !service
            .store()
            .is_enrolled(&tomb_machine.machine_id(), &owner.user_id())
            .await
    );

    // 4. Expired cert -> no enroll.
    let exp_agent = crate::identity::AgentKeypair::generate().expect("exp agent");
    let exp_machine = crate::identity::MachineKeypair::generate().expect("exp machine");
    let exp_cert =
        crate::identity::AgentCertificate::issue_with_expiry(&owner, &exp_agent, Some(1))
            .expect("expired cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            exp_agent.agent_id(),
            exp_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(exp_agent.agent_id(), Some(exp_cert), &mut limiter)
            .await
    );

    // 5. Blocked contact -> no enroll.
    let blk_agent = crate::identity::AgentKeypair::generate().expect("blk agent");
    let blk_machine = crate::identity::MachineKeypair::generate().expect("blk machine");
    let blk_cert = crate::identity::AgentCertificate::issue(&owner, &blk_agent).expect("cert");
    agent
        .contacts()
        .write()
        .await
        .set_trust(&blk_agent.agent_id(), crate::contacts::TrustLevel::Blocked);
    agent
        .record_authenticated_machine_binding_for_testing(
            blk_agent.agent_id(),
            blk_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(blk_agent.agent_id(), Some(blk_cert), &mut limiter)
            .await
    );

    // 6. Revoked agent, machine, binding, and resync hold -> no enroll.
    let rev_agent = crate::identity::AgentKeypair::generate().expect("rev agent");
    let rev_machine = crate::identity::MachineKeypair::generate().expect("rev machine");
    let rev_cert = crate::identity::AgentCertificate::issue(&owner, &rev_agent).expect("cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            rev_agent.agent_id(),
            rev_machine.machine_id(),
        )
        .await;
    let rev_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(rev_machine.machine_id()),
        rev_machine.public_key(),
        rev_machine.secret_key(),
        now_ms() / 1000,
        None,
    )
    .expect("revocation");
    agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev_rec, None)
        .expect("insert rev");
    assert!(
        !service
            .try_auto_enroll_same_owner(rev_agent.agent_id(), Some(rev_cert), &mut limiter)
            .await
    );

    let rev_a_agent = crate::identity::AgentKeypair::generate().expect("rev_a agent");
    let rev_a_machine = crate::identity::MachineKeypair::generate().expect("rev_a machine");
    let rev_a_cert = crate::identity::AgentCertificate::issue(&owner, &rev_a_agent).expect("cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            rev_a_agent.agent_id(),
            rev_a_machine.machine_id(),
        )
        .await;
    let rev_a_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Agent(rev_a_agent.agent_id()),
        rev_a_agent.public_key(),
        rev_a_agent.secret_key(),
        now_ms() / 1000,
        None,
    )
    .expect("agent rev");
    agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev_a_rec, None)
        .expect("insert agent rev");
    assert!(
        !service
            .try_auto_enroll_same_owner(rev_a_agent.agent_id(), Some(rev_a_cert), &mut limiter)
            .await
    );

    let rev_b_agent = crate::identity::AgentKeypair::generate().expect("rev_b agent");
    let rev_b_machine = crate::identity::MachineKeypair::generate().expect("rev_b machine");
    let rev_b_cert = crate::identity::AgentCertificate::issue(&owner, &rev_b_agent).expect("cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            rev_b_agent.agent_id(),
            rev_b_machine.machine_id(),
        )
        .await;
    let rev_b_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::AgentMachineBinding(
            crate::revocation::AgentMachineBinding {
                agent: rev_b_agent.agent_id(),
                machine: rev_b_machine.machine_id(),
                move_epoch: 1,
            },
        ),
        owner.public_key(),
        owner.secret_key(),
        now_ms() / 1000,
        None,
    )
    .expect("binding rev");
    agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev_b_rec, Some(&rev_b_cert))
        .expect("insert binding rev");
    assert!(
        !service
            .try_auto_enroll_same_owner(rev_b_agent.agent_id(), Some(rev_b_cert), &mut limiter)
            .await
    );

    let hold_agent = crate::identity::AgentKeypair::generate().expect("hold agent");
    let hold_machine = crate::identity::MachineKeypair::generate().expect("hold machine");
    let hold_cert = crate::identity::AgentCertificate::issue(&owner, &hold_agent).expect("cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            hold_agent.agent_id(),
            hold_machine.machine_id(),
        )
        .await;
    let saved_rev = {
        let rev_arc = agent.revocation_set();
        let mut guard = rev_arc.write().await;
        std::mem::replace(
            &mut *guard,
            crate::revocation::RevocationSet::quarantined_carrier(
                crate::revocation::REVOCATION_CARRIER_V1,
            ),
        )
    };
    assert!(
        !service
            .try_auto_enroll_same_owner(hold_agent.agent_id(), Some(hold_cert), &mut limiter)
            .await
    );
    *agent.revocation_set().write().await = saved_rev;

    // 7. Local machine -> skipped.
    let local_cert =
        crate::identity::AgentCertificate::issue(&owner, agent.identity().agent_keypair())
            .expect("local cert");
    agent
        .record_authenticated_machine_binding_for_testing(agent.agent_id(), agent.machine_id())
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(agent.agent_id(), Some(local_cert), &mut limiter)
            .await
    );

    // 8. Per-machine rate limit: first real auto-enroll succeeds, second call
    // for the same machine within cooldown is refused by the limiter.
    let rl_agent1 = crate::identity::AgentKeypair::generate().expect("rl1");
    let rl_agent2 = crate::identity::AgentKeypair::generate().expect("rl2");
    let rl_machine = crate::identity::MachineKeypair::generate().expect("rl_m");
    let rl_cert1 = crate::identity::AgentCertificate::issue(&owner, &rl_agent1).expect("c1");
    let rl_cert2 = crate::identity::AgentCertificate::issue(&owner, &rl_agent2).expect("c2");
    agent
        .record_authenticated_machine_binding_for_testing(
            rl_agent1.agent_id(),
            rl_machine.machine_id(),
        )
        .await;
    agent
        .record_authenticated_machine_binding_for_testing(
            rl_agent2.agent_id(),
            rl_machine.machine_id(),
        )
        .await;
    assert!(
        service
            .try_auto_enroll_same_owner(rl_agent1.agent_id(), Some(rl_cert1), &mut limiter)
            .await,
        "first auto-enroll for machine must succeed"
    );
    // Clear the device row directly without creating a tombstone so the second
    // attempt reaches the per-machine cooldown check.
    service
        .store()
        .clear_device_without_tombstone_for_test(&rl_machine.machine_id())
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(rl_agent2.agent_id(), Some(rl_cert2.clone()), &mut limiter)
            .await,
        "second auto-enroll for the same machine within cooldown must be refused"
    );
    assert!(
        !service
            .store()
            .is_enrolled(&rl_machine.machine_id(), &owner.user_id())
            .await
    );
    let mut fresh_limiter = ReannounceLimiter::new(OWNER_AUTO_ENROLL_MIN_INTERVAL);
    assert!(
        service
            .try_auto_enroll_same_owner(rl_agent2.agent_id(), Some(rl_cert2), &mut fresh_limiter)
            .await,
        "same machine succeeds once cooldown limiter is fresh"
    );

    // 9. Already-enrolled machine -> returns false without overwriting enrolled_at_ms.
    let ok_agent = crate::identity::AgentKeypair::generate().expect("ok_agent");
    let ok_machine = crate::identity::MachineKeypair::generate().expect("ok_machine");
    let ok_cert = crate::identity::AgentCertificate::issue(&owner, &ok_agent).expect("ok_cert");
    let orig_ts = 1_700_000_000_000;
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(ok_machine.machine_id(), &owner, orig_ts, None).expect("sign"),
        )
        .await
        .expect("enroll");
    agent
        .record_authenticated_machine_binding_for_testing(
            ok_agent.agent_id(),
            ok_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(ok_agent.agent_id(), Some(ok_cert), &mut limiter)
            .await
    );
    let kept = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == ok_machine.machine_id().0)
        .expect("kept");
    assert_eq!(kept.enrolled_at_ms, orig_ts);
}

#[tokio::test]
async fn same_owner_autolink_no_user_key_does_not_enroll_or_error() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let agent = offline_agent_with_optional_owner(dir.path(), "ownerless", None).await;
    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service starts without user.key");
    let owner = owner_kp(0x35);
    let peer_agent = crate::identity::AgentKeypair::generate().expect("peer");
    let peer_machine = crate::identity::MachineKeypair::generate().expect("machine");
    let cert = crate::identity::AgentCertificate::issue(&owner, &peer_agent).expect("cert");
    agent
        .record_authenticated_machine_binding_for_testing(
            peer_agent.agent_id(),
            peer_machine.machine_id(),
        )
        .await;
    let mut limiter = ReannounceLimiter::new(OWNER_AUTO_ENROLL_MIN_INTERVAL);
    assert!(
        !service
            .try_auto_enroll_same_owner(peer_agent.agent_id(), Some(cert), &mut limiter)
            .await
    );
    assert!(service.store().enrolled_devices().await.is_empty());
}

#[tokio::test]
async fn same_owner_autolink_enroll_if_never_tombstoned_refuses_newer_enrollment_after_tombstone() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let store = OwnerSyncStore::load(dir.path()).await.expect("store");
    let owner = owner_kp(0x37);
    let tomb_machine = machine(0x37);
    let fresh_machine = machine(0x38);

    store.unenroll(&tomb_machine).await.expect("tombstone");
    let newer_ts = now_ms().saturating_add(60_000);
    let newer_enrollment =
        OwnerEnrollment::sign(tomb_machine, &owner, newer_ts, None).expect("sign");

    let err = store
        .enroll_if_never_tombstoned(newer_enrollment.clone())
        .await
        .expect_err(
            "any tombstone must block enroll_if_never_tombstoned even with newer timestamp",
        );
    assert!(matches!(
        err,
        SyncError::EnrollmentTombstoned { machine } if machine == tomb_machine.0
    ));
    assert!(!store.is_enrolled(&tomb_machine, &owner.user_id()).await);

    // Explicit manual re-enrollment still honors newer timestamp.
    store
        .enroll(newer_enrollment)
        .await
        .expect("explicit enroll succeeds");
    assert!(store.is_enrolled(&tomb_machine, &owner.user_id()).await);

    // Never-tombstoned machine succeeds via enroll_if_never_tombstoned.
    let fresh_enrollment =
        OwnerEnrollment::sign(fresh_machine, &owner, now_ms(), None).expect("sign fresh");
    store
        .enroll_if_never_tombstoned(fresh_enrollment)
        .await
        .expect("fresh machine enrolls");
    assert!(store.is_enrolled(&fresh_machine, &owner.user_id()).await);
}

#[tokio::test]
async fn same_owner_autolink_busy_evidence_retries_and_enrolls_when_ready() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x38);
    let agent =
        offline_agent_with_optional_owner(dir.path(), "busy-retry", Some(owner_kp(0x38))).await;

    let peer_agent = crate::identity::AgentKeypair::generate().expect("peer");
    let peer_machine = crate::identity::MachineKeypair::generate().expect("peer machine");
    let cert = crate::identity::AgentCertificate::issue(&owner, &peer_agent).expect("cert");

    let ts = now_ms();
    let mut rec = crate::peer_evidence::record_for_test(&peer_agent, &peer_machine, ts, ts);
    rec.certificate = Some(cert.to_storage_bytes().expect("cert bytes"));
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        agent.agent_id(),
        agent.owner_trust().clone(),
        agent.revocation_set(),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence_store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            ts,
        )
        .expect("open evidence store"),
    );
    evidence_store
        .ingest(rec, crate::peer_evidence::IngestSource::Hello, ts)
        .expect("ingest evidence");
    let (runtime, ready) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
    agent.owner_trust().install_evidence(&runtime);

    // Seed verified cert in discovery cache without creating a binding in
    // authenticated_machine_bindings so try_authority_machine hits Busy evidence.
    agent.identity_discovery_cache().write().await.insert(
        peer_agent.agent_id(),
        discovered_with_cert(&peer_agent, peer_machine.machine_id(), Some(cert)),
    );

    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !service
            .store()
            .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
            .await,
        "while evidence is Busy, machine must not be enrolled yet"
    );

    // Finish startup load without emitting any new cert or binding event.
    ready.cancel();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !service
        .store()
        .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
        .await
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "bounded Busy retry must auto-enroll once evidence becomes ready"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn same_owner_autolink_renews_near_expiry_and_respects_guards_and_manual_enrolment() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x39);
    let agent = offline_agent_with_optional_owner(dir.path(), "renew", Some(owner_kp(0x39))).await;
    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));
    let mut limiter = ReannounceLimiter::new(OWNER_AUTO_ENROLL_MIN_INTERVAL);

    let day_ms = 24 * 60 * 60 * 1000u64;
    let ttl_ms = u64::try_from(AUTO_ENROLL_TTL.as_millis()).expect("ttl fits u64");
    let now = now_ms();

    // 1. Near-expiry auto-enrolment (5d left, inside 7d window) -> renewed to ~now + 30d.
    let near_agent = crate::identity::AgentKeypair::generate().expect("near agent");
    let near_machine = crate::identity::MachineKeypair::generate().expect("near machine");
    let near_cert = crate::identity::AgentCertificate::issue(&owner, &near_agent).expect("cert");
    let old_enrolled_at = now.saturating_sub(25 * day_ms);
    let old_expiry = now.saturating_add(5 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(
                near_machine.machine_id(),
                &owner,
                old_enrolled_at,
                Some(old_expiry),
            )
            .expect("sign near"),
        )
        .await
        .expect("enroll near");
    agent
        .record_authenticated_machine_binding_for_testing(
            near_agent.agent_id(),
            near_machine.machine_id(),
        )
        .await;
    assert!(
        service
            .try_auto_enroll_same_owner(near_agent.agent_id(), Some(near_cert), &mut limiter)
            .await,
        "near-expiry auto-enrolment must renew"
    );
    let renewed = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == near_machine.machine_id().0)
        .expect("renewed row");
    assert!(renewed.enrolled_at_ms >= now);
    assert_eq!(
        renewed.expires_at_ms,
        Some(renewed.enrolled_at_ms.saturating_add(ttl_ms))
    );

    // 2. Far-from-expiry auto-enrolment (20d left, outside 7d window) -> not renewed.
    let far_agent = crate::identity::AgentKeypair::generate().expect("far agent");
    let far_machine = crate::identity::MachineKeypair::generate().expect("far machine");
    let far_cert = crate::identity::AgentCertificate::issue(&owner, &far_agent).expect("cert");
    let far_enrolled_at = now.saturating_sub(10 * day_ms);
    let far_expiry = now.saturating_add(20 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(
                far_machine.machine_id(),
                &owner,
                far_enrolled_at,
                Some(far_expiry),
            )
            .expect("sign far"),
        )
        .await
        .expect("enroll far");
    agent
        .record_authenticated_machine_binding_for_testing(
            far_agent.agent_id(),
            far_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(far_agent.agent_id(), Some(far_cert), &mut limiter)
            .await
    );
    let far_kept = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == far_machine.machine_id().0)
        .expect("far kept");
    assert_eq!(far_kept.enrolled_at_ms, far_enrolled_at);
    assert_eq!(far_kept.expires_at_ms, Some(far_expiry));

    // 3. Manual indefinite enrolment (expires_at_ms = None) -> semantics preserved.
    let manual_agent = crate::identity::AgentKeypair::generate().expect("manual agent");
    let manual_machine = crate::identity::MachineKeypair::generate().expect("manual machine");
    let manual_cert =
        crate::identity::AgentCertificate::issue(&owner, &manual_agent).expect("cert");
    let manual_ts = now.saturating_sub(40 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(manual_machine.machine_id(), &owner, manual_ts, None)
                .expect("sign manual"),
        )
        .await
        .expect("enroll manual");
    agent
        .record_authenticated_machine_binding_for_testing(
            manual_agent.agent_id(),
            manual_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(manual_agent.agent_id(), Some(manual_cert), &mut limiter)
            .await
    );
    let manual_kept = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == manual_machine.machine_id().0)
        .expect("manual kept");
    assert_eq!(manual_kept.enrolled_at_ms, manual_ts);
    assert_eq!(manual_kept.expires_at_ms, None);

    // 4. Already pinned to cert.not_after inside renew window -> must not extend or churn.
    let short_agent = crate::identity::AgentKeypair::generate().expect("short agent");
    let short_machine = crate::identity::MachineKeypair::generate().expect("short machine");
    let short_not_after_secs = (now / 1000) + (2 * 24 * 60 * 60);
    let short_cert = crate::identity::AgentCertificate::issue_with_expiry(
        &owner,
        &short_agent,
        Some(short_not_after_secs),
    )
    .expect("short cert");
    let short_enrolled_at = now.saturating_sub(5 * day_ms);
    let short_expiry = short_not_after_secs.saturating_mul(1000);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(
                short_machine.machine_id(),
                &owner,
                short_enrolled_at,
                Some(short_expiry),
            )
            .expect("sign short"),
        )
        .await
        .expect("enroll short");
    agent
        .record_authenticated_machine_binding_for_testing(
            short_agent.agent_id(),
            short_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(short_agent.agent_id(), Some(short_cert), &mut limiter)
            .await
    );
    let short_kept = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == short_machine.machine_id().0)
        .expect("short kept");
    assert_eq!(short_kept.enrolled_at_ms, short_enrolled_at);
    assert_eq!(short_kept.expires_at_ms, Some(short_expiry));

    // 5. Revoked machine with near-expiry enrolment -> must NOT renew.
    let rev_agent = crate::identity::AgentKeypair::generate().expect("rev agent");
    let rev_machine = crate::identity::MachineKeypair::generate().expect("rev machine");
    let rev_cert = crate::identity::AgentCertificate::issue(&owner, &rev_agent).expect("cert");
    let rev_enrolled_at = now.saturating_sub(28 * day_ms);
    let rev_expiry = now.saturating_add(2 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(
                rev_machine.machine_id(),
                &owner,
                rev_enrolled_at,
                Some(rev_expiry),
            )
            .expect("sign rev"),
        )
        .await
        .expect("enroll rev");
    agent
        .record_authenticated_machine_binding_for_testing(
            rev_agent.agent_id(),
            rev_machine.machine_id(),
        )
        .await;
    let rev_rec = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(rev_machine.machine_id()),
        rev_machine.public_key(),
        rev_machine.secret_key(),
        now / 1000,
        None,
    )
    .expect("revocation");
    agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev_rec, None)
        .expect("insert rev");
    assert!(
        !service
            .try_auto_enroll_same_owner(rev_agent.agent_id(), Some(rev_cert), &mut limiter)
            .await
    );
    let rev_kept = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == rev_machine.machine_id().0)
        .expect("rev kept");
    assert_eq!(rev_kept.enrolled_at_ms, rev_enrolled_at);
    assert_eq!(rev_kept.expires_at_ms, Some(rev_expiry));

    // 6. Tombstoned machine -> must NOT renew even if manually re-enrolled near expiry.
    let tomb_agent = crate::identity::AgentKeypair::generate().expect("tomb agent");
    let tomb_machine = crate::identity::MachineKeypair::generate().expect("tomb machine");
    let tomb_cert = crate::identity::AgentCertificate::issue(&owner, &tomb_agent).expect("cert");
    service
        .store()
        .unenroll(&tomb_machine.machine_id())
        .await
        .expect("tombstone");
    let tomb_enrolled_at = now.saturating_add(1_000);
    let tomb_expiry = now.saturating_add(2 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(
                tomb_machine.machine_id(),
                &owner,
                tomb_enrolled_at,
                Some(tomb_expiry),
            )
            .expect("sign tomb manual"),
        )
        .await
        .expect("manual enroll after tombstone");
    agent
        .record_authenticated_machine_binding_for_testing(
            tomb_agent.agent_id(),
            tomb_machine.machine_id(),
        )
        .await;
    assert!(
        !service
            .try_auto_enroll_same_owner(tomb_agent.agent_id(), Some(tomb_cert), &mut limiter)
            .await
    );
    let tomb_kept = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == tomb_machine.machine_id().0)
        .expect("tomb kept");
    assert_eq!(tomb_kept.enrolled_at_ms, tomb_enrolled_at);
    assert_eq!(tomb_kept.expires_at_ms, Some(tomb_expiry));
}

#[tokio::test]
async fn same_owner_autolink_periodic_sweep_renews_near_expiry_and_re_enrolls_expired_without_events(
) {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x3A);
    let agent =
        offline_agent_with_optional_owner(dir.path(), "periodic-sweep", Some(owner_kp(0x3A))).await;
    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));

    let day_ms = 24 * 60 * 60 * 1000u64;
    let now = now_ms();

    // Peer A: starts healthy (far from expiry), then ages into near-expiry without new events.
    let peer_a = crate::identity::AgentKeypair::generate().expect("peer A");
    let machine_a = crate::identity::MachineKeypair::generate().expect("machine A");
    let cert_a = crate::identity::AgentCertificate::issue(&owner, &peer_a).expect("cert A");
    let init_a_ts = now.saturating_sub(25 * day_ms);
    let init_a_exp = now.saturating_add(20 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(machine_a.machine_id(), &owner, init_a_ts, Some(init_a_exp))
                .expect("sign A init"),
        )
        .await
        .expect("enroll A init");

    // Peer B: starts healthy, then expires without new events.
    let peer_b = crate::identity::AgentKeypair::generate().expect("peer B");
    let machine_b = crate::identity::MachineKeypair::generate().expect("machine B");
    let cert_b = crate::identity::AgentCertificate::issue(&owner, &peer_b).expect("cert B");
    let init_b_ts = now.saturating_sub(31 * day_ms);
    let init_b_exp = now.saturating_add(20 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(machine_b.machine_id(), &owner, init_b_ts, Some(init_b_exp))
                .expect("sign B init"),
        )
        .await
        .expect("enroll B init");

    // Peer C: revoked machine, near-expiry enrolment -> periodic sweep must leave it untouched.
    let peer_c = crate::identity::AgentKeypair::generate().expect("peer C");
    let machine_c = crate::identity::MachineKeypair::generate().expect("machine C");
    let cert_c = crate::identity::AgentCertificate::issue(&owner, &peer_c).expect("cert C");
    let rev_c = crate::revocation::RevocationRecord::sign(
        crate::revocation::RevokedSubject::Machine(machine_c.machine_id()),
        machine_c.public_key(),
        machine_c.secret_key(),
        now / 1000,
        None,
    )
    .expect("rev C");
    agent
        .revocation_set()
        .write()
        .await
        .verify_and_insert(rev_c, None)
        .expect("insert rev C");
    let init_c_ts = now.saturating_sub(28 * day_ms);
    let init_c_exp = now.saturating_add(2 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(machine_c.machine_id(), &owner, init_c_ts, Some(init_c_exp))
                .expect("sign C init"),
        )
        .await
        .expect("enroll C init");

    // Seed discovery cache and bindings directly without emitting cert or binding events.
    {
        let cache_arc = agent.identity_discovery_cache();
        let mut cache = cache_arc.write().await;
        cache.insert(
            peer_a.agent_id(),
            discovered_with_cert(&peer_a, machine_a.machine_id(), Some(cert_a)),
        );
        cache.insert(
            peer_b.agent_id(),
            discovered_with_cert(&peer_b, machine_b.machine_id(), Some(cert_b)),
        );
        cache.insert(
            peer_c.agent_id(),
            discovered_with_cert(&peer_c, machine_c.machine_id(), Some(cert_c)),
        );
    }
    let bindings = agent.owner_trust().authenticated_bindings();
    crate::dm_inbox::record_authenticated_machine_binding(
        bindings,
        peer_a.agent_id(),
        machine_a.machine_id(),
        now / 1000,
    )
    .await;
    crate::dm_inbox::record_authenticated_machine_binding(
        bindings,
        peer_b.agent_id(),
        machine_b.machine_id(),
        now / 1000,
    )
    .await;
    crate::dm_inbox::record_authenticated_machine_binding(
        bindings,
        peer_c.agent_id(),
        machine_c.machine_id(),
        now / 1000,
    )
    .await;

    // Respawn the auto-enrol task with a fast sweep interval and let the startup sweep settle.
    service
        .respawn_same_owner_auto_enroll_for_test(Duration::from_millis(60))
        .await;
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Advance stored enrollments to near-expiry (A) and past-expiry (B) without any events.
    let near_a_ts = now.saturating_sub(24 * day_ms);
    let near_a_exp = now.saturating_add(2 * day_ms);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(machine_a.machine_id(), &owner, near_a_ts, Some(near_a_exp))
                .expect("sign A near"),
        )
        .await
        .expect("enroll A near");

    let expired_b_ts = now.saturating_sub(30 * day_ms);
    let expired_b_exp = now.saturating_sub(2 * 60 * 60 * 1000);
    service
        .store()
        .enroll(
            OwnerEnrollment::sign(
                machine_b.machine_id(),
                &owner,
                expired_b_ts,
                Some(expired_b_exp),
            )
            .expect("sign B expired"),
        )
        .await
        .expect("enroll B expired");
    assert!(
        !service
            .store()
            .is_enrolled(&machine_b.machine_id(), &owner.user_id())
            .await,
        "peer B must be expired before periodic sweep ticks"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let devices = service.store().enrolled_devices().await;
        let row_a = devices
            .iter()
            .find(|e| e.machine_id == machine_a.machine_id().0);
        let row_b = devices
            .iter()
            .find(|e| e.machine_id == machine_b.machine_id().0);
        let a_renewed = row_a
            .and_then(|e| e.expires_at_ms)
            .is_some_and(|exp| exp > now.saturating_add(20 * day_ms));
        let b_enrolled = service
            .store()
            .is_enrolled(&machine_b.machine_id(), &owner.user_id())
            .await
            && row_b
                .and_then(|e| e.expires_at_ms)
                .is_some_and(|exp| exp > now.saturating_add(20 * day_ms));
        if a_renewed && b_enrolled {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "periodic sweep must renew near-expiry and re-enroll expired machines without new events"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let row_c = service
        .store()
        .enrolled_devices()
        .await
        .into_iter()
        .find(|e| e.machine_id == machine_c.machine_id().0)
        .expect("row C");
    assert_eq!(row_c.enrolled_at_ms, init_c_ts);
    assert_eq!(row_c.expires_at_ms, Some(init_c_exp));
}

#[tokio::test]
async fn same_owner_autolink_foreign_certs_do_not_starve_busy_retry_queue() {
    let dir = tempfile::tempdir().expect("tmpdir");
    let owner = owner_kp(0x3B);
    let foreign_owner = owner_kp(0x3C);
    let agent =
        offline_agent_with_optional_owner(dir.path(), "foreign-busy", Some(owner_kp(0x3B))).await;

    let peer_agent = crate::identity::AgentKeypair::generate().expect("peer");
    let peer_machine = crate::identity::MachineKeypair::generate().expect("peer machine");
    let peer_cert = crate::identity::AgentCertificate::issue(&owner, &peer_agent).expect("cert");

    let ts = now_ms();
    let mut rec = crate::peer_evidence::record_for_test(&peer_agent, &peer_machine, ts, ts);
    rec.certificate = Some(peer_cert.to_storage_bytes().expect("cert bytes"));
    let policy = Arc::new(crate::peer_evidence::RuntimePolicy::new(
        agent.agent_id(),
        agent.owner_trust().clone(),
        agent.revocation_set(),
    ));
    policy.set_groups(Arc::new(|_| Some(true)));
    let evidence_store = Arc::new(
        crate::peer_evidence::PeerEvidenceStore::open(
            dir.path(),
            crate::peer_evidence::EvidenceConfig::default(),
            policy,
            ts,
        )
        .expect("open evidence store"),
    );
    evidence_store
        .ingest(rec, crate::peer_evidence::IngestSource::Hello, ts)
        .expect("ingest evidence");
    let (runtime, ready) =
        crate::peer_evidence::EvidenceRuntime::loading_store_for_test(evidence_store);
    agent.owner_trust().install_evidence(&runtime);

    // Populate >64 foreign certs plus 1 genuine same-owner cert in the discovery cache.
    let mut foreign_machines = Vec::with_capacity(80);
    {
        let cache_arc = agent.identity_discovery_cache();
        let mut cache = cache_arc.write().await;
        for _ in 0..80 {
            let f_agent = crate::identity::AgentKeypair::generate().expect("foreign agent");
            let f_machine = crate::identity::MachineKeypair::generate().expect("foreign machine");
            let f_cert =
                crate::identity::AgentCertificate::issue(&foreign_owner, &f_agent).expect("f cert");
            foreign_machines.push(f_machine.machine_id());
            cache.insert(
                f_agent.agent_id(),
                discovered_with_cert(&f_agent, f_machine.machine_id(), Some(f_cert)),
            );
        }
        cache.insert(
            peer_agent.agent_id(),
            discovered_with_cert(&peer_agent, peer_machine.machine_id(), Some(peer_cert)),
        );
    }

    let service = OwnerSyncService::new(Arc::clone(&agent), &dir.path().join("sync"))
        .await
        .expect("service");
    agent.install_owner_device_store(Arc::clone(service.store()));

    let mut limiter = ReannounceLimiter::new(OWNER_AUTO_ENROLL_MIN_INTERVAL);
    let busy = service
        .sweep_same_owner_auto_enroll_for_test(&mut limiter)
        .await;
    assert_eq!(
        busy,
        vec![peer_agent.agent_id()],
        "foreign certs must skip early and never enter the Busy retry queue"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !service
            .store()
            .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
            .await
    );

    // Finish startup load: the queued same-owner peer must still retry and enrol.
    ready.cancel();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !service
        .store()
        .is_enrolled(&peer_machine.machine_id(), &owner.user_id())
        .await
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "same-owner peer must not be starved from pending_busy by foreign certs"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    for f_machine in &foreign_machines {
        assert!(
            !service
                .store()
                .is_enrolled(f_machine, &owner.user_id())
                .await
        );
    }
}
