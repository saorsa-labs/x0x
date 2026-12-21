#![cfg(test)]
//! #2454: the delivery state of locally-sent DM rows.

use super::*;
use rusqlite::OptionalExtension;

const REQUEST: [u8; 16] = [0x24; 16];

fn outbound(request_id: [u8; 16], text: &str) -> HistoryRecord {
    HistoryRecord {
        msg_id: HistoryRecord::compute_local_send_msg_id(&request_id, text.as_bytes()),
        scope: Scope::Dm("cd".repeat(32)),
        author_agent: Some("ab".repeat(32)),
        author_machine: None,
        author_pubkey: None,
        sent_at_ms: 1_000,
        seen_at_ms: 1_000,
        direction: Direction::Outbound,
        content_type: "text/plain".into(),
        payload: text.as_bytes().to_vec(),
        signed_artifact: None,
        signature: None,
        sig_context: None,
        provenance: Provenance::LocalSend,
        replace_key: None,
        thread_root: None,
        thread_parent: None,
        ingress_sender_agent: None,
        logical_request_id: None,
    }
}

fn inbound(text: &str) -> HistoryRecord {
    HistoryRecord {
        msg_id: HistoryRecord::compute_msg_id(None, text.as_bytes()),
        direction: Direction::Inbound,
        provenance: Provenance::LocalAppDecrypt,
        ..outbound(REQUEST, text)
    }
}

fn state(store: &Store, record: &HistoryRecord) -> Option<DmDeliveryState> {
    store
        .dm_delivery_states(&[record.msg_id])
        .unwrap()
        .get(&record.msg_id)
        .copied()
}

fn rows(store: &Store) -> usize {
    store.query(&HistoryQuery::default()).unwrap().len()
}

fn send(store: &Store, record: &HistoryRecord) -> OutboundDmInsert {
    store
        .insert_outbound_dm(record, REQUEST, OutboundDmWrite::Attempt)
        .unwrap()
}

fn queue(store: &Store, record: &HistoryRecord) -> OutboundDmInsert {
    store
        .insert_outbound_dm(record, REQUEST, OutboundDmWrite::Queue)
        .unwrap()
}

fn advance(store: &Store, next: DmDeliveryState) -> usize {
    store.advance_dm_delivery(REQUEST, None, next).unwrap()
}

fn raw_state(path: &std::path::Path, record: &HistoryRecord) -> Option<String> {
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT state FROM history_dm_delivery WHERE history_msg_id = ?1",
            rusqlite::params![&record.msg_id[..]],
            |r| r.get(0),
        )
        .optional()
        .unwrap()
}

#[test]
fn transitions_follow_the_approved_table() {
    use DmDeliveryState::*;
    let all = [
        Pending,
        PendingApproval,
        AckUnknown,
        Delivered,
        Expired,
        Failed,
    ];
    for next in all {
        let expected = (next != Pending).then_some(next);
        assert_eq!(DmDeliveryState::advance(Pending, next), expected);
    }
    assert_eq!(
        DmDeliveryState::advance(AckUnknown, Delivered),
        Some(Delivered)
    );
    assert_eq!(
        DmDeliveryState::advance(AckUnknown, PendingApproval),
        Some(PendingApproval)
    );
    assert_eq!(DmDeliveryState::advance(AckUnknown, Expired), Some(Expired));
    assert_eq!(DmDeliveryState::advance(AckUnknown, Failed), None);
    assert_eq!(DmDeliveryState::advance(AckUnknown, Pending), None);
    assert_eq!(
        DmDeliveryState::advance(PendingApproval, Delivered),
        Some(Delivered)
    );
    for weaker in [Pending, PendingApproval, AckUnknown, Expired, Failed] {
        assert_eq!(DmDeliveryState::advance(PendingApproval, weaker), None);
        assert_eq!(DmDeliveryState::advance(Expired, weaker), None);
        assert_eq!(DmDeliveryState::advance(Failed, weaker), None);
    }
    for next in all {
        assert_eq!(DmDeliveryState::advance(Delivered, next), None);
    }
    for write in [OutboundDmWrite::Attempt, OutboundDmWrite::Queue] {
        assert_eq!(DmDeliveryState::on_write(Some(Delivered), write), Delivered);
        assert_eq!(DmDeliveryState::on_write(None, write), Pending);
    }
    for current in [Pending, PendingApproval, AckUnknown, Expired, Failed] {
        assert_eq!(
            DmDeliveryState::on_write(Some(current), OutboundDmWrite::Attempt),
            Pending
        );
        assert_eq!(
            DmDeliveryState::on_write(Some(current), OutboundDmWrite::Queue),
            current,
            "queueing never changes a state"
        );
    }
    for value in all {
        assert_eq!(DmDeliveryState::parse(value.as_str()), Some(value));
    }
}

#[test]
fn ack_timeout_then_late_ack_moves_one_row_to_delivered() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("history.db")).unwrap();
    let row = outbound(REQUEST, "timed out but delivered");

    assert_eq!(send(&store, &row), OutboundDmInsert::Created);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Pending));

    advance(&store, DmDeliveryState::AckUnknown);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::AckUnknown));

    advance(&store, DmDeliveryState::Delivered);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Delivered));
    assert_eq!(rows(&store), 1);

    advance(&store, DmDeliveryState::Expired);
    assert_eq!(
        state(&store, &row),
        Some(DmDeliveryState::Delivered),
        "delivered is final"
    );
}

#[test]
fn resend_with_the_same_logical_id_updates_the_same_row() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("history.db")).unwrap();
    let row = outbound(REQUEST, "retried");

    send(&store, &row);
    advance(&store, DmDeliveryState::Failed);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Failed));

    let again = HistoryRecord {
        sent_at_ms: 2_000,
        seen_at_ms: 2_000,
        ..row.clone()
    };
    assert_eq!(send(&store, &again), OutboundDmInsert::Existing);
    assert_eq!(rows(&store), 1, "a retry never adds a second row");
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Pending));
    let stored = store.get_by_msg_id(row.msg_id).unwrap().unwrap();
    assert_eq!(
        stored.record.seen_at_ms, 1_000,
        "the update keeps the original row"
    );

    advance(&store, DmDeliveryState::Delivered);
    send(&store, &again);
    assert_eq!(
        state(&store, &row),
        Some(DmDeliveryState::Delivered),
        "a resend does not hide a proven delivery"
    );
}

#[test]
fn queued_send_reads_expired_and_late_ack_reads_delivered() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("history.db")).unwrap();
    let row = outbound(REQUEST, "queued");
    assert_eq!(queue(&store, &row), OutboundDmInsert::Created);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Pending));
    advance(&store, DmDeliveryState::Expired);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Expired));
    advance(&store, DmDeliveryState::Failed);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Expired));
    advance(&store, DmDeliveryState::Delivered);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::Delivered));
}

/// Review A: a queue write that lands after the outbox settled the send
/// never moves the row back to `pending`.
#[test]
fn a_queue_write_never_downgrades_a_settled_row() {
    for settled in [DmDeliveryState::Expired, DmDeliveryState::Failed] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("history.db")).unwrap();
        let row = outbound(REQUEST, "settled first");
        queue(&store, &row);
        advance(&store, settled);
        assert_eq!(queue(&store, &row), OutboundDmInsert::Existing);
        assert_eq!(state(&store, &row), Some(settled));
    }
}

/// Review C: a send that reuses a logical id with other bytes writes no
/// row and does not touch the original row, in flight or settled.
#[test]
fn a_conflicting_logical_id_leaves_the_original_row_alone() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("history.db")).unwrap();
    let original = outbound(REQUEST, "original bytes");
    let conflicting = outbound(REQUEST, "other bytes");
    send(&store, &original);

    assert_eq!(send(&store, &conflicting), OutboundDmInsert::Conflict);
    assert_eq!(queue(&store, &conflicting), OutboundDmInsert::Conflict);
    assert_eq!(rows(&store), 1, "no row for the refused duplicate");
    assert_eq!(state(&store, &conflicting), None);

    // What the send funnel reports for the refused duplicate.
    assert_eq!(
        store
            .advance_dm_delivery(REQUEST, Some(conflicting.msg_id), DmDeliveryState::Failed)
            .unwrap(),
        0
    );
    assert_eq!(
        state(&store, &original),
        Some(DmDeliveryState::Pending),
        "the in-flight original stays pending"
    );
}

/// Review F: a state string this build does not know reads as unknown and
/// is never overwritten.
#[test]
fn an_unknown_future_state_reads_null_and_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    let row = outbound(REQUEST, "from a newer build");
    send(&Store::open(&path).unwrap(), &row);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE history_dm_delivery SET state = 'cancelled' WHERE history_msg_id = ?1",
            rusqlite::params![&row.msg_id[..]],
        )
        .unwrap();

    let store = Store::open(&path).unwrap();
    assert_eq!(state(&store, &row), None);
    send(&store, &row);
    queue(&store, &row);
    for next in [
        DmDeliveryState::AckUnknown,
        DmDeliveryState::Delivered,
        DmDeliveryState::Failed,
    ] {
        assert_eq!(advance(&store, next), 0);
    }
    drop(store);
    assert_eq!(raw_state(&path, &row).as_deref(), Some("cancelled"));
}

#[test]
fn removing_a_refused_queued_row_removes_its_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    let store = Store::open(&path).unwrap();
    let row = outbound(REQUEST, "refused by the queue");
    queue(&store, &row);
    assert_eq!(store.remove_outbound_dm(row.msg_id).unwrap(), 1);
    assert_eq!(rows(&store), 0);

    let peer_row = inbound("not ours to remove");
    store.insert(&peer_row).unwrap();
    assert_eq!(store.remove_outbound_dm(peer_row.msg_id).unwrap(), 0);
    assert_eq!(rows(&store), 1);
    drop(store);
    assert_eq!(raw_state(&path, &row), None);
}

/// Round-2 review: a row another send of the same bytes has settled is not
/// removed by a refused queue write.
#[test]
fn removing_a_queued_row_keeps_a_settled_row() {
    for settled in [
        DmDeliveryState::AckUnknown,
        DmDeliveryState::Delivered,
        DmDeliveryState::Expired,
        DmDeliveryState::Failed,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("history.db")).unwrap();
        let row = outbound(REQUEST, "settled by a direct send");
        queue(&store, &row);
        advance(&store, settled);
        assert_eq!(store.remove_outbound_dm(row.msg_id).unwrap(), 0);
        assert_eq!(rows(&store), 1);
        assert_eq!(state(&store, &row), Some(settled));
    }
}

#[test]
fn inbound_rows_and_unknown_requests_carry_no_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("history.db")).unwrap();
    let row = inbound("hello from a peer");
    store.insert(&row).unwrap();
    assert_eq!(advance(&store, DmDeliveryState::Delivered), 0);
    assert_eq!(state(&store, &row), None);
}

/// A database from before #2454 has no `history_dm_delivery`. It opens
/// unchanged, its rows read as unknown, and the first outbound DM adds the
/// table. Deleting a row through any writer removes its state.
#[test]
fn a_pre_2454_database_opens_and_migrates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    let old = outbound([0x01; 16], "sent by an older daemon");
    let side_table = |path: &std::path::Path| -> i64 {
        rusqlite::Connection::open(path)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master \
                 WHERE name LIKE '%dm_delivery%' AND name NOT LIKE 'sqlite_%'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };
    {
        let store = Store::open(&path).unwrap();
        store.insert(&old).unwrap();
    }
    assert_eq!(side_table(&path), 0, "an open alone adds no schema object");

    let store = Store::open(&path).unwrap();
    assert_eq!(state(&store, &old), None, "an old row reads as unknown");
    assert_eq!(
        store
            .advance_dm_delivery([0x01; 16], None, DmDeliveryState::Delivered)
            .unwrap(),
        0
    );
    let new = outbound(REQUEST, "sent by this daemon");
    send(&store, &new);
    assert_eq!(state(&store, &new), Some(DmDeliveryState::Pending));
    let second = outbound([0x02; 16], "second send skips the DDL");
    store
        .insert_outbound_dm(&second, [0x02; 16], OutboundDmWrite::Attempt)
        .unwrap();
    assert_eq!(state(&store, &second), Some(DmDeliveryState::Pending));
    drop(store);
    assert_eq!(side_table(&path), 3, "table, index and trigger");

    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "DELETE FROM history WHERE msg_id = ?1",
        rusqlite::params![&new.msg_id[..]],
    )
    .unwrap();
    let left: i64 = conn
        .query_row("SELECT COUNT(*) FROM history_dm_delivery", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 1, "the trigger removes a state with its row");
}

/// Under `dm_recording = "ephemeral"` a sent or queued DM writes no row and
/// no state.
#[tokio::test]
async fn ephemeral_dm_policy_writes_no_row_and_no_state() {
    let dir = tempfile::tempdir().unwrap();
    let service = HistoryService::start(
        &HistoryConfig {
            enabled: true,
            db_path: Some(dir.path().join("history.db")),
            dm_recording: DmRecording::Ephemeral,
            ..HistoryConfig::default()
        },
        dir.path(),
    )
    .unwrap();
    let handle = service.handle();
    let row = outbound(REQUEST, "ephemeral words");
    let queued = outbound([0x07; 16], "ephemeral queued words");
    handle.record_outbound_dm(row.clone(), REQUEST, OutboundDmWrite::Attempt);
    assert_eq!(
        handle
            .record_queued_dm(queued.clone(), [0x07; 16])
            .await
            .unwrap(),
        None
    );
    handle.mirror_dm_delivery(REQUEST, None, DmDeliveryState::Delivered);
    drop(handle);
    assert!(service.shutdown().await);

    let store = Store::open(&dir.path().join("history.db")).unwrap();
    assert_eq!(rows(&store), 0);
    assert_eq!(state(&store, &row), None);
    assert_eq!(state(&store, &queued), None);
}

/// The handle orders a state change after the row it updates, and a queued
/// row has committed when `record_queued_dm` returns.
#[tokio::test]
async fn handle_writes_the_row_before_its_state_change() {
    let dir = tempfile::tempdir().unwrap();
    let service = HistoryService::start(
        &HistoryConfig {
            enabled: true,
            db_path: Some(dir.path().join("history.db")),
            ..HistoryConfig::default()
        },
        dir.path(),
    )
    .unwrap();
    let handle = service.handle();
    let row = outbound(REQUEST, "ordered");
    handle.record_outbound_dm(row.clone(), REQUEST, OutboundDmWrite::Attempt);
    handle.mirror_dm_delivery(REQUEST, Some(row.msg_id), DmDeliveryState::AckUnknown);

    let queued = outbound([0x08; 16], "queued and committed");
    assert_eq!(
        handle
            .record_queued_dm(queued.clone(), [0x08; 16])
            .await
            .unwrap(),
        Some(OutboundDmInsert::Created)
    );
    assert_eq!(
        state(handle.store(), &queued),
        Some(DmDeliveryState::Pending),
        "committed before the queue sees the send"
    );
    drop(handle);
    assert!(service.shutdown().await);

    let store = Store::open(&dir.path().join("history.db")).unwrap();
    assert_eq!(rows(&store), 2);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::AckUnknown));
}

#[test]
fn pending_approval_persists_and_later_delivered_wins() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("history.db");
    let store = Store::open(&db).unwrap();
    let row = outbound(REQUEST, "held for approval");

    assert_eq!(send(&store, &row), OutboundDmInsert::Created);
    assert_eq!(advance(&store, DmDeliveryState::PendingApproval), 1);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::PendingApproval));

    // Non-delivery outcomes must not clobber PendingApproval.
    assert_eq!(advance(&store, DmDeliveryState::Failed), 0);
    assert_eq!(advance(&store, DmDeliveryState::Expired), 0);
    assert_eq!(state(&store, &row), Some(DmDeliveryState::PendingApproval));

    // Reopening from disk preserves PendingApproval and lets a late ACK win.
    drop(store);
    assert_eq!(raw_state(&db, &row).as_deref(), Some("pending_approval"));
    let reopened = Store::open(&db).unwrap();
    assert_eq!(
        state(&reopened, &row),
        Some(DmDeliveryState::PendingApproval)
    );
    assert_eq!(advance(&reopened, DmDeliveryState::Delivered), 1);
    assert_eq!(state(&reopened, &row), Some(DmDeliveryState::Delivered));
    assert_eq!(advance(&reopened, DmDeliveryState::PendingApproval), 0);
    assert_eq!(state(&reopened, &row), Some(DmDeliveryState::Delivered));
}
