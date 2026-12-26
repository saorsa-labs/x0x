//! SQLite persistence for the knock queue (`connect_requests.db`).
//!
//! [`ConnectRequestQueue`](super::ConnectRequestQueue) decides in memory and
//! hands this store a list of [`Change`]s, which commit in one transaction. No
//! block list is stored here: the contact store and the revocation set own it.

use std::path::Path;

use rusqlite::{params, Connection, Transaction, TransactionBehavior};

use super::{
    decode_v3_card_link, ConnectRequest, KnockKey, OutboundKnock, OwedReply, PendingConnectRequest,
    Subject, DAY_SECS,
};
use crate::identity::{AgentId, UserId};

/// SQLite filename under `<data_dir>/`.
pub const CONNECT_REQUESTS_DB_FILE: &str = "connect_requests.db";

const SCHEMA_VERSION: i64 = 1;

const PRAGMA_SQL: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
";

const SCHEMA_SQL: &str = "
CREATE TABLE pending (
    agent_id BLOB PRIMARY KEY NOT NULL,
    owner_id BLOB,
    request BLOB NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX idx_pending_expires ON pending (expires_at);
CREATE TABLE seen (
    agent_id BLOB NOT NULL,
    request_id BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, request_id)
);
CREATE INDEX idx_seen_expires ON seen (expires_at);
CREATE TABLE suppressions (
    kind TEXT NOT NULL CHECK (kind IN ('agent', 'owner')),
    id BLOB NOT NULL,
    until INTEGER NOT NULL,
    PRIMARY KEY (kind, id)
);
CREATE TABLE sender_hits (
    agent_id BLOB NOT NULL,
    hit_at INTEGER NOT NULL
);
CREATE INDEX idx_sender_hits_agent ON sender_hits (agent_id);
CREATE INDEX idx_sender_hits_at ON sender_hits (hit_at);
CREATE TABLE outbound (
    agent_id BLOB NOT NULL,
    request_id BLOB NOT NULL,
    owner_id BLOB,
    knock_digest BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    reply_until INTEGER NOT NULL,
    consumed_at INTEGER,
    PRIMARY KEY (agent_id, request_id)
);
CREATE TABLE owed_replies (
    agent_id BLOB NOT NULL,
    request_id BLOB NOT NULL,
    knock_digest BLOB NOT NULL,
    accepted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL,
    last_attempt_at INTEGER,
    PRIMARY KEY (agent_id, request_id)
);
";

/// Failure to open, read or write `connect_requests.db`.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("prepare connect_requests.db: {0}")]
    Io(#[from] std::io::Error),
    #[error("connect_requests.db: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("encode knock for connect_requests.db: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("connect_requests.db has unsupported schema version {0}")]
    UnsupportedSchema(i64),
}

/// One state change, applied to SQLite and then to the in-memory state.
#[derive(Debug)]
pub(super) enum Change {
    PutPending(Box<PendingConnectRequest>),
    DeletePending([u8; 32]),
    PutSeen {
        key: KnockKey,
        expires_at: u64,
    },
    DeleteSeen(KnockKey),
    PutHit {
        sender: [u8; 32],
        at: u64,
    },
    DeleteHits([u8; 32]),
    Suppress {
        subject: Subject,
        until: u64,
    },
    PutOutbound(OutboundKnock),
    DeleteOutbound(KnockKey),
    /// Marks every live outbound knock to `target` as used.
    ConsumeOutbound {
        target: [u8; 32],
        at: u64,
    },
    PutOwedReply(OwedReply),
    DeleteOwedReply(KnockKey),
    /// Deletes the pending knock from, and the outbound knocks and owed replies
    /// to, one agent.
    PurgeAgent([u8; 32]),
}

#[derive(Debug)]
pub(super) struct ConnectRequestStore {
    conn: Connection,
}

impl ConnectRequestStore {
    /// Opens or creates `path` (`0600` on Unix), refusing a newer schema.
    pub(super) fn open(path: &Path) -> Result<Self, StoreError> {
        crate::secret_file::prepare_sqlite_secret_file(path)?;
        let mut conn = Connection::open(path)?;
        crate::secret_file::tighten_sqlite_sidecars(path);
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version != 0 && version != SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchema(version));
        }
        conn.execute_batch(PRAGMA_SQL)?;
        if version == 0 {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(SCHEMA_SQL)?;
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
            tx.commit()?;
        }
        crate::secret_file::tighten_sqlite_sidecars(path);
        Ok(Self { conn })
    }

    /// Commits `changes` and deletes rows expired at `now_secs`, atomically.
    pub(super) fn commit(&mut self, changes: &[Change], now_secs: u64) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        delete_expired(&tx, now_secs)?;
        for change in changes {
            write_change(&tx, change)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reads the stored state as the changes that rebuild it.
    pub(super) fn load(&self) -> Result<Vec<Change>, StoreError> {
        let mut changes = Vec::new();
        self.load_pending(&mut changes)?;
        self.load_rows(
            &mut changes,
            "SELECT agent_id, request_id, expires_at FROM seen",
            |row| {
                Ok(Change::PutSeen {
                    key: (row.get(0)?, row.get(1)?),
                    expires_at: from_i64(row.get(2)?),
                })
            },
        )?;
        self.load_rows(
            &mut changes,
            "SELECT kind = 'owner', id, until FROM suppressions",
            |row| {
                let id = row.get(1)?;
                Ok(Change::Suppress {
                    subject: if row.get(0)? {
                        Subject::Owner(id)
                    } else {
                        Subject::Agent(id)
                    },
                    until: from_i64(row.get(2)?),
                })
            },
        )?;
        self.load_rows(
            &mut changes,
            "SELECT agent_id, hit_at FROM sender_hits ORDER BY rowid",
            |row| {
                Ok(Change::PutHit {
                    sender: row.get(0)?,
                    at: from_i64(row.get(1)?),
                })
            },
        )?;
        self.load_rows(
            &mut changes,
            "SELECT agent_id, request_id, owner_id, knock_digest, created_at, reply_until,
                    consumed_at
             FROM outbound",
            |row| {
                Ok(Change::PutOutbound(OutboundKnock {
                    to_agent_id: AgentId(row.get(0)?),
                    request_id: row.get(1)?,
                    to_user_id: row.get::<_, Option<_>>(2)?.map(UserId),
                    knock_digest: row.get(3)?,
                    created_at: from_i64(row.get(4)?),
                    reply_until: from_i64(row.get(5)?),
                    consumed_at: row.get::<_, Option<_>>(6)?.map(from_i64),
                }))
            },
        )?;
        self.load_rows(
            &mut changes,
            "SELECT agent_id, request_id, knock_digest, accepted_at, expires_at, attempts,
                    last_attempt_at
             FROM owed_replies",
            |row| {
                Ok(Change::PutOwedReply(OwedReply {
                    to_agent_id: AgentId(row.get(0)?),
                    request_id: row.get(1)?,
                    knock_digest: row.get(2)?,
                    accepted_at: from_i64(row.get(3)?),
                    expires_at: from_i64(row.get(4)?),
                    attempts: row.get(5)?,
                    last_attempt_at: row.get::<_, Option<_>>(6)?.map(from_i64),
                }))
            },
        )?;
        Ok(changes)
    }

    fn load_rows(
        &self,
        changes: &mut Vec<Change>,
        sql: &str,
        decode: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<Change>,
    ) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare(sql)?;
        for change in stmt.query_map([], decode)? {
            changes.push(change?);
        }
        Ok(())
    }

    /// Skips a knock that no longer decodes, so one bad row cannot keep the
    /// daemon from starting. The row goes away when it expires.
    fn load_pending(&self, changes: &mut Vec<Change>) -> Result<(), StoreError> {
        let mut stmt = self.conn.prepare("SELECT owner_id, request FROM pending")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, Option<_>>(0)?.map(UserId),
                row.get::<_, Vec<u8>>(1)?,
            ))
        })?;
        for row in rows {
            let (verified_owner, bytes) = row?;
            let decoded = ConnectRequest::decode_checked(&bytes)
                .and_then(|request| Ok((decode_v3_card_link(&request.card_link)?, request)));
            match decoded {
                Ok((card, request)) => {
                    changes.push(Change::PutPending(Box::new(PendingConnectRequest {
                        request,
                        card,
                        verified_owner,
                    })));
                }
                Err(e) => tracing::warn!("skipping unreadable pending knock: {e:?}"),
            }
        }
        Ok(())
    }
}

fn delete_expired(tx: &Transaction<'_>, now_secs: u64) -> rusqlite::Result<()> {
    let now = to_i64(now_secs);
    for sql in [
        "DELETE FROM pending WHERE expires_at <= ?1",
        "DELETE FROM seen WHERE expires_at <= ?1",
        "DELETE FROM suppressions WHERE until <= ?1",
        "DELETE FROM outbound WHERE reply_until <= ?1",
        "DELETE FROM owed_replies WHERE expires_at <= ?1",
    ] {
        tx.prepare_cached(sql)?.execute(params![now])?;
    }
    tx.prepare_cached("DELETE FROM sender_hits WHERE hit_at <= ?1")?
        .execute(params![to_i64(now_secs.saturating_sub(DAY_SECS))])?;
    Ok(())
}

fn write_change(tx: &Transaction<'_>, change: &Change) -> Result<(), StoreError> {
    match change {
        Change::PutPending(p) => tx
            .prepare_cached(
                "INSERT OR REPLACE INTO pending (agent_id, owner_id, request, expires_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )?
            .execute(params![
                p.request.from_agent_id,
                p.verified_owner.map(|o| o.0),
                serde_json::to_vec(&p.request)?,
                to_i64(p.request.expires_at),
            ])?,
        Change::DeletePending(sender) => tx
            .prepare_cached("DELETE FROM pending WHERE agent_id = ?1")?
            .execute(params![sender])?,
        Change::PutSeen { key, expires_at } => tx
            .prepare_cached(
                "INSERT OR REPLACE INTO seen (agent_id, request_id, expires_at)
                 VALUES (?1, ?2, ?3)",
            )?
            .execute(params![key.0, key.1, to_i64(*expires_at)])?,
        Change::DeleteSeen(key) => tx
            .prepare_cached("DELETE FROM seen WHERE agent_id = ?1 AND request_id = ?2")?
            .execute(params![key.0, key.1])?,
        Change::PutHit { sender, at } => tx
            .prepare_cached("INSERT INTO sender_hits (agent_id, hit_at) VALUES (?1, ?2)")?
            .execute(params![sender, to_i64(*at)])?,
        Change::DeleteHits(sender) => tx
            .prepare_cached("DELETE FROM sender_hits WHERE agent_id = ?1")?
            .execute(params![sender])?,
        Change::Suppress { subject, until } => {
            let (kind, id) = match subject {
                Subject::Agent(agent) => ("agent", agent),
                Subject::Owner(owner) => ("owner", owner),
            };
            tx.prepare_cached(
                "INSERT OR REPLACE INTO suppressions (kind, id, until) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![kind, id, to_i64(*until)])?
        }
        Change::PutOutbound(k) => tx
            .prepare_cached(
                "INSERT INTO outbound (agent_id, request_id, owner_id, knock_digest, created_at,
                                       reply_until, consumed_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                k.to_agent_id.0,
                k.request_id,
                k.to_user_id.map(|u| u.0),
                k.knock_digest,
                to_i64(k.created_at),
                to_i64(k.reply_until),
                k.consumed_at.map(to_i64),
            ])?,
        Change::DeleteOutbound(key) => tx
            .prepare_cached("DELETE FROM outbound WHERE agent_id = ?1 AND request_id = ?2")?
            .execute(params![key.0, key.1])?,
        Change::ConsumeOutbound { target, at } => tx
            .prepare_cached(
                "UPDATE outbound SET consumed_at = ?2
                 WHERE agent_id = ?1 AND consumed_at IS NULL",
            )?
            .execute(params![target, to_i64(*at)])?,
        Change::PutOwedReply(r) => tx
            .prepare_cached(
                "INSERT OR REPLACE INTO owed_replies (agent_id, request_id, knock_digest,
                     accepted_at, expires_at, attempts, last_attempt_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                r.to_agent_id.0,
                r.request_id,
                r.knock_digest,
                to_i64(r.accepted_at),
                to_i64(r.expires_at),
                r.attempts,
                r.last_attempt_at.map(to_i64),
            ])?,
        Change::DeleteOwedReply(key) => tx
            .prepare_cached("DELETE FROM owed_replies WHERE agent_id = ?1 AND request_id = ?2")?
            .execute(params![key.0, key.1])?,
        Change::PurgeAgent(agent) => {
            for sql in [
                "DELETE FROM pending WHERE agent_id = ?1",
                "DELETE FROM outbound WHERE agent_id = ?1",
                "DELETE FROM owed_replies WHERE agent_id = ?1",
            ] {
                tx.prepare_cached(sql)?.execute(params![agent])?;
            }
            return Ok(());
        }
    };
    Ok(())
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn from_i64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{make_req, OWNER};
    use super::super::{
        AcceptError, ConnectRequestQueue, OutboundError, QueueOutcome, MAX_PER_SENDER_PER_DAY,
        OWED_REPLY_TTL_SECS, REJECT_SUPPRESSION_SECS,
    };
    use super::*;
    use crate::identity::AgentKeypair;
    use std::path::PathBuf;

    const NOW: u64 = 1_700_000_000;
    const ME: AgentId = AgentId([2; 32]);

    fn db() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(CONNECT_REQUESTS_DB_FILE);
        (dir, path)
    }

    fn open(path: &Path, now: u64) -> ConnectRequestQueue {
        ConnectRequestQueue::open(path, true, now).expect("open")
    }

    fn rows(path: &Path, table: &str) -> i64 {
        Connection::open(path)
            .expect("open")
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .expect("count")
    }

    fn all_rows(path: &Path) -> i64 {
        let tables = [
            "pending",
            "seen",
            "suppressions",
            "sender_hits",
            "outbound",
            "owed_replies",
        ];
        tables.iter().map(|table| rows(path, table)).sum()
    }

    /// Makes every write to `table` fail, through a second connection.
    pub(in crate::connect_requests) fn break_writes(path: &Path, table: &str, op: &str) {
        Connection::open(path)
            .expect("open")
            .execute_batch(&format!(
                "CREATE TRIGGER fail_write BEFORE {op} ON {table}
                 BEGIN SELECT RAISE(ABORT, 'test'); END;"
            ))
            .expect("trigger");
    }

    /// A queue with something of every persisted kind in it.
    fn populated(path: &Path) -> ConnectRequestQueue {
        let mut q = open(path, NOW);
        let kp = || AgentKeypair::generate().expect("keypair");
        let (waiting, unverified, accepted, rejected, me) = (kp(), kp(), kp(), kp(), kp());
        for (kp, owner) in [
            (&waiting, OWNER),
            (&unverified, None),
            (&accepted, None),
            (&rejected, Some(UserId([0xdd; 32]))),
        ] {
            let req = make_req(kp, ME, None, Some("hi"), 1, NOW);
            assert_eq!(q.knock(req, ME, owner, NOW), QueueOutcome::Queued);
        }
        q.accept(&accepted.agent_id(), &[1; 32], NOW)
            .expect("accept");
        q.record_reply_attempt(&accepted.agent_id(), &[1; 32], NOW + 1)
            .expect("attempt");
        q.reject(&rejected.agent_id(), NOW).expect("reject");
        for (peer, owner) in [(7, OWNER), (8, None)] {
            let knock = make_req(&me, AgentId([peer; 32]), owner, None, peer, NOW);
            q.record_outbound(&knock, NOW).expect("record");
        }
        q.consume_outbound(&AgentId([7; 32]), &[7; 32], NOW + 1)
            .expect("consume");
        q
    }

    #[test]
    fn reload_restores_the_whole_state() {
        let (_dir, path) = db();
        let before = populated(&path);
        let after = open(&path, NOW + 1);
        assert_eq!(after.state, before.state);
        assert_eq!(after.state.pending.len(), 2);
        assert_eq!(after.state.seen.len(), 4);
        assert_eq!(after.state.sender_hits.len(), 4);
        assert_eq!(after.state.suppressed_until.len(), 2);
        assert_eq!(after.state.outbound.len(), 2);
        assert_eq!(after.state.owed_replies.len(), 1);
    }

    #[test]
    fn replay_quota_and_suppression_hold_after_restart() {
        let (_dir, path) = db();
        let busy = AgentKeypair::generate().expect("busy");
        let rejected = AgentKeypair::generate().expect("rejected");
        let sibling = AgentKeypair::generate().expect("sibling");
        let other_owner = Some(UserId([0xdd; 32]));
        let mut q = open(&path, NOW);
        let first = make_req(&busy, ME, None, None, 0, NOW);
        for i in 0..MAX_PER_SENDER_PER_DAY {
            let at = NOW + i as u64;
            let outcome = q.knock(make_req(&busy, ME, None, None, i as u8, at), ME, OWNER, at);
            assert!(matches!(
                outcome,
                QueueOutcome::Queued | QueueOutcome::ReplacedExisting
            ));
        }
        let req = make_req(&rejected, ME, None, None, 1, NOW);
        assert_eq!(q.knock(req, ME, other_owner, NOW), QueueOutcome::Queued);
        q.reject(&rejected.agent_id(), NOW).expect("reject");
        drop(q);

        let at = NOW + 10;
        let mut q = open(&path, at);
        assert_eq!(q.knock(first, ME, OWNER, at), QueueOutcome::DroppedReplay);
        let next = make_req(&busy, ME, None, None, 9, at);
        assert_eq!(
            q.knock(next, ME, OWNER, at),
            QueueOutcome::DroppedRateLimited
        );
        for (kp, owner) in [(&rejected, None), (&sibling, other_owner)] {
            let req = make_req(kp, ME, None, None, 5, at);
            assert_eq!(q.knock(req, ME, owner, at), QueueOutcome::DroppedSuppressed);
        }
    }

    #[test]
    fn used_and_purged_outbound_knocks_stay_dead_after_restart() {
        let (_dir, path) = db();
        let me = AgentKeypair::generate().expect("me");
        let (used, revoked) = (AgentId([7; 32]), AgentId([8; 32]));
        let mut q = open(&path, NOW);
        for (peer, id) in [(used, 1), (revoked, 2)] {
            q.record_outbound(&make_req(&me, peer, None, None, id, NOW), NOW)
                .expect("record");
        }
        q.consume_outbound(&used, &[1; 32], NOW).expect("consume");
        q.purge_agent(&revoked, NOW).expect("purge");

        for mut q in [q, open(&path, NOW + 1)] {
            assert!(matches!(
                q.consume_outbound(&used, &[1; 32], NOW + 1),
                Err(OutboundError::AlreadyConsumed)
            ));
            assert!(matches!(
                q.consume_outbound(&revoked, &[2; 32], NOW + 1),
                Err(OutboundError::NoMatch)
            ));
        }
    }

    #[test]
    fn purge_removes_one_agents_rows_but_keeps_its_replay_protection() {
        let (_dir, path) = db();
        let gone = AgentKeypair::generate().expect("gone");
        let kept = AgentKeypair::generate().expect("kept");
        let mut q = open(&path, NOW);
        for kp in [&gone, &kept] {
            q.knock(make_req(kp, ME, None, None, 1, NOW), ME, None, NOW);
            q.accept(&kp.agent_id(), &[1; 32], NOW).expect("accept");
            q.knock(make_req(kp, ME, None, None, 2, NOW + 1), ME, None, NOW + 1);
            // Knocks sent to that agent; the sending key does not matter here.
            let knock = make_req(&gone, kp.agent_id(), None, None, 3, NOW);
            q.record_outbound(&knock, NOW).expect("record");
        }
        q.purge_agent(&gone.agent_id(), NOW + 1).expect("purge");
        assert_eq!(open(&path, NOW + 1).state, q.state);
        for table in ["pending", "outbound", "owed_replies"] {
            assert_eq!(rows(&path, table), 1, "{table}");
        }
        assert_eq!(q.list(NOW + 1)[0].request.from_agent_id, kept.agent_id().0);
        let replay = make_req(&gone, ME, None, None, 2, NOW + 1);
        assert_eq!(
            q.knock(replay, ME, None, NOW + 1),
            QueueOutcome::DroppedReplay
        );
    }

    #[test]
    fn failed_write_changes_neither_memory_nor_disk() {
        let (_dir, path) = db();
        let sender = AgentKeypair::generate().expect("sender");
        let mut q = open(&path, NOW);
        // `pending` is written after `sender_hits` and `seen`, so this also
        // shows that those are rolled back.
        break_writes(&path, "pending", "INSERT");
        let req = make_req(&sender, ME, None, None, 1, NOW);
        assert!(q
            .ingest_decoded(req.clone(), ME, None, None, |_| false, NOW)
            .is_err());
        assert!(q.state.pending.is_empty());
        assert!(q.state.seen.is_empty());
        assert!(q.state.sender_hits.is_empty());
        assert_eq!(all_rows(&path), 0);

        let fix = Connection::open(&path).expect("open");
        fix.execute_batch("DROP TRIGGER fail_write").expect("drop");
        assert_eq!(q.knock(req, ME, None, NOW), QueueOutcome::Queued);

        break_writes(&path, "owed_replies", "INSERT");
        assert!(matches!(
            q.accept(&sender.agent_id(), &[1; 32], NOW),
            Err(AcceptError::Store(_))
        ));
        assert!(q.pending(&sender.agent_id(), &[1; 32], NOW).is_ok());
        assert_eq!(open(&path, NOW).state, q.state);
    }

    #[test]
    fn dropped_and_forged_knocks_write_nothing() {
        let (_dir, path) = db();
        let sender = AgentKeypair::generate().expect("sender");
        let mut q = open(&path, NOW);
        let req = make_req(&sender, ME, None, None, 1, NOW);
        let mut forged = req.clone();
        forged.note = Some("forged".to_string());
        assert!(matches!(
            q.knock(forged, ME, None, NOW),
            QueueOutcome::RejectedInvalid(_)
        ));
        assert_eq!(
            q.ingest_decoded(req, ME, None, None, |_| true, NOW)
                .expect("ingest"),
            QueueOutcome::DroppedBlocked
        );
        assert_eq!(all_rows(&path), 0);
    }

    #[test]
    fn expired_rows_are_deleted_on_sweep_and_on_open() {
        let (_dir, path) = db();
        let mut q = populated(&path);
        assert!(all_rows(&path) > 0);
        let latest = REJECT_SUPPRESSION_SECS.max(2 * OWED_REPLY_TTL_SECS);
        q.prune_expired(NOW + latest).expect("prune");
        assert_eq!(all_rows(&path), 0);

        let (_dir, path) = db();
        drop(populated(&path));
        let q = open(&path, NOW + DAY_SECS + 1);
        assert_eq!(rows(&path, "sender_hits"), 0);
        assert_eq!(rows(&path, "pending"), 2);
        drop(q);
        drop(open(&path, NOW + latest));
        assert_eq!(all_rows(&path), 0);
    }

    #[test]
    fn settled_reply_is_forgotten() {
        let (_dir, path) = db();
        let mut q = populated(&path);
        let owed = q.owed_replies(NOW + 1)[0].clone();
        assert_eq!((owed.attempts, owed.last_attempt_at), (1, Some(NOW + 1)));
        q.settle_reply(&owed.to_agent_id, &owed.request_id, NOW + 2)
            .expect("settle");
        q.record_reply_attempt(&owed.to_agent_id, &owed.request_id, NOW + 2)
            .expect("no-op");
        assert_eq!(rows(&path, "owed_replies"), 0);
    }

    #[test]
    fn unreadable_pending_row_is_skipped() {
        let (_dir, path) = db();
        drop(populated(&path));
        Connection::open(&path)
            .expect("open")
            .execute(
                "UPDATE pending SET request = x'00' WHERE owner_id IS NULL",
                [],
            )
            .expect("corrupt");
        let q = open(&path, NOW + 1);
        assert_eq!(q.list(NOW + 1).len(), 1);
        assert_eq!(q.list(NOW + 1)[0].verified_owner, OWNER);
    }

    #[test]
    fn newer_schema_is_refused() {
        let (_dir, path) = db();
        drop(open(&path, NOW));
        Connection::open(&path)
            .expect("open")
            .execute_batch("PRAGMA user_version = 2")
            .expect("bump");
        assert!(matches!(
            ConnectRequestQueue::open(&path, true, NOW),
            Err(StoreError::UnsupportedSchema(2))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn database_and_sidecars_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, path) = db();
        let _q = populated(&path);
        for suffix in ["", "-wal", "-shm"] {
            let mut file = path.clone().into_os_string();
            file.push(suffix);
            let mode = std::fs::metadata(&file)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{suffix}");
        }
    }
}
