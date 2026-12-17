//! Per-rider durable inbox state: cursors, acknowledgements, and advisory
//! refresh vetoes (A04 / A03, 8 Dec 2026).
//!
//! Stored in `<data_dir>/rider_inbox.db` (`0600`) so `history.db` remains at
//! schema v4 with no migration or rollback break.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection};
use serde::Serialize;

pub(super) const RIDER_INBOX_DB_FILE: &str = "rider_inbox.db";
pub(super) const MAX_ACK_MSG_IDS: usize = 100;
pub(super) const MAX_UNREAD_HOLDS_PER_RIDER: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct RiderVetoRecord {
    pub sub_agent_id: String,
    pub family_id: u64,
    pub vetoed_by: String,
    pub reason: String,
    pub created_at_unix: u64,
}

pub(super) struct RiderInboxStore {
    conn: Mutex<Connection>,
}

impl RiderInboxStore {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create rider_inbox dir {}: {e}", parent.display()))?;
        }
        #[cfg(unix)]
        if !path.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .mode(0o600)
                .open(path);
        }
        let conn = Connection::open(path)
            .map_err(|e| format!("open rider_inbox.db {}: {e}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS rider_cursors (
                 sub_agent_id TEXT PRIMARY KEY NOT NULL,
                 last_acked_id INTEGER NOT NULL DEFAULT 0,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS rider_acks (
                 sub_agent_id TEXT NOT NULL,
                 msg_id TEXT NOT NULL,
                 history_row_id INTEGER NOT NULL,
                 acked_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (sub_agent_id, msg_id)
             );
             CREATE INDEX IF NOT EXISTS idx_rider_acks_sub_row
                 ON rider_acks (sub_agent_id, history_row_id);
             CREATE TABLE IF NOT EXISTS rider_unread_holds (
                 sub_agent_id TEXT NOT NULL,
                 history_row_id INTEGER NOT NULL,
                 held_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (sub_agent_id, history_row_id)
             );
             CREATE TABLE IF NOT EXISTS rider_explicit_acks (
                 sub_agent_id TEXT PRIMARY KEY NOT NULL,
                 up_to_id INTEGER NOT NULL DEFAULT 0,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS rider_vetoes (
                 sub_agent_id TEXT NOT NULL,
                 family_id INTEGER NOT NULL,
                 vetoed_by TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 created_at_unix INTEGER NOT NULL,
                 PRIMARY KEY (sub_agent_id, family_id, vetoed_by)
             );",
        )
        .map_err(|e| format!("init rider_inbox.db schema: {e}"))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub(super) fn get_cursor(&self, sub_agent_id: &str) -> Result<u64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare_cached("SELECT last_acked_id FROM rider_cursors WHERE sub_agent_id = ?1")
            .map_err(|e| format!("prepare get_cursor: {e}"))?;
        match stmt.query_row(params![sub_agent_id], |row| row.get::<_, i64>(0)) {
            Ok(id) => Ok(u64::try_from(id).unwrap_or(0)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(0),
            Err(e) => Err(format!("query get_cursor: {e}")),
        }
    }

    /// Monotonically advance `sub_agent_id`'s cursor up to `clamped_up_to_id`.
    /// Callers must clamp `clamped_up_to_id` to rows visible inside the rider's
    /// granted scopes before calling so ungranted ids are never probed or skipped.
    pub(super) fn ack_up_to(
        &self,
        sub_agent_id: &str,
        clamped_up_to_id: u64,
        now_ms: u64,
    ) -> Result<u64, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let target = i64::try_from(clamped_up_to_id).unwrap_or(i64::MAX);
        let ts = i64::try_from(now_ms).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO rider_cursors (sub_agent_id, last_acked_id, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(sub_agent_id) DO UPDATE SET
                 last_acked_id = CASE
                     WHEN excluded.last_acked_id > rider_cursors.last_acked_id
                     THEN excluded.last_acked_id
                     ELSE rider_cursors.last_acked_id
                 END,
                 updated_at_ms = excluded.updated_at_ms",
            params![sub_agent_id, target, ts],
        )
        .map_err(|e| format!("ack_up_to: {e}"))?;
        let current: i64 = conn
            .query_row(
                "SELECT last_acked_id FROM rider_cursors WHERE sub_agent_id = ?1",
                params![sub_agent_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("read ack_up_to: {e}"))?;
        Ok(u64::try_from(current).unwrap_or(0))
    }

    /// Atomically advance the cursor and release unread holds up to `clamped_up_to_id`.
    /// Use this for explicit rider acks only; the supervisor group-mention path must NOT
    /// release holds (use `ack_up_to` directly instead).
    ///
    /// Critical invariant: holds are released up to `target` (the requested id), NOT
    /// `current` (the post-upsert cursor). If the cursor is already ahead of `target`,
    /// only holds at or below `target` are released — a hold above `target` survives.
    pub(super) fn ack_up_to_and_release_holds(
        &self,
        sub_agent_id: &str,
        clamped_up_to_id: u64,
        now_ms: u64,
    ) -> Result<u64, String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let target = i64::try_from(clamped_up_to_id).unwrap_or(i64::MAX);
        let ts = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin ack_up_to_and_release_holds tx: {e}"))?;
        tx.execute(
            "INSERT INTO rider_cursors (sub_agent_id, last_acked_id, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(sub_agent_id) DO UPDATE SET
                 last_acked_id = CASE
                     WHEN excluded.last_acked_id > rider_cursors.last_acked_id
                     THEN excluded.last_acked_id
                     ELSE rider_cursors.last_acked_id
                 END,
                 updated_at_ms = excluded.updated_at_ms",
            params![sub_agent_id, target, ts],
        )
        .map_err(|e| format!("ack_up_to_and_release_holds cursor upsert: {e}"))?;
        let current: i64 = tx
            .query_row(
                "SELECT last_acked_id FROM rider_cursors WHERE sub_agent_id = ?1",
                params![sub_agent_id],
                |row| row.get(0),
            )
            .map_err(|e| format!("ack_up_to_and_release_holds read cursor: {e}"))?;
        tx.execute(
            "INSERT INTO rider_explicit_acks (sub_agent_id, up_to_id, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(sub_agent_id) DO UPDATE SET
                 up_to_id = CASE
                     WHEN excluded.up_to_id > rider_explicit_acks.up_to_id
                     THEN excluded.up_to_id
                     ELSE rider_explicit_acks.up_to_id
                 END,
                 updated_at_ms = excluded.updated_at_ms",
            params![sub_agent_id, target, ts],
        )
        .map_err(|e| format!("ack_up_to_and_release_holds explicit ack upsert: {e}"))?;
        tx.execute(
            "DELETE FROM rider_unread_holds
             WHERE sub_agent_id = ?1 AND history_row_id <= ?2",
            params![sub_agent_id, target],
        )
        .map_err(|e| format!("ack_up_to_and_release_holds release holds: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit ack_up_to_and_release_holds: {e}"))?;
        Ok(u64::try_from(current).unwrap_or(0))
    }

    pub(super) fn ack_msg_ids(
        &self,
        sub_agent_id: &str,
        items: &[(String, u64)],
        now_ms: u64,
    ) -> Result<usize, String> {
        if items.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin ack_msg_ids tx: {e}"))?;
        let ts = i64::try_from(now_ms).unwrap_or(i64::MAX);
        let mut inserted = 0usize;
        for (msg_id, row_id) in items.iter().take(MAX_ACK_MSG_IDS) {
            let rid = i64::try_from(*row_id).unwrap_or(i64::MAX);
            let changed = tx
                .execute(
                    "INSERT OR IGNORE INTO rider_acks (sub_agent_id, msg_id, history_row_id, acked_at_ms)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![sub_agent_id, msg_id, rid, ts],
                )
                .map_err(|e| format!("insert rider_ack: {e}"))?;
            inserted = inserted.saturating_add(changed);
            tx.execute(
                "DELETE FROM rider_unread_holds
                 WHERE sub_agent_id = ?1 AND history_row_id = ?2",
                params![sub_agent_id, rid],
            )
            .map_err(|e| format!("release unread hold: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("commit ack_msg_ids: {e}"))?;
        Ok(inserted)
    }

    /// Hold `row_id` unread for `sub_agent_id` across supervisor cursor moves.
    pub(super) fn hold_unread(
        &self,
        sub_agent_id: &str,
        row_id: u64,
        now_ms: u64,
    ) -> Result<(), String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin hold_unread tx: {e}"))?;
        let rid = i64::try_from(row_id).unwrap_or(i64::MAX);
        let ts = i64::try_from(now_ms).unwrap_or(i64::MAX);
        // Never resurrect a hold for a row already acked per-message or by an
        // explicit rider up_to_id ack.
        tx.execute(
            "INSERT OR IGNORE INTO rider_unread_holds (sub_agent_id, history_row_id, held_at_ms)
             SELECT ?1, ?2, ?3
             WHERE NOT EXISTS (
                 SELECT 1 FROM rider_acks
                 WHERE sub_agent_id = ?1 AND history_row_id = ?2
             )
             AND NOT EXISTS (
                 SELECT 1 FROM rider_explicit_acks
                 WHERE sub_agent_id = ?1 AND up_to_id >= ?2
             )",
            params![sub_agent_id, rid, ts],
        )
        .map_err(|e| format!("insert unread hold: {e}"))?;
        let keep = i64::try_from(MAX_UNREAD_HOLDS_PER_RIDER).unwrap_or(i64::MAX);
        tx.execute(
            "DELETE FROM rider_unread_holds
             WHERE sub_agent_id = ?1 AND history_row_id NOT IN (
                 SELECT history_row_id FROM rider_unread_holds
                 WHERE sub_agent_id = ?1
                 ORDER BY history_row_id DESC LIMIT ?2
             )",
            params![sub_agent_id, keep],
        )
        .map_err(|e| format!("bound unread holds: {e}"))?;
        tx.commit().map_err(|e| format!("commit hold_unread: {e}"))
    }

    /// Return held unread row IDs for `sub_agent_id`, ascending.
    pub(super) fn unread_holds(&self, sub_agent_id: &str) -> Result<Vec<u64>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT history_row_id FROM rider_unread_holds
                 WHERE sub_agent_id = ?1 ORDER BY history_row_id ASC",
            )
            .map_err(|e| format!("prepare unread_holds: {e}"))?;
        let rows = stmt
            .query_map(params![sub_agent_id], |row| row.get::<_, i64>(0))
            .map_err(|e| format!("query unread_holds: {e}"))?;
        Ok(rows
            .flatten()
            .filter_map(|id| u64::try_from(id).ok())
            .collect())
    }

    pub(super) fn acked_msg_ids_in_range(
        &self,
        sub_agent_id: &str,
        min_row_id: u64,
        max_row_id: u64,
    ) -> Result<HashSet<String>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT msg_id FROM rider_acks
                 WHERE sub_agent_id = ?1 AND history_row_id >= ?2 AND history_row_id <= ?3",
            )
            .map_err(|e| format!("prepare acked_msg_ids: {e}"))?;
        let lo = i64::try_from(min_row_id).unwrap_or(0);
        let hi = i64::try_from(max_row_id).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map(params![sub_agent_id, lo, hi], |row| row.get::<_, String>(0))
            .map_err(|e| format!("query acked_msg_ids: {e}"))?;
        let mut set = HashSet::new();
        for mid in rows.flatten() {
            set.insert(mid);
        }
        Ok(set)
    }

    pub(super) fn is_row_acked(&self, sub_agent_id: &str, row_id: u64) -> Result<bool, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT 1 FROM rider_acks WHERE sub_agent_id = ?1 AND history_row_id = ?2 LIMIT 1",
            )
            .map_err(|e| format!("prepare is_row_acked: {e}"))?;
        let rid = i64::try_from(row_id).unwrap_or(i64::MAX);
        match stmt.query_row(params![sub_agent_id, rid], |_| Ok(true)) {
            Ok(found) => Ok(found),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(false),
            Err(e) => Err(format!("query is_row_acked: {e}")),
        }
    }

    /// Purge all inbox cursor, ack, and veto state when a sub-agent is revoked.
    pub(super) fn purge_agent(&self, sub_agent_id: &str) -> Result<(), String> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("begin purge_agent tx: {e}"))?;
        tx.execute(
            "DELETE FROM rider_cursors WHERE sub_agent_id = ?1",
            params![sub_agent_id],
        )
        .map_err(|e| format!("purge rider_cursors: {e}"))?;
        tx.execute(
            "DELETE FROM rider_acks WHERE sub_agent_id = ?1",
            params![sub_agent_id],
        )
        .map_err(|e| format!("purge rider_acks: {e}"))?;
        tx.execute(
            "DELETE FROM rider_unread_holds WHERE sub_agent_id = ?1",
            params![sub_agent_id],
        )
        .map_err(|e| format!("purge rider_unread_holds: {e}"))?;
        tx.execute(
            "DELETE FROM rider_explicit_acks WHERE sub_agent_id = ?1",
            params![sub_agent_id],
        )
        .map_err(|e| format!("purge rider_explicit_acks: {e}"))?;
        tx.execute(
            "DELETE FROM rider_vetoes WHERE sub_agent_id = ?1",
            params![sub_agent_id],
        )
        .map_err(|e| format!("purge rider_vetoes: {e}"))?;
        tx.commit()
            .map_err(|e| format!("commit purge_agent: {e}"))?;
        Ok(())
    }

    pub(super) fn record_veto(
        &self,
        sub_agent_id: &str,
        family_id: u64,
        vetoed_by: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let fid = i64::try_from(family_id).unwrap_or(i64::MAX);
        let ts = i64::try_from(now_unix).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO rider_vetoes (sub_agent_id, family_id, vetoed_by, reason, created_at_unix)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(sub_agent_id, family_id, vetoed_by) DO UPDATE SET
                 reason = excluded.reason,
                 created_at_unix = excluded.created_at_unix",
            params![sub_agent_id, fid, vetoed_by, reason, ts],
        )
        .map_err(|e| format!("record_veto: {e}"))?;
        Ok(())
    }

    pub(super) fn veto_count_since(
        &self,
        vetoed_by: &str,
        since_unix: u64,
    ) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let since = i64::try_from(since_unix).unwrap_or(0);
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM rider_vetoes WHERE vetoed_by = ?1 AND created_at_unix >= ?2",
                params![vetoed_by, since],
                |row| row.get(0),
            )
            .map_err(|e| format!("veto_count_since: {e}"))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    pub(super) fn has_veto(&self, sub_agent_id: &str, family_id: u64) -> Result<bool, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let fid = i64::try_from(family_id).unwrap_or(i64::MAX);
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(1) FROM rider_vetoes WHERE sub_agent_id = ?1 AND family_id = ?2",
                params![sub_agent_id, fid],
                |row| row.get(0),
            )
            .map_err(|e| format!("has_veto: {e}"))?;
        Ok(count > 0)
    }

    pub(super) fn list_vetoes_for(
        &self,
        sub_agent_id: &str,
        family_id: u64,
    ) -> Result<Vec<RiderVetoRecord>, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let fid = i64::try_from(family_id).unwrap_or(i64::MAX);
        let mut stmt = conn
            .prepare_cached(
                "SELECT sub_agent_id, family_id, vetoed_by, reason, created_at_unix
                 FROM rider_vetoes
                 WHERE sub_agent_id = ?1 AND family_id = ?2
                 ORDER BY created_at_unix ASC",
            )
            .map_err(|e| format!("prepare list_vetoes: {e}"))?;
        let rows = stmt
            .query_map(params![sub_agent_id, fid], |row| {
                Ok(RiderVetoRecord {
                    sub_agent_id: row.get(0)?,
                    family_id: u64::try_from(row.get::<_, i64>(1)?).unwrap_or(0),
                    vetoed_by: row.get(2)?,
                    reason: row.get(3)?,
                    created_at_unix: u64::try_from(row.get::<_, i64>(4)?).unwrap_or(0),
                })
            })
            .map_err(|e| format!("query list_vetoes: {e}"))?;
        let mut out = Vec::new();
        for rec in rows.flatten() {
            out.push(rec);
        }
        Ok(out)
    }

    pub(super) fn clear_vetoes(&self, sub_agent_id: &str, family_id: u64) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "rider_inbox mutex poisoned".to_string())?;
        let fid = i64::try_from(family_id).unwrap_or(i64::MAX);
        conn.execute(
            "DELETE FROM rider_vetoes WHERE sub_agent_id = ?1 AND family_id = ?2",
            params![sub_agent_id, fid],
        )
        .map_err(|e| format!("clear_vetoes: {e}"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn cursor_is_monotonic_and_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join(RIDER_INBOX_DB_FILE);
        let sub = "aa".repeat(32);
        {
            let store = RiderInboxStore::open(&db).unwrap();
            assert_eq!(store.get_cursor(&sub).unwrap(), 0);
            assert_eq!(store.ack_up_to(&sub, 42, 1_000).unwrap(), 42);
            // Lower value must not move cursor backward.
            assert_eq!(store.ack_up_to(&sub, 10, 2_000).unwrap(), 42);
            assert_eq!(store.ack_up_to(&sub, 99, 3_000).unwrap(), 99);
            let n = store
                .ack_msg_ids(
                    &sub,
                    &[("m1".to_string(), 50), ("m2".to_string(), 60)],
                    3_000,
                )
                .unwrap();
            assert_eq!(n, 2);
        }
        let reopened = RiderInboxStore::open(&db).unwrap();
        assert_eq!(reopened.get_cursor(&sub).unwrap(), 99);
        let acked = reopened.acked_msg_ids_in_range(&sub, 40, 70).unwrap();
        assert!(acked.contains("m1"));
        assert!(acked.contains("m2"));
        assert!(reopened.is_row_acked(&sub, 50).unwrap());
        assert!(reopened.is_row_acked(&sub, 60).unwrap());
        assert!(!reopened.is_row_acked(&sub, 49).unwrap());
    }

    #[test]
    fn vetoes_and_purge_on_agent_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join(RIDER_INBOX_DB_FILE);
        let store = RiderInboxStore::open(&db).unwrap();
        let sub = "bb".repeat(32);
        let peer = "cc".repeat(32);

        store.ack_up_to(&sub, 55, 1_000).unwrap();
        assert!(!store.has_veto(&sub, 7).unwrap());
        store
            .record_veto(&sub, 7, &peer, "anomalous_behavior", 12345)
            .unwrap();
        assert!(store.has_veto(&sub, 7).unwrap());
        let vetoes = store.list_vetoes_for(&sub, 7).unwrap();
        assert_eq!(vetoes.len(), 1);
        assert_eq!(vetoes[0].reason, "anomalous_behavior");

        assert_eq!(store.clear_vetoes(&sub, 7).unwrap(), 1);
        assert!(!store.has_veto(&sub, 7).unwrap());

        store
            .record_veto(&sub, 7, &peer, "loop_detected", 12346)
            .unwrap();
        store.purge_agent(&sub).unwrap();
        assert_eq!(store.get_cursor(&sub).unwrap(), 0);
        assert!(!store.has_veto(&sub, 7).unwrap());
    }

    #[test]
    fn unread_holds_persist_and_release_on_rider_ack() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join(RIDER_INBOX_DB_FILE);
        let sub = "aa".repeat(32);
        let other = "bb".repeat(32);
        {
            let store = RiderInboxStore::open(&db).unwrap();
            assert!(store.unread_holds(&sub).unwrap().is_empty());
            for row in [30, 10, 20, 20] {
                store.hold_unread(&sub, row, 1_000).unwrap();
            }
            store.hold_unread(&other, 15, 1_000).unwrap();
            assert_eq!(store.unread_holds(&sub).unwrap(), vec![10, 20, 30]);

            // Supervisor cursor move must not clear unread holds.
            assert_eq!(store.ack_up_to(&sub, 99, 2_000).unwrap(), 99);
            assert_eq!(store.unread_holds(&sub).unwrap(), vec![10, 20, 30]);
        }

        let reopened = RiderInboxStore::open(&db).unwrap();
        assert_eq!(reopened.unread_holds(&sub).unwrap(), vec![10, 20, 30]);

        // ack_up_to_and_release_holds with up_to_id=10 when cursor is already at 99:
        // cursor must stay at 99 (monotonic), only holds <= 10 are released.
        let updated_cursor = reopened
            .ack_up_to_and_release_holds(&sub, 10, 2_500)
            .unwrap();
        assert_eq!(
            updated_cursor, 99,
            "cursor must not regress when acking below current position"
        );
        assert_eq!(reopened.unread_holds(&sub).unwrap(), vec![20, 30]);

        reopened
            .ack_msg_ids(&sub, &[("m30".to_string(), 30)], 3_000)
            .unwrap();
        assert_eq!(reopened.unread_holds(&sub).unwrap(), vec![20]);

        // Rows already acked per-message or via explicit up_to_id must not be re-held.
        reopened.hold_unread(&sub, 30, 4_000).unwrap();
        reopened.hold_unread(&sub, 10, 4_000).unwrap();
        assert_eq!(reopened.unread_holds(&sub).unwrap(), vec![20]);
        assert_eq!(reopened.unread_holds(&other).unwrap(), vec![15]);

        reopened.purge_agent(&sub).unwrap();
        assert!(reopened.unread_holds(&sub).unwrap().is_empty());
        assert_eq!(reopened.unread_holds(&other).unwrap(), vec![15]);
    }

    #[test]
    fn unread_holds_cap_keeps_newest_rows_per_rider() {
        let dir = tempfile::tempdir().unwrap();
        let store = RiderInboxStore::open(&dir.path().join(RIDER_INBOX_DB_FILE)).unwrap();
        let sub = "aa".repeat(32);
        let total = u64::try_from(MAX_UNREAD_HOLDS_PER_RIDER).unwrap() + 5;
        for row in 1..=total {
            store.hold_unread(&sub, row, 1_000).unwrap();
        }
        let held = store.unread_holds(&sub).unwrap();
        assert_eq!(held.len(), MAX_UNREAD_HOLDS_PER_RIDER);
        assert_eq!(held.first(), Some(&6));
        assert_eq!(held.last(), Some(&total));
    }
}
