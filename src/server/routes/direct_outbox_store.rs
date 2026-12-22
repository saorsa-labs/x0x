use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};

use crate::identity::MachineId;
use crate::storage::outbox::{OutboxMap, OutboxRecord};

use super::{
    decode_hex_array, kept, AttemptEntry, DirectSendNow, DirectSendObligation, DirectSendOptions,
    DirectSendTerminal, TerminalLedger, DIRECT_SEND_ATTEMPT_DIGESTS_CAP,
    DIRECT_SEND_ATTEMPT_MACHINES_CAP, DIRECT_SEND_OUTBOX_CAPS, DIRECT_SEND_OUTBOX_FILE,
    DIRECT_SEND_OUTBOX_LEGACY_FILE, DIRECT_SEND_OUTCOMES_CAP, DIRECT_SEND_OUTCOMES_FILE,
    DIRECT_SEND_OUTCOMES_KEEP_MS, DIRECT_SEND_PENDING_APPROVAL_DB_GRACE_MS,
    DIRECT_SEND_PENDING_APPROVAL_KEEP_MS,
};

const OUTBOX_DB_SCHEMA_VERSION: i32 = 1;
const META_JSON_MIGRATED: &str = "json_migrated";

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS outbox_meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS obligations (
    recipient TEXT NOT NULL,
    request_id TEXT NOT NULL,
    logical_id TEXT NOT NULL,
    payload BLOB NOT NULL,
    deliver_until_ms INTEGER NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    retry_count INTEGER NOT NULL,
    next_retry_at_ms INTEGER NOT NULL,
    last_error TEXT,
    options_json TEXT NOT NULL,
    last_real_attempt_wall_ms INTEGER,
    PRIMARY KEY (recipient, request_id)
);
CREATE INDEX IF NOT EXISTS idx_obligations_recipient_first_seen
    ON obligations (recipient, first_seen_ms);
CREATE TABLE IF NOT EXISTS terminal_outcomes (
    request_id BLOB PRIMARY KEY NOT NULL,
    status TEXT NOT NULL,
    error TEXT,
    payload_digest BLOB NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    reason TEXT,
    logical_id TEXT,
    sub_agent_id TEXT,
    recipient TEXT
);
CREATE INDEX IF NOT EXISTS idx_terminal_outcomes_seq
    ON terminal_outcomes (seq);
CREATE TABLE IF NOT EXISTS attempt_records (
    request_id BLOB PRIMARY KEY NOT NULL,
    recipient TEXT NOT NULL,
    digests_json TEXT NOT NULL,
    machines_json TEXT NOT NULL,
    last_ms INTEGER NOT NULL,
    logical_id TEXT,
    approval_since_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_attempt_records_last_ms
    ON attempt_records (last_ms);
";

const REQUIRED_TABLES: &[&str] = &[
    "outbox_meta",
    "obligations",
    "terminal_outcomes",
    "attempt_records",
];

pub(super) struct OutcomeRow {
    pub(super) request_id: [u8; 16],
    pub(super) outcome: DirectSendTerminal,
    pub(super) digest: [u8; 32],
    pub(super) recorded_at_ms: u64,
    pub(super) seq: u64,
    pub(super) logical_id: Option<String>,
    /// The verified rider that authored the payload, if any.
    pub(super) sub_agent_id: Option<String>,
    pub(super) recipient: Option<String>,
}

pub(super) struct RescheduleRow {
    pub(super) recipient: String,
    pub(super) request_id: String,
    pub(super) retry_count: u32,
    pub(super) next_retry_at_ms: u64,
    pub(super) last_error: Option<String>,
}

pub(super) struct LoadedOutbox {
    pub(super) entries: OutboxMap<DirectSendObligation>,
    pub(super) last_real_attempt_walls: HashMap<String, u64>,
    pub(super) terminal: TerminalLedger,
    pub(super) errors: Vec<String>,
}

struct ReadDbState {
    entries: OutboxMap<DirectSendObligation>,
    last_real_attempt_walls: HashMap<String, u64>,
    terminal: TerminalLedger,
    has_expired_ledger_rows: bool,
}

#[cfg(test)]
pub(super) struct StorePragmas {
    pub(super) journal_mode: String,
    pub(super) synchronous: i64,
    pub(super) fullfsync: i64,
    pub(super) checkpoint_fullfsync: i64,
    pub(super) user_version: i32,
}

#[cfg(test)]
pub(super) type PostCommitHook = (
    tokio::sync::oneshot::Sender<()>,
    std::sync::mpsc::Receiver<()>,
);

struct StoreOpenError {
    corrupt: bool,
    message: String,
}

impl StoreOpenError {
    fn corrupt(message: impl Into<String>) -> Self {
        Self {
            corrupt: true,
            message: message.into(),
        }
    }

    fn transient(message: impl Into<String>) -> Self {
        Self {
            corrupt: false,
            message: message.into(),
        }
    }
}

pub(super) struct SqliteOutboxStore {
    db_path: PathBuf,
    legacy_outbox_path: PathBuf,
    legacy_outcomes_path: PathBuf,
    conn: Arc<StdMutex<Option<Connection>>>,
    #[cfg(test)]
    skip_migration_rename: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(test)]
    busy_timeout_ms: Arc<std::sync::atomic::AtomicI64>,
    #[cfg(test)]
    after_enqueue_commit_hook: Arc<StdMutex<Option<PostCommitHook>>>,
}

const DEFAULT_BUSY_TIMEOUT_MS: i64 = 5_000;

impl SqliteOutboxStore {
    pub(super) fn new(path: PathBuf) -> Self {
        let (db_path, legacy_outbox_path, legacy_outcomes_path) =
            if path.extension().and_then(|e| e.to_str()) == Some("json") {
                (
                    path.with_file_name(DIRECT_SEND_OUTBOX_FILE),
                    path.clone(),
                    path.with_file_name(DIRECT_SEND_OUTCOMES_FILE),
                )
            } else {
                (
                    path.clone(),
                    path.with_file_name(DIRECT_SEND_OUTBOX_LEGACY_FILE),
                    path.with_file_name(DIRECT_SEND_OUTCOMES_FILE),
                )
            };
        Self {
            db_path,
            legacy_outbox_path,
            legacy_outcomes_path,
            conn: Arc::new(StdMutex::new(None)),
            #[cfg(test)]
            skip_migration_rename: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            busy_timeout_ms: Arc::new(std::sync::atomic::AtomicI64::new(DEFAULT_BUSY_TIMEOUT_MS)),
            #[cfg(test)]
            after_enqueue_commit_hook: Arc::new(StdMutex::new(None)),
        }
    }

    fn current_busy_timeout_ms(&self) -> i64 {
        #[cfg(test)]
        {
            self.busy_timeout_ms
                .load(std::sync::atomic::Ordering::SeqCst)
        }
        #[cfg(not(test))]
        {
            DEFAULT_BUSY_TIMEOUT_MS
        }
    }

    #[cfg(test)]
    pub(super) fn db_path(&self) -> &Path {
        &self.db_path
    }

    #[cfg(test)]
    pub(super) fn set_skip_migration_rename(&self, skip: bool) {
        self.skip_migration_rename
            .store(skip, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(super) fn set_busy_timeout_ms(&self, ms: i64) {
        self.busy_timeout_ms
            .store(ms, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(super) fn set_after_enqueue_commit_hook(&self, hook: PostCommitHook) {
        let mut guard = self
            .after_enqueue_commit_hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(hook);
    }

    #[cfg(test)]
    pub(super) fn sync_parent_dir_for_test(&self) -> Result<(), String> {
        sync_parent_dir(&self.db_path)
    }

    #[cfg(test)]
    pub(super) async fn pragmas(&self) -> Result<StorePragmas, String> {
        let db_path = self.db_path.clone();
        let conn = Arc::clone(&self.conn);
        let busy_timeout_ms = self.current_busy_timeout_ms();
        run_blocking(move || {
            let mut guard = conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let conn = ensure_open(&mut guard, &db_path, busy_timeout_ms)?;
            let journal_mode: String = conn
                .pragma_query_value(None, "journal_mode", |r| r.get(0))
                .map_err(|e| format!("read journal_mode: {e}"))?;
            let synchronous: i64 = conn
                .pragma_query_value(None, "synchronous", |r| r.get(0))
                .map_err(|e| format!("read synchronous: {e}"))?;
            let fullfsync: i64 = conn
                .pragma_query_value(None, "fullfsync", |r| r.get(0))
                .map_err(|e| format!("read fullfsync: {e}"))?;
            let checkpoint_fullfsync: i64 = conn
                .pragma_query_value(None, "checkpoint_fullfsync", |r| r.get(0))
                .map_err(|e| format!("read checkpoint_fullfsync: {e}"))?;
            let user_version: i32 = conn
                .pragma_query_value(None, "user_version", |r| r.get(0))
                .map_err(|e| format!("read user_version: {e}"))?;
            Ok(StorePragmas {
                journal_mode,
                synchronous,
                fullfsync,
                checkpoint_fullfsync,
                user_version,
            })
        })
        .await
    }

    #[cfg(test)]
    pub(super) async fn set_read_only(&self, read_only: bool) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let conn = Arc::clone(&self.conn);
        let busy_timeout_ms = self.current_busy_timeout_ms();
        run_blocking(move || {
            let mut guard = conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let conn = ensure_open(&mut guard, &db_path, busy_timeout_ms)?;
            let pragma = if read_only { "ON" } else { "OFF" };
            conn.pragma_update(None, "query_only", pragma)
                .map_err(|e| format!("set query_only={pragma}: {e}"))
        })
        .await
    }

    pub(super) async fn load_and_migrate(
        &self,
        now: DirectSendNow,
        wall_now_ms: u64,
    ) -> LoadedOutbox {
        let db_path = self.db_path.clone();
        let legacy_outbox_path = self.legacy_outbox_path.clone();
        let legacy_outcomes_path = self.legacy_outcomes_path.clone();
        let conn = Arc::clone(&self.conn);
        let busy_timeout_ms = self.current_busy_timeout_ms();
        #[cfg(test)]
        let skip_rename = self
            .skip_migration_rename
            .load(std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(test))]
        let skip_rename = false;

        match run_blocking(move || {
            let mut guard = conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = None;
            Ok(load_and_migrate_sync(
                &mut guard,
                &db_path,
                &legacy_outbox_path,
                &legacy_outcomes_path,
                now.wall_ms,
                wall_now_ms,
                busy_timeout_ms,
                skip_rename,
            ))
        })
        .await
        {
            Ok(loaded) => loaded,
            Err(err) => LoadedOutbox {
                entries: HashMap::new(),
                last_real_attempt_walls: HashMap::new(),
                terminal: TerminalLedger::default(),
                errors: vec![err],
            },
        }
    }

    pub(super) async fn enqueue_tx(
        &self,
        obligation: DirectSendObligation,
        forget_outcome_id: Option<[u8; 16]>,
        wall_now_ms: u64,
    ) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let conn = Arc::clone(&self.conn);
        let busy_timeout_ms = self.current_busy_timeout_ms();
        #[cfg(test)]
        let hook = {
            let mut guard = self
                .after_enqueue_commit_hook
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        run_blocking(move || {
            let mut guard = conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let conn = ensure_open(&mut guard, &db_path, busy_timeout_ms)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin enqueue tx: {e}"))?;
            if let Some(id) = forget_outcome_id {
                tx.execute(
                    "DELETE FROM terminal_outcomes WHERE request_id = ?1",
                    params![id.as_slice()],
                )
                .map_err(|e| format!("forget prior outcome: {e}"))?;
                tx.execute(
                    "UPDATE attempt_records SET last_ms = ?1 WHERE request_id = ?2",
                    params![u64_to_i64(wall_now_ms), id.as_slice()],
                )
                .map_err(|e| format!("keep attempt record: {e}"))?;
            }
            let existing_last_real: Option<u64> = tx
                .query_row(
                    "SELECT MAX(last_real_attempt_wall_ms) FROM obligations WHERE recipient = ?1",
                    params![&obligation.recipient],
                    |row| row.get::<_, Option<i64>>(0),
                )
                .map_err(|e| format!("read recipient last_real_attempt_wall_ms: {e}"))?
                .and_then(|v| u64::try_from(v).ok());
            upsert_obligation_tx(&tx, &obligation, existing_last_real)?;
            prune_and_cap_ledger_tx(&tx, wall_now_ms)?;
            tx.commit().map_err(|e| format!("commit enqueue tx: {e}"))?;
            enforce_wal_permissions(&db_path);
            #[cfg(test)]
            if let Some((entered_tx, proceed_rx)) = hook {
                let _ = entered_tx.send(());
                let _ = proceed_rx.recv();
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn settle_outcomes_and_remove_tx(
        &self,
        outcomes: Vec<OutcomeRow>,
        remove_keys: Vec<(String, String)>,
        responsive_recipient: Option<(String, u64)>,
        wall_now_ms: u64,
    ) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let conn = Arc::clone(&self.conn);
        let busy_timeout_ms = self.current_busy_timeout_ms();
        run_blocking(move || {
            let mut guard = conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let conn = ensure_open(&mut guard, &db_path, busy_timeout_ms)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin settle tx: {e}"))?;
            for row in &outcomes {
                upsert_outcome_tx(&tx, row)?;
            }
            for (recipient, request_id) in &remove_keys {
                tx.execute(
                    "DELETE FROM obligations WHERE recipient = ?1 AND request_id = ?2",
                    params![recipient, request_id],
                )
                .map_err(|e| format!("delete obligation: {e}"))?;
            }
            if let Some((recipient, due_mono_ms)) = &responsive_recipient {
                tx.execute(
                    "UPDATE obligations
                     SET retry_count = 0, next_retry_at_ms = MIN(next_retry_at_ms, ?1)
                     WHERE recipient = ?2",
                    params![u64_to_i64(*due_mono_ms), recipient],
                )
                .map_err(|e| format!("mark recipient responsive: {e}"))?;
            }
            prune_and_cap_ledger_tx(&tx, wall_now_ms)?;
            tx.commit().map_err(|e| format!("commit settle tx: {e}"))?;
            enforce_wal_permissions(&db_path);
            Ok(())
        })
        .await
    }

    pub(super) async fn record_attempts_tx(
        &self,
        attempts: Vec<([u8; 16], AttemptEntry)>,
        attempted_recipients: Vec<String>,
        attempt_wall_ms: u64,
        wall_now_ms: u64,
    ) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let conn = Arc::clone(&self.conn);
        let busy_timeout_ms = self.current_busy_timeout_ms();
        run_blocking(move || {
            let mut guard = conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let conn = ensure_open(&mut guard, &db_path, busy_timeout_ms)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin record_attempts tx: {e}"))?;
            for (request_id, entry) in &attempts {
                upsert_attempt_tx(&tx, request_id, entry)?;
            }
            let attempt_wall_i64 = u64_to_i64(attempt_wall_ms);
            for recipient in &attempted_recipients {
                tx.execute(
                    "UPDATE obligations
                     SET last_real_attempt_wall_ms = ?1
                     WHERE recipient = ?2",
                    params![attempt_wall_i64, recipient],
                )
                .map_err(|e| format!("update last_real_attempt_wall_ms: {e}"))?;
            }
            prune_and_cap_ledger_tx(&tx, wall_now_ms)?;
            tx.commit()
                .map_err(|e| format!("commit record_attempts tx: {e}"))?;
            enforce_wal_permissions(&db_path);
            Ok(())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn settle_pass_tx(
        &self,
        outcomes: Vec<OutcomeRow>,
        updated_attempts: Vec<([u8; 16], AttemptEntry)>,
        remove_keys: Vec<(String, String)>,
        rescheduled: Vec<RescheduleRow>,
        delivered_recipients: Vec<String>,
        now_mono_ms: u64,
        wall_now_ms: u64,
    ) -> Result<(), String> {
        let db_path = self.db_path.clone();
        let conn = Arc::clone(&self.conn);
        let busy_timeout_ms = self.current_busy_timeout_ms();
        run_blocking(move || {
            let mut guard = conn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let conn = ensure_open(&mut guard, &db_path, busy_timeout_ms)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| format!("begin settle_pass tx: {e}"))?;
            for (request_id, entry) in &updated_attempts {
                upsert_attempt_tx(&tx, request_id, entry)?;
            }
            for row in &outcomes {
                upsert_outcome_tx(&tx, row)?;
            }
            for (recipient, request_id) in &remove_keys {
                tx.execute(
                    "DELETE FROM obligations WHERE recipient = ?1 AND request_id = ?2",
                    params![recipient, request_id],
                )
                .map_err(|e| format!("delete resolved obligation: {e}"))?;
            }
            // Delivered-recipient wake runs before rescheduled updates so a
            // rescheduled entry in the same pass keeps its newly computed backoff.
            let mono_i64 = u64_to_i64(now_mono_ms);
            for recipient in &delivered_recipients {
                tx.execute(
                    "UPDATE obligations
                     SET retry_count = 0, next_retry_at_ms = MIN(next_retry_at_ms, ?1)
                     WHERE recipient = ?2",
                    params![mono_i64, recipient],
                )
                .map_err(|e| format!("wake delivered recipient obligations: {e}"))?;
            }
            for row in &rescheduled {
                tx.execute(
                    "UPDATE obligations
                     SET retry_count = ?1, next_retry_at_ms = ?2, last_error = ?3
                     WHERE recipient = ?4 AND request_id = ?5",
                    params![
                        i64::from(row.retry_count),
                        u64_to_i64(row.next_retry_at_ms),
                        row.last_error.as_deref(),
                        &row.recipient,
                        &row.request_id,
                    ],
                )
                .map_err(|e| format!("reschedule obligation: {e}"))?;
            }
            prune_and_cap_ledger_tx(&tx, wall_now_ms)?;
            tx.commit()
                .map_err(|e| format!("commit settle_pass tx: {e}"))?;
            enforce_wal_permissions(&db_path);
            Ok(())
        })
        .await
    }
}

async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("outbox db task failed: {e}"))?
}

fn is_corrupt_sqlite_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(ffi, _)
            if matches!(
                ffi.code,
                rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
            )
    )
}

fn classify_sqlite_error(context: &str, err: rusqlite::Error) -> StoreOpenError {
    StoreOpenError {
        corrupt: is_corrupt_sqlite_error(&err),
        message: format!("{context}: {err}"),
    }
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = std::fs::File::open(parent)
        .map_err(|e| format!("open outbox dir {} for fsync: {e}", parent.display()))?;
    dir.sync_all()
        .map_err(|e| format!("fsync outbox dir {}: {e}", parent.display()))
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn ensure_open<'a>(
    slot: &'a mut Option<Connection>,
    db_path: &Path,
    busy_timeout_ms: i64,
) -> Result<&'a mut Connection, String> {
    if slot.is_none() {
        *slot = Some(open_and_init(db_path, busy_timeout_ms).map_err(|e| e.message)?);
    }
    slot.as_mut()
        .ok_or_else(|| "outbox db connection unavailable".to_string())
}

fn open_and_init(db_path: &Path, busy_timeout_ms: i64) -> Result<Connection, StoreOpenError> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            StoreOpenError::transient(format!("create outbox dir {}: {e}", parent.display()))
        })?;
    }
    if db_path.is_dir() {
        return Err(StoreOpenError::transient(format!(
            "{} is a directory",
            db_path.display()
        )));
    }
    let existed = db_path.exists();
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(db_path)
            .map_err(|e| {
                StoreOpenError::transient(format!("create private {}: {e}", db_path.display()))
            })?;
    }
    let mut conn = Connection::open(db_path)
        .map_err(|e| classify_sqlite_error(&format!("open {}", db_path.display()), e))?;
    conn.pragma_update(None, "busy_timeout", busy_timeout_ms)
        .map_err(|e| classify_sqlite_error("set busy_timeout", e))?;
    let journal_mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
        .map_err(|e| classify_sqlite_error("set journal_mode=WAL", e))?;
    if !journal_mode.eq_ignore_ascii_case("wal") {
        return Err(StoreOpenError::transient(format!(
            "set journal_mode=WAL returned {journal_mode:?}"
        )));
    }
    conn.pragma_update(None, "synchronous", "FULL")
        .map_err(|e| classify_sqlite_error("set synchronous=FULL", e))?;
    // On macOS, synchronous=FULL uses plain fsync unless fullfsync/checkpoint_fullfsync
    // are enabled (F_FULLFSYNC); both pragmas are no-ops on Linux.
    conn.pragma_update(None, "fullfsync", "ON")
        .map_err(|e| classify_sqlite_error("set fullfsync=ON", e))?;
    conn.pragma_update(None, "checkpoint_fullfsync", "ON")
        .map_err(|e| classify_sqlite_error("set checkpoint_fullfsync=ON", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
            StoreOpenError::transient(format!("chmod 0600 {}: {e}", db_path.display()))
        })?;
    }
    enforce_wal_permissions(db_path);

    let check: String = conn
        .pragma_query_value(None, "quick_check", |row| row.get(0))
        .map_err(|e| classify_sqlite_error("quick_check failed", e))?;
    if check != "ok" {
        return Err(StoreOpenError::corrupt(format!(
            "quick_check reported: {check}"
        )));
    }

    let version: i32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| classify_sqlite_error("read user_version", e))?;
    let mut initialized_schema = false;
    match version {
        0 => {
            let user_tables: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master
                     WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                    [],
                    |row| row.get(0),
                )
                .map_err(|e| classify_sqlite_error("inspect schema tables", e))?;
            if user_tables > 0 {
                return Err(StoreOpenError::corrupt(
                    "unexpected tables with user_version 0",
                ));
            }
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| classify_sqlite_error("begin schema init tx", e))?;
            tx.execute_batch(SCHEMA_SQL)
                .map_err(|e| classify_sqlite_error("init schema", e))?;
            tx.pragma_update(None, "user_version", OUTBOX_DB_SCHEMA_VERSION)
                .map_err(|e| classify_sqlite_error("set user_version", e))?;
            tx.commit()
                .map_err(|e| classify_sqlite_error("commit schema init", e))?;
            enforce_wal_permissions(db_path);
            initialized_schema = true;
        }
        OUTBOX_DB_SCHEMA_VERSION => {
            for table in REQUIRED_TABLES {
                let exists: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                        params![table],
                        |row| row.get(0),
                    )
                    .map_err(|e| classify_sqlite_error(&format!("verify table {table}"), e))?;
                if exists == 0 {
                    return Err(StoreOpenError::corrupt(format!(
                        "missing required table {table}"
                    )));
                }
            }
            ensure_attempt_records_columns(&mut conn, db_path)?;
            ensure_terminal_outcomes_added_columns(&mut conn, db_path)?;
        }
        other => {
            return Err(StoreOpenError::corrupt(format!(
                "unsupported schema version {other} (expected {OUTBOX_DB_SCHEMA_VERSION})"
            )));
        }
    }
    if !existed || initialized_schema {
        sync_parent_dir(db_path).map_err(StoreOpenError::transient)?;
    }
    Ok(conn)
}

fn ensure_attempt_records_columns(
    conn: &mut Connection,
    db_path: &Path,
) -> Result<(), StoreOpenError> {
    let present: Vec<String> = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(attempt_records)")
            .map_err(|e| classify_sqlite_error("inspect attempt_records columns", e))?;
        let names = stmt
            .query_map([], |row| row.get(1))
            .map_err(|e| classify_sqlite_error("query attempt_records columns", e))?;
        names
            .collect::<Result<_, _>>()
            .map_err(|e| classify_sqlite_error("read attempt_records column name", e))?
    };
    let missing: Vec<(&str, &str)> = [("logical_id", "TEXT"), ("approval_since_ms", "INTEGER")]
        .into_iter()
        .filter(|(name, _)| !present.iter().any(|column| column == name))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| classify_sqlite_error("begin add attempt_records columns tx", e))?;
    for (name, kind) in missing {
        tx.execute(
            &format!("ALTER TABLE attempt_records ADD COLUMN {name} {kind}"),
            [],
        )
        .map_err(|e| classify_sqlite_error("add attempt_records column", e))?;
    }
    tx.commit()
        .map_err(|e| classify_sqlite_error("commit add attempt_records columns", e))?;
    enforce_wal_permissions(db_path);
    Ok(())
}

/// Nullable columns added to `terminal_outcomes` since schema version 1.
/// They are added in place, so an older daemon can still open the database.
const ADDED_OUTCOME_COLUMNS: &[&str] = &["reason", "logical_id", "sub_agent_id", "recipient"];

fn ensure_terminal_outcomes_added_columns(
    conn: &mut Connection,
    db_path: &Path,
) -> Result<(), StoreOpenError> {
    let existing = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(terminal_outcomes)")
            .map_err(|e| classify_sqlite_error("inspect terminal_outcomes columns", e))?;
        let names = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| classify_sqlite_error("query terminal_outcomes columns", e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| classify_sqlite_error("read terminal_outcomes column name", e))?;
        names
    };
    let missing: Vec<&str> = ADDED_OUTCOME_COLUMNS
        .iter()
        .copied()
        .filter(|column| !existing.iter().any(|name| name == column))
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| classify_sqlite_error("begin add terminal_outcomes columns tx", e))?;
    for column in missing {
        tx.execute(
            &format!("ALTER TABLE terminal_outcomes ADD COLUMN {column} TEXT"),
            [],
        )
        .map_err(|e| classify_sqlite_error(&format!("add terminal_outcomes.{column}"), e))?;
    }
    tx.commit()
        .map_err(|e| classify_sqlite_error("commit add terminal_outcomes columns", e))?;
    enforce_wal_permissions(db_path);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn load_and_migrate_sync(
    slot: &mut Option<Connection>,
    db_path: &Path,
    legacy_outbox_path: &Path,
    legacy_outcomes_path: &Path,
    aside_stamp_ms: u64,
    wall_now_ms: u64,
    busy_timeout_ms: i64,
    skip_rename: bool,
) -> LoadedOutbox {
    let mut errors = Vec::new();
    let existed = db_path.exists();
    let mut conn = match open_and_init(db_path, busy_timeout_ms) {
        Ok(c) => c,
        Err(err) => {
            if err.corrupt && existed {
                let aside = move_db_aside(db_path, aside_stamp_ms);
                tracing::warn!(
                    path = %db_path.display(),
                    aside = %aside.display(),
                    error = %err.message,
                    "direct send outbox db corrupt or unsupported schema; moved aside and starting empty"
                );
                errors.push(format!(
                    "{}: direct send outbox db {} (file moved aside to {})",
                    db_path.display(),
                    err.message,
                    aside.display()
                ));
                match open_and_init(db_path, busy_timeout_ms) {
                    Ok(fresh) => {
                        *slot = Some(fresh);
                    }
                    Err(reopen_err) => {
                        errors.push(format!(
                            "failed to open fresh outbox db {}: {}",
                            db_path.display(),
                            reopen_err.message
                        ));
                    }
                }
                return LoadedOutbox {
                    entries: HashMap::new(),
                    last_real_attempt_walls: HashMap::new(),
                    terminal: TerminalLedger::default(),
                    errors,
                };
            }
            tracing::warn!(
                path = %db_path.display(),
                error = %err.message,
                "failed to open direct send outbox db; keeping file in place"
            );
            errors.push(err.message);
            return LoadedOutbox {
                entries: HashMap::new(),
                last_real_attempt_walls: HashMap::new(),
                terminal: TerminalLedger::default(),
                errors,
            };
        }
    };

    if let Err(err) = maybe_migrate_legacy_json(
        &mut conn,
        db_path,
        legacy_outbox_path,
        legacy_outcomes_path,
        aside_stamp_ms,
        wall_now_ms,
        skip_rename,
        &mut errors,
    ) {
        if err.corrupt {
            drop(conn);
            let aside = move_db_aside(db_path, aside_stamp_ms);
            tracing::warn!(
                path = %db_path.display(),
                aside = %aside.display(),
                error = %err.message,
                "direct send outbox db corrupt during migration; moved aside"
            );
            errors.push(format!(
                "{}: direct send outbox db {} (file moved aside to {})",
                db_path.display(),
                err.message,
                aside.display()
            ));
            if let Ok(fresh) = open_and_init(db_path, busy_timeout_ms) {
                *slot = Some(fresh);
            }
            return LoadedOutbox {
                entries: HashMap::new(),
                last_real_attempt_walls: HashMap::new(),
                terminal: TerminalLedger::default(),
                errors,
            };
        }
        errors.push(err.message);
    }

    let mut state = match read_and_validate_db(&conn, db_path, wall_now_ms) {
        Ok(state) => state,
        Err(err) => {
            drop(conn);
            if err.corrupt {
                let aside = move_db_aside(db_path, aside_stamp_ms);
                tracing::warn!(
                    path = %db_path.display(),
                    aside = %aside.display(),
                    error = %err.message,
                    "direct send outbox db corrupt on load; moved aside"
                );
                errors.push(format!(
                    "{}: direct send outbox db {} (file moved aside to {})",
                    db_path.display(),
                    err.message,
                    aside.display()
                ));
                if let Ok(fresh) = open_and_init(db_path, busy_timeout_ms) {
                    *slot = Some(fresh);
                }
            } else {
                tracing::warn!(
                    path = %db_path.display(),
                    error = %err.message,
                    "failed to read direct send outbox db; keeping file in place"
                );
                errors.push(err.message);
            }
            return LoadedOutbox {
                entries: HashMap::new(),
                last_real_attempt_walls: HashMap::new(),
                terminal: TerminalLedger::default(),
                errors,
            };
        }
    };

    let mut reconciled: Vec<(String, String)> = Vec::new();
    for (recipient, list) in &state.entries {
        for obligation in list {
            if obligation
                .request_id_bytes()
                .is_some_and(|id| state.terminal.get(&id, wall_now_ms).is_some())
            {
                reconciled.push((recipient.clone(), obligation.request_id.clone()));
            }
        }
    }

    if !reconciled.is_empty() || state.has_expired_ledger_rows {
        if !reconciled.is_empty() {
            tracing::info!(
                count = reconciled.len(),
                "#1109: removing queued sends whose outcome was already recorded"
            );
        }
        match conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("begin load reconcile tx: {e}"))
            .and_then(|tx| {
                for (recipient, request_id) in &reconciled {
                    tx.execute(
                        "DELETE FROM obligations WHERE recipient = ?1 AND request_id = ?2",
                        params![recipient, request_id],
                    )
                    .map_err(|e| format!("reconcile delete obligation: {e}"))?;
                }
                prune_and_cap_ledger_tx(&tx, wall_now_ms)?;
                tx.commit()
                    .map_err(|e| format!("commit load reconcile tx: {e}"))
            }) {
            Ok(()) => {
                enforce_wal_permissions(db_path);
                for (recipient, request_id) in reconciled {
                    if let Some(list) = state.entries.get_mut(&recipient) {
                        list.retain(|o| o.request_id != request_id);
                    }
                }
                state.entries.retain(|_, list| !list.is_empty());
                state
                    .last_real_attempt_walls
                    .retain(|recipient, _| state.entries.contains_key(recipient));
            }
            Err(err) => errors.push(err),
        }
    }

    *slot = Some(conn);
    LoadedOutbox {
        entries: state.entries,
        last_real_attempt_walls: state.last_real_attempt_walls,
        terminal: state.terminal,
        errors,
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_migrate_legacy_json(
    conn: &mut Connection,
    db_path: &Path,
    legacy_outbox_path: &Path,
    legacy_outcomes_path: &Path,
    aside_stamp_ms: u64,
    wall_now_ms: u64,
    skip_rename: bool,
    errors: &mut Vec<String>,
) -> Result<(), StoreOpenError> {
    let migrated: Option<String> = conn
        .query_row(
            "SELECT value FROM outbox_meta WHERE key = ?1",
            params![META_JSON_MIGRATED],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| classify_sqlite_error("read outbox_meta", e))?;
    if migrated.is_some() {
        for path in [legacy_outbox_path, legacy_outcomes_path] {
            if path.exists() {
                tracing::warn!(
                    path = %path.display(),
                    "legacy direct send JSON exists while migration marker is already set; skipping import"
                );
                if !skip_rename {
                    let dst = migrated_aside_path(path, aside_stamp_ms);
                    if let Err(err) = std::fs::rename(path, &dst) {
                        tracing::warn!(
                            path = %path.display(),
                            aside = %dst.display(),
                            error = %err,
                            "failed to rename leftover legacy direct send JSON"
                        );
                    }
                }
            }
        }
        return Ok(());
    }

    let outbox_exists = legacy_outbox_path.exists();
    let outcomes_exists = legacy_outcomes_path.exists();
    if !outbox_exists && !outcomes_exists {
        return Ok(());
    }

    let mut legacy_obligations: Option<OutboxMap<DirectSendObligation>> = None;
    let mut legacy_ledger: Option<TerminalLedger> = None;
    let mut valid_paths: Vec<&Path> = Vec::new();

    if outbox_exists {
        match read_and_validate_legacy_outbox(legacy_outbox_path) {
            Ok(map) => {
                legacy_obligations = Some(map);
                valid_paths.push(legacy_outbox_path);
            }
            Err(err) => {
                let aside = aside_corrupt_path(legacy_outbox_path, aside_stamp_ms);
                let _ = std::fs::rename(legacy_outbox_path, &aside);
                tracing::warn!(
                    path = %legacy_outbox_path.display(),
                    aside = %aside.display(),
                    error = %err,
                    "legacy direct send outbox JSON corrupt; moved aside"
                );
                errors.push(format!("{err} (file moved aside to {})", aside.display()));
            }
        }
    }

    if outcomes_exists {
        match std::fs::read(legacy_outcomes_path)
            .map_err(|e| format!("failed to read {}: {e}", legacy_outcomes_path.display()))
            .and_then(|bytes| TerminalLedger::from_bytes(&bytes, wall_now_ms))
        {
            Ok(ledger) => {
                legacy_ledger = Some(ledger);
                valid_paths.push(legacy_outcomes_path);
            }
            Err(err) => {
                let aside = aside_corrupt_path(legacy_outcomes_path, aside_stamp_ms);
                let _ = std::fs::rename(legacy_outcomes_path, &aside);
                tracing::warn!(
                    path = %legacy_outcomes_path.display(),
                    aside = %aside.display(),
                    error = %err,
                    "legacy direct send outcomes JSON corrupt; moved aside"
                );
                errors.push(format!(
                    "{}: direct send outcomes {err} (file moved aside to {})",
                    legacy_outcomes_path.display(),
                    aside.display()
                ));
            }
        }
    }

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| classify_sqlite_error("begin legacy migration tx", e))?;
    if let Some(map) = &legacy_obligations {
        for list in map.values() {
            for obligation in list {
                insert_ignore_obligation_tx(&tx, obligation).map_err(StoreOpenError::transient)?;
            }
        }
    }
    if let Some(ledger) = &legacy_ledger {
        let max_seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), -1) FROM terminal_outcomes",
                [],
                |row| row.get(0),
            )
            .map_err(|e| classify_sqlite_error("read max outcome seq", e))?;
        let mut next_seq = u64::try_from(max_seq.saturating_add(1)).unwrap_or(0);
        for (request_id, outcome, digest, recorded_at_ms) in ledger.ordered_outcomes() {
            let row = OutcomeRow {
                request_id,
                outcome,
                digest,
                recorded_at_ms,
                seq: next_seq,
                logical_id: None,
                sub_agent_id: None,
                recipient: None,
            };
            next_seq = next_seq.saturating_add(1);
            insert_ignore_outcome_tx(&tx, &row).map_err(StoreOpenError::transient)?;
        }
        for (request_id, attempt) in &ledger.attempts {
            insert_ignore_attempt_tx(&tx, request_id, attempt)
                .map_err(StoreOpenError::transient)?;
        }
    }
    prune_and_cap_ledger_tx(&tx, wall_now_ms).map_err(StoreOpenError::transient)?;
    // Marker commits atomically with the imported rows so a failed cosmetic
    // rename can never re-import already-settled obligations on a later boot.
    tx.execute(
        "INSERT OR REPLACE INTO outbox_meta (key, value) VALUES (?1, ?2)",
        params![META_JSON_MIGRATED, aside_stamp_ms.to_string()],
    )
    .map_err(|e| classify_sqlite_error("write migration marker", e))?;
    tx.commit()
        .map_err(|e| classify_sqlite_error("commit legacy migration tx", e))?;
    enforce_wal_permissions(db_path);

    if skip_rename {
        return Ok(());
    }

    for path in valid_paths {
        let dst = migrated_aside_path(path, aside_stamp_ms);
        if let Err(err) = std::fs::rename(path, &dst) {
            tracing::warn!(
                path = %path.display(),
                aside = %dst.display(),
                error = %err,
                "failed to rename migrated legacy direct send JSON; will retry on next startup"
            );
        }
    }

    Ok(())
}

fn read_and_validate_legacy_outbox(path: &Path) -> Result<OutboxMap<DirectSendObligation>, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let caps = DIRECT_SEND_OUTBOX_CAPS;
    let size_guard = caps.total_bytes.saturating_mul(4).saturating_add(1 << 20);
    if bytes.len() > size_guard {
        return Err(format!(
            "{}: {} file is {} bytes (over the {size_guard}-byte guard)",
            path.display(),
            DirectSendObligation::LABEL,
            bytes.len(),
        ));
    }
    let map = DirectSendObligation::decode(&bytes, path)?;
    validate_obligations_map(&map, path)?;
    Ok(map)
}

fn validate_obligations_map(
    map: &OutboxMap<DirectSendObligation>,
    path: &Path,
) -> Result<(), String> {
    let caps = DIRECT_SEND_OUTBOX_CAPS;
    let count: usize = map.values().map(Vec::len).sum();
    let total_bytes: usize = map.values().flatten().map(OutboxRecord::byte_size).sum();
    if count > caps.total || total_bytes > caps.total_bytes {
        return Err(format!(
            "{}: {} exceeds daemon caps ({count} envelopes, {total_bytes} bytes)",
            path.display(),
            DirectSendObligation::LABEL
        ));
    }
    for (recipient, list) in map {
        if list.len() > caps.per_partition
            || list.iter().map(OutboxRecord::byte_size).sum::<usize>() > caps.per_partition_bytes
        {
            return Err(format!(
                "{}: {} group {recipient} exceeds per-group caps",
                path.display(),
                DirectSendObligation::LABEL
            ));
        }
        for obligation in list {
            if let Err(reason) = obligation.check() {
                return Err(format!(
                    "{}: {} {reason}",
                    path.display(),
                    DirectSendObligation::LABEL
                ));
            }
        }
    }
    Ok(())
}

fn decode_obligation_row(
    row: &rusqlite::Row<'_>,
) -> Result<(DirectSendObligation, Option<u64>), String> {
    let recipient: String = row.get(0).map_err(|e| format!("recipient: {e}"))?;
    let request_id: String = row.get(1).map_err(|e| format!("request_id: {e}"))?;
    let logical_id: String = row.get(2).map_err(|e| format!("logical_id: {e}"))?;
    let payload: Vec<u8> = row.get(3).map_err(|e| format!("payload: {e}"))?;
    let deliver_until_raw: i64 = row.get(4).map_err(|e| format!("deliver_until_ms: {e}"))?;
    let first_seen_raw: i64 = row.get(5).map_err(|e| format!("first_seen_ms: {e}"))?;
    let retry_count_raw: i64 = row.get(6).map_err(|e| format!("retry_count: {e}"))?;
    let next_retry_raw: i64 = row.get(7).map_err(|e| format!("next_retry_at_ms: {e}"))?;
    let last_error: Option<String> = row.get(8).map_err(|e| format!("last_error: {e}"))?;
    let options_json: String = row.get(9).map_err(|e| format!("options_json: {e}"))?;
    let last_real_raw: Option<i64> = row
        .get(10)
        .map_err(|e| format!("last_real_attempt_wall_ms: {e}"))?;

    let deliver_until_ms = i64_to_u64(deliver_until_raw, "deliver_until_ms")?;
    let first_seen_ms = i64_to_u64(first_seen_raw, "first_seen_ms")?;
    let retry_count = u32::try_from(retry_count_raw)
        .map_err(|_| format!("invalid retry_count {retry_count_raw}"))?;
    let next_retry_at_ms = i64_to_u64(next_retry_raw, "next_retry_at_ms")?;
    let options: DirectSendOptions = serde_json::from_str(&options_json)
        .map_err(|e| format!("invalid options_json on {request_id}: {e}"))?;
    let last_real_wall = match last_real_raw {
        Some(raw) => Some(i64_to_u64(raw, "last_real_attempt_wall_ms")?),
        None => None,
    };
    let obligation = DirectSendObligation {
        recipient,
        logical_id,
        request_id,
        payload,
        deliver_until_ms,
        first_seen_ms,
        retry_count,
        next_retry_at_ms,
        last_error,
        options,
    };
    obligation.check()?;
    Ok((obligation, last_real_wall))
}

fn decode_outcome_row(row: &rusqlite::Row<'_>) -> Result<OutcomeRow, String> {
    let rid_blob: Vec<u8> = row.get(0).map_err(|e| format!("request_id: {e}"))?;
    let status: String = row.get(1).map_err(|e| format!("status: {e}"))?;
    let error: Option<String> = row.get(2).map_err(|e| format!("error: {e}"))?;
    let digest_blob: Vec<u8> = row.get(3).map_err(|e| format!("payload_digest: {e}"))?;
    let recorded_raw: i64 = row.get(4).map_err(|e| format!("recorded_at_ms: {e}"))?;
    let seq_raw: i64 = row.get(5).map_err(|e| format!("seq: {e}"))?;
    let reason: Option<String> = row.get(6).map_err(|e| format!("reason: {e}"))?;
    let logical_id: Option<String> = row.get(7).map_err(|e| format!("logical_id: {e}"))?;
    let sub_agent_id: Option<String> = row.get(8).map_err(|e| format!("sub_agent_id: {e}"))?;
    let recipient: Option<String> = row.get(9).map_err(|e| format!("recipient: {e}"))?;

    let request_id: [u8; 16] = rid_blob
        .try_into()
        .map_err(|_| "invalid terminal_outcomes request_id length".to_string())?;
    let digest: [u8; 32] = digest_blob
        .try_into()
        .map_err(|_| "invalid terminal_outcomes payload_digest length".to_string())?;
    let outcome = DirectSendTerminal::from_wire(&status, error, reason)
        .ok_or_else(|| format!("invalid terminal_outcomes status {status}"))?;
    let recorded_at_ms = i64_to_u64(recorded_raw, "recorded_at_ms")?;
    let seq = i64_to_u64(seq_raw, "seq")?;
    Ok(OutcomeRow {
        request_id,
        outcome,
        digest,
        recorded_at_ms,
        seq,
        logical_id: logical_id.filter(|id| crate::dm::DmLogicalId::parse(id).is_ok()),
        sub_agent_id: sub_agent_id.filter(|id| decode_hex_array::<32>(id).is_some()),
        recipient: recipient.filter(|id| decode_hex_array::<32>(id).is_some()),
    })
}

fn decode_attempt_row(row: &rusqlite::Row<'_>) -> Result<([u8; 16], AttemptEntry), String> {
    let rid_blob: Vec<u8> = row.get(0).map_err(|e| format!("request_id: {e}"))?;
    let recipient: String = row.get(1).map_err(|e| format!("recipient: {e}"))?;
    let digests_json: String = row.get(2).map_err(|e| format!("digests_json: {e}"))?;
    let machines_json: String = row.get(3).map_err(|e| format!("machines_json: {e}"))?;
    let last_raw: i64 = row.get(4).map_err(|e| format!("last_ms: {e}"))?;
    let logical_id: Option<String> = row.get(5).map_err(|e| format!("logical_id: {e}"))?;
    let approval_since_ms = row
        .get::<_, Option<i64>>(6)
        .map_err(|e| format!("approval_since_ms: {e}"))?
        .and_then(|ms| u64::try_from(ms).ok());

    let request_id: [u8; 16] = rid_blob
        .try_into()
        .map_err(|_| "invalid attempt_records request_id length".to_string())?;
    if decode_hex_array::<32>(&recipient).is_none() {
        return Err("invalid attempt_records recipient".to_string());
    }
    let digest_hexes: Vec<String> = serde_json::from_str(&digests_json)
        .map_err(|e| format!("invalid attempt_records digests_json: {e}"))?;
    let digests = digest_hexes
        .iter()
        .map(|d| decode_hex_array::<32>(d))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| "invalid attempt_records digest hex".to_string())?;
    if digests.is_empty() || digests.len() > DIRECT_SEND_ATTEMPT_DIGESTS_CAP {
        return Err("invalid attempt_records digest count".to_string());
    }
    let machine_hexes: Vec<String> = serde_json::from_str(&machines_json)
        .map_err(|e| format!("invalid attempt_records machines_json: {e}"))?;
    let machines = machine_hexes
        .iter()
        .map(|m| decode_hex_array::<32>(m).map(MachineId))
        .collect::<Option<Vec<_>>>()
        .filter(|m| m.len() <= DIRECT_SEND_ATTEMPT_MACHINES_CAP)
        .ok_or_else(|| "invalid attempt_records machines".to_string())?;
    let last_ms = i64_to_u64(last_raw, "last_ms")?;
    Ok((
        request_id,
        AttemptEntry {
            recipient,
            logical_id,
            digests,
            machines,
            last_ms,
            approval_since_ms,
        },
    ))
}

fn read_and_validate_db(
    conn: &Connection,
    db_path: &Path,
    wall_now_ms: u64,
) -> Result<ReadDbState, StoreOpenError> {
    let caps = DIRECT_SEND_OUTBOX_CAPS;
    let mut entries: OutboxMap<DirectSendObligation> = HashMap::new();
    let mut last_real_attempt_walls: HashMap<String, u64> = HashMap::new();
    let mut part_usage: HashMap<String, (usize, usize)> = HashMap::new();
    let mut total_count = 0usize;
    let mut total_bytes = 0usize;
    let mut skipped_over_cap = 0usize;
    {
        let mut stmt = conn
            .prepare(
                "SELECT recipient, request_id, logical_id, payload,
                        deliver_until_ms, first_seen_ms, retry_count,
                        next_retry_at_ms, last_error, options_json,
                        last_real_attempt_wall_ms
                 FROM obligations
                 ORDER BY first_seen_ms ASC, recipient ASC, request_id ASC",
            )
            .map_err(|e| classify_sqlite_error("prepare read obligations", e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| classify_sqlite_error("query obligations", e))?;
        while let Some(row) = rows
            .next()
            .map_err(|e| classify_sqlite_error("step obligations", e))?
        {
            let (obligation, last_real_wall) = match decode_obligation_row(row) {
                Ok(decoded) => decoded,
                Err(reason) => {
                    tracing::warn!(
                        path = %db_path.display(),
                        error = %reason,
                        "skipping invalid obligation row at load"
                    );
                    continue;
                }
            };
            let size = obligation.byte_size();
            let (part_count, part_bytes) = part_usage
                .get(&obligation.recipient)
                .copied()
                .unwrap_or((0, 0));
            if part_count >= caps.per_partition
                || part_bytes.saturating_add(size) > caps.per_partition_bytes
                || total_count >= caps.total
                || total_bytes.saturating_add(size) > caps.total_bytes
            {
                skipped_over_cap += 1;
                tracing::warn!(
                    path = %db_path.display(),
                    recipient = %obligation.recipient,
                    request_id = %obligation.request_id,
                    "skipping over-cap obligation row at load"
                );
                continue;
            }
            part_usage.insert(
                obligation.recipient.clone(),
                (part_count + 1, part_bytes.saturating_add(size)),
            );
            total_count += 1;
            total_bytes = total_bytes.saturating_add(size);
            if let Some(wall) = last_real_wall {
                last_real_attempt_walls
                    .entry(obligation.recipient.clone())
                    .and_modify(|existing| *existing = (*existing).max(wall))
                    .or_insert(wall);
            }
            entries
                .entry(obligation.recipient.clone())
                .or_default()
                .push(obligation);
        }
    }
    if skipped_over_cap > 0 {
        tracing::warn!(
            path = %db_path.display(),
            skipped = skipped_over_cap,
            loaded = total_count,
            "trimmed over-cap obligation rows at load"
        );
    }

    let mut terminal = TerminalLedger::default();
    let restored: Vec<OutcomeRow>;
    let mut has_expired_ledger_rows = false;
    {
        let mut stmt = conn
            .prepare(
                "SELECT request_id, status, error, payload_digest, recorded_at_ms, seq, reason,
                        logical_id, sub_agent_id, recipient
                 FROM terminal_outcomes
                 ORDER BY seq DESC",
            )
            .map_err(|e| classify_sqlite_error("prepare read terminal_outcomes", e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| classify_sqlite_error("query terminal_outcomes", e))?;
        let mut kept_outcomes = Vec::new();
        let mut capped_outcomes = 0usize;
        let mut skipped_over_cap_outcomes = 0usize;
        while let Some(row) = rows
            .next()
            .map_err(|e| classify_sqlite_error("step terminal_outcomes", e))?
        {
            let outcome_row = match decode_outcome_row(row) {
                Ok(decoded) => decoded,
                Err(reason) => {
                    tracing::warn!(
                        path = %db_path.display(),
                        error = %reason,
                        "skipping invalid terminal_outcomes row at load"
                    );
                    continue;
                }
            };
            // The ledger expires an old or over-cap pending approval itself,
            // so that its expiry is announced.
            if matches!(outcome_row.outcome, DirectSendTerminal::PendingApproval) {
                kept_outcomes.push(outcome_row);
                continue;
            }
            if !kept(outcome_row.recorded_at_ms, wall_now_ms) {
                has_expired_ledger_rows = true;
                continue;
            }
            if capped_outcomes >= DIRECT_SEND_OUTCOMES_CAP {
                skipped_over_cap_outcomes += 1;
                has_expired_ledger_rows = true;
                continue;
            }
            capped_outcomes += 1;
            kept_outcomes.push(outcome_row);
        }
        if skipped_over_cap_outcomes > 0 {
            tracing::warn!(
                path = %db_path.display(),
                skipped = skipped_over_cap_outcomes,
                "trimmed over-cap terminal_outcomes rows at load"
            );
        }
        restored = kept_outcomes;
    }
    let pending_since: HashMap<[u8; 16], u64> = restored
        .iter()
        .filter(|row| matches!(row.outcome, DirectSendTerminal::PendingApproval))
        .map(|row| (row.request_id, row.recorded_at_ms))
        .collect();

    {
        let mut stmt = conn
            .prepare(
                "SELECT request_id, recipient, digests_json, machines_json, last_ms, logical_id,
                        approval_since_ms
                 FROM attempt_records
                 ORDER BY last_ms DESC, request_id DESC",
            )
            .map_err(|e| classify_sqlite_error("prepare read attempt_records", e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| classify_sqlite_error("query attempt_records", e))?;
        let mut skipped_over_cap_attempts = 0usize;
        let mut capped_attempts = 0usize;
        while let Some(row) = rows
            .next()
            .map_err(|e| classify_sqlite_error("step attempt_records", e))?
        {
            let (request_id, mut attempt) = match decode_attempt_row(row) {
                Ok(decoded) => decoded,
                Err(reason) => {
                    tracing::warn!(
                        path = %db_path.display(),
                        error = %reason,
                        "skipping invalid attempt_records row at load"
                    );
                    continue;
                }
            };
            if let Some(recorded_at_ms) = pending_since.get(&request_id) {
                attempt.approval_since_ms.get_or_insert(*recorded_at_ms);
                terminal.attempts.insert(request_id, attempt);
                continue;
            }
            if !kept(attempt.last_ms, wall_now_ms) {
                has_expired_ledger_rows = true;
                continue;
            }
            if capped_attempts >= DIRECT_SEND_OUTCOMES_CAP {
                skipped_over_cap_attempts += 1;
                has_expired_ledger_rows = true;
                continue;
            }
            capped_attempts += 1;
            terminal.attempts.insert(request_id, attempt);
        }
        if skipped_over_cap_attempts > 0 {
            tracing::warn!(
                path = %db_path.display(),
                skipped = skipped_over_cap_attempts,
                "trimmed over-cap attempt_records rows at load"
            );
        }
    }

    let meta: Vec<_> = restored
        .iter()
        .filter_map(|row| {
            Some((
                row.request_id,
                row.logical_id.clone()?,
                row.sub_agent_id.clone(),
            ))
        })
        .collect();
    for row in restored.into_iter().rev() {
        terminal.restore_outcome(row, wall_now_ms);
    }
    for (request_id, logical_id, sub_agent_id) in meta {
        let recorded_at_ms = terminal.entries.get(&request_id).map(|e| e.recorded_at_ms);
        if let Some(recorded_at_ms) = recorded_at_ms {
            terminal.insert_obligation_meta(request_id, &logical_id, sub_agent_id, recorded_at_ms);
        }
    }
    terminal.cap_obligation_meta();
    terminal.prune(wall_now_ms);
    Ok(ReadDbState {
        entries,
        last_real_attempt_walls,
        terminal,
        has_expired_ledger_rows,
    })
}

fn upsert_obligation_tx(
    tx: &Transaction<'_>,
    obligation: &DirectSendObligation,
    last_real_attempt_wall_ms: Option<u64>,
) -> Result<(), String> {
    let options_json = serde_json::to_string(&obligation.options)
        .map_err(|e| format!("encode options_json: {e}"))?;
    tx.execute(
        "INSERT OR REPLACE INTO obligations (
             recipient, request_id, logical_id, payload,
             deliver_until_ms, first_seen_ms, retry_count,
             next_retry_at_ms, last_error, options_json,
             last_real_attempt_wall_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            &obligation.recipient,
            &obligation.request_id,
            &obligation.logical_id,
            &obligation.payload,
            u64_to_i64(obligation.deliver_until_ms),
            u64_to_i64(obligation.first_seen_ms),
            i64::from(obligation.retry_count),
            u64_to_i64(obligation.next_retry_at_ms),
            obligation.last_error.as_deref(),
            &options_json,
            last_real_attempt_wall_ms.map(u64_to_i64),
        ],
    )
    .map_err(|e| format!("upsert obligation: {e}"))?;
    Ok(())
}

fn insert_ignore_obligation_tx(
    tx: &Transaction<'_>,
    obligation: &DirectSendObligation,
) -> Result<(), String> {
    let options_json = serde_json::to_string(&obligation.options)
        .map_err(|e| format!("encode options_json: {e}"))?;
    tx.execute(
        "INSERT OR IGNORE INTO obligations (
             recipient, request_id, logical_id, payload,
             deliver_until_ms, first_seen_ms, retry_count,
             next_retry_at_ms, last_error, options_json,
             last_real_attempt_wall_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)",
        params![
            &obligation.recipient,
            &obligation.request_id,
            &obligation.logical_id,
            &obligation.payload,
            u64_to_i64(obligation.deliver_until_ms),
            u64_to_i64(obligation.first_seen_ms),
            i64::from(obligation.retry_count),
            u64_to_i64(obligation.next_retry_at_ms),
            obligation.last_error.as_deref(),
            &options_json,
        ],
    )
    .map_err(|e| format!("migrate obligation: {e}"))?;
    Ok(())
}

fn upsert_outcome_tx(tx: &Transaction<'_>, row: &OutcomeRow) -> Result<(), String> {
    let (status, error, reason) = row.outcome.wire();
    tx.execute(
        "INSERT OR REPLACE INTO terminal_outcomes (
             request_id, status, error, payload_digest, recorded_at_ms, seq, reason,
             logical_id, sub_agent_id, recipient
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            row.request_id.as_slice(),
            status,
            error.as_deref(),
            row.digest.as_slice(),
            u64_to_i64(row.recorded_at_ms),
            u64_to_i64(row.seq),
            reason.as_deref(),
            row.logical_id.as_deref(),
            row.sub_agent_id.as_deref(),
            row.recipient.as_deref(),
        ],
    )
    .map_err(|e| format!("upsert terminal_outcomes: {e}"))?;
    Ok(())
}

fn insert_ignore_outcome_tx(tx: &Transaction<'_>, row: &OutcomeRow) -> Result<(), String> {
    let (status, error, reason) = row.outcome.wire();
    tx.execute(
        "INSERT OR IGNORE INTO terminal_outcomes (
             request_id, status, error, payload_digest, recorded_at_ms, seq, reason,
             logical_id, sub_agent_id, recipient
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            row.request_id.as_slice(),
            status,
            error.as_deref(),
            row.digest.as_slice(),
            u64_to_i64(row.recorded_at_ms),
            u64_to_i64(row.seq),
            reason.as_deref(),
            row.logical_id.as_deref(),
            row.sub_agent_id.as_deref(),
            row.recipient.as_deref(),
        ],
    )
    .map_err(|e| format!("migrate terminal_outcomes: {e}"))?;
    Ok(())
}

fn encode_attempt_json(entry: &AttemptEntry) -> Result<(String, String), String> {
    let digests: Vec<String> = entry.digests.iter().map(hex::encode).collect();
    let machines: Vec<String> = entry.machines.iter().map(|m| hex::encode(m.0)).collect();
    let digests_json =
        serde_json::to_string(&digests).map_err(|e| format!("encode digests_json: {e}"))?;
    let machines_json =
        serde_json::to_string(&machines).map_err(|e| format!("encode machines_json: {e}"))?;
    Ok((digests_json, machines_json))
}

fn upsert_attempt_tx(
    tx: &Transaction<'_>,
    request_id: &[u8; 16],
    entry: &AttemptEntry,
) -> Result<(), String> {
    let (digests_json, machines_json) = encode_attempt_json(entry)?;
    tx.execute(
        "INSERT OR REPLACE INTO attempt_records (
             request_id, recipient, digests_json, machines_json, last_ms, logical_id,
             approval_since_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            request_id.as_slice(),
            &entry.recipient,
            &digests_json,
            &machines_json,
            u64_to_i64(entry.last_ms),
            entry.logical_id.as_deref(),
            entry.approval_since_ms.map(u64_to_i64),
        ],
    )
    .map_err(|e| format!("upsert attempt_records: {e}"))?;
    Ok(())
}

fn insert_ignore_attempt_tx(
    tx: &Transaction<'_>,
    request_id: &[u8; 16],
    entry: &AttemptEntry,
) -> Result<(), String> {
    let (digests_json, machines_json) = encode_attempt_json(entry)?;
    tx.execute(
        "INSERT OR IGNORE INTO attempt_records (
             request_id, recipient, digests_json, machines_json, last_ms, logical_id,
             approval_since_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            request_id.as_slice(),
            &entry.recipient,
            &digests_json,
            &machines_json,
            u64_to_i64(entry.last_ms),
            entry.logical_id.as_deref(),
            entry.approval_since_ms.map(u64_to_i64),
        ],
    )
    .map_err(|e| format!("migrate attempt_records: {e}"))?;
    Ok(())
}

fn prune_and_cap_ledger_tx(tx: &Transaction<'_>, wall_now_ms: u64) -> Result<(), String> {
    let pending_reason = crate::dm_inbox::DM_ACK_REASON_QUEUED_PENDING_APPROVAL;
    if wall_now_ms >= DIRECT_SEND_OUTCOMES_KEEP_MS {
        let cutoff = u64_to_i64(wall_now_ms - DIRECT_SEND_OUTCOMES_KEEP_MS);
        tx.execute(
            "DELETE FROM terminal_outcomes
             WHERE NOT (status = 'pending' AND error IS NULL AND reason IS ?2)
               AND recorded_at_ms <= ?1",
            params![cutoff, pending_reason],
        )
        .map_err(|e| format!("prune expired terminal_outcomes: {e}"))?;
    }
    let pending_keep_ms =
        DIRECT_SEND_PENDING_APPROVAL_KEEP_MS + DIRECT_SEND_PENDING_APPROVAL_DB_GRACE_MS;
    if wall_now_ms >= pending_keep_ms {
        let pending_cutoff = u64_to_i64(wall_now_ms - pending_keep_ms);
        tx.execute(
            "DELETE FROM terminal_outcomes
             WHERE status = 'pending' AND error IS NULL AND reason IS ?2
               AND recorded_at_ms <= ?1",
            params![pending_cutoff, pending_reason],
        )
        .map_err(|e| format!("prune expired pending_approval outcomes: {e}"))?;
    }
    if wall_now_ms >= DIRECT_SEND_OUTCOMES_KEEP_MS {
        let cutoff = u64_to_i64(wall_now_ms - DIRECT_SEND_OUTCOMES_KEEP_MS);
        tx.execute(
            "DELETE FROM attempt_records
             WHERE last_ms <= ?1
               AND request_id NOT IN (
                   SELECT request_id FROM terminal_outcomes
                   WHERE status = 'pending' AND error IS NULL AND reason IS ?2
               )",
            params![cutoff, pending_reason],
        )
        .map_err(|e| format!("prune expired attempt_records: {e}"))?;
    }
    // The ledger enforces the pending-approval cap, because it must announce
    // each approval it drops.
    let cap = i64::try_from(DIRECT_SEND_OUTCOMES_CAP).unwrap_or(i64::MAX);
    tx.execute(
        "DELETE FROM terminal_outcomes
         WHERE request_id IN (
             SELECT request_id FROM terminal_outcomes
             WHERE NOT (status = 'pending' AND error IS NULL AND reason IS ?2)
             ORDER BY seq DESC
             LIMIT -1 OFFSET ?1
         )",
        params![cap, pending_reason],
    )
    .map_err(|e| format!("cap terminal_outcomes: {e}"))?;
    tx.execute(
        "DELETE FROM attempt_records
         WHERE request_id IN (
             SELECT request_id FROM attempt_records
             WHERE request_id NOT IN (
                 SELECT request_id FROM terminal_outcomes
                 WHERE status = 'pending' AND error IS NULL AND reason IS ?2
             )
             ORDER BY last_ms DESC, request_id DESC
             LIMIT -1 OFFSET ?1
         )",
        params![cap, pending_reason],
    )
    .map_err(|e| format!("cap attempt_records: {e}"))?;
    Ok(())
}

fn u64_to_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn i64_to_u64(value: i64, field: &str) -> Result<u64, String> {
    u64::try_from(value).map_err(|_| format!("negative {field} {value}"))
}

pub(super) fn aside_corrupt_path(path: &Path, stamp: u64) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".corrupt-{stamp}"));
    PathBuf::from(name)
}

pub(super) fn migrated_aside_path(path: &Path, stamp: u64) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".migrated-{stamp}"));
    PathBuf::from(name)
}

fn companion_path(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

pub(super) fn move_db_aside(db_path: &Path, stamp: u64) -> PathBuf {
    let aside = aside_corrupt_path(db_path, stamp);
    let _ = std::fs::rename(db_path, &aside);
    // Companion WAL/SHM files must move with the main db so a fresh db never replays corrupt WAL frames.
    for suffix in ["-wal", "-shm"] {
        let src = companion_path(db_path, suffix);
        if src.exists() {
            let dst = companion_path(&aside, suffix);
            let _ = std::fs::rename(&src, &dst);
        }
    }
    aside
}

#[cfg(unix)]
fn enforce_wal_permissions(db_path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["-wal", "-shm"] {
        let path = companion_path(db_path, suffix);
        if path.exists() {
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
    }
}

#[cfg(not(unix))]
fn enforce_wal_permissions(_db_path: &Path) {}
