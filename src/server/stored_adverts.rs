//! Signed capability adverts of known contacts, kept across restarts
//! (`<data_dir>/capability-adverts.bin`).
//!
//! A durable DM requires the recipient's current v2 capability advert.
//! `CapabilityStore` lives in memory only and peers republish only every 600 s,
//! so without this record a restarted daemon refuses durable sends to contacts
//! with 409 `recipient_ack_semantics_unavailable` until the gossip mesh forms
//! and a targeted refresh succeeds.
//!
//! The file grants no new trust: it stores each advert as the peer signed it
//! along with its ML-DSA-65 public key, and startup re-verifies every entry
//! through the live ingest path (agent ID match, both ML-DSA signatures, and
//! the 900 s lifetime from the signed timestamp).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::state::AppState;
use crate::contacts::{ContactStore, TrustLevel};
use crate::dm_capability::{now_unix_ms, CapabilityStore};
use crate::identity::AgentId;
use crate::peer_evidence::CapturedAdvert;

const FILE_NAME: &str = "capability-adverts.bin";
const FILE_MAGIC: &[u8; 4] = b"X0CA";
const FORMAT_VERSION: u32 = 1;
const MAX_ENTRIES: usize = 256;
/// Above `MAX_ENTRIES` adverts at their largest accepted size.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Debounce window after a captured advert change.
const DEBOUNCE_DELAY: Duration = Duration::from_secs(12);
/// Periodic fallback check for contact trust/block changes or TTL expirations.
const PERIODIC_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// Bounded budget for a final flush on shutdown, well inside `SERVER_TASK_GRACE`.
const SHUTDOWN_WRITE_BUDGET: Duration = Duration::from_millis(750);

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, Deserialize)]
struct AdvertFile {
    version: u32,
    #[serde(deserialize_with = "deserialize_bounded_entries")]
    entries: Vec<StoredAdvert>,
}

fn deserialize_bounded_entries<'de, D>(deserializer: D) -> Result<Vec<StoredAdvert>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedVecVisitor;

    impl<'de> serde::de::Visitor<'de> for BoundedVecVisitor {
        type Value = Vec<StoredAdvert>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "at most {MAX_ENTRIES} stored adverts")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            if let Some(len) = seq.size_hint() {
                if len > MAX_ENTRIES {
                    return Err(serde::de::Error::custom("too many stored adverts"));
                }
            }
            let mut entries = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_ENTRIES));
            while let Some(entry) = seq.next_element::<StoredAdvert>()? {
                if entries.len() >= MAX_ENTRIES {
                    return Err(serde::de::Error::custom("too many stored adverts"));
                }
                entries.push(entry);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_seq(BoundedVecVisitor)
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredAdvert {
    public_key: Vec<u8>,
    advert: Vec<u8>,
}

/// Canonical summary of a record's entries; equality skips redundant writes.
type RecordVersion = Vec<(AgentId, u64)>;

/// Removes an armed temporary file if a write errors or its future is cancelled.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn empty() -> Self {
        Self { path: None }
    }

    fn arm(&mut self, path: PathBuf) {
        self.path = Some(path);
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

pub(super) fn path_in(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE_NAME)
}

fn encode_file(entries: Vec<(AgentId, CapturedAdvert)>) -> Result<Vec<u8>, postcard::Error> {
    let body = postcard::to_stdvec(&AdvertFile {
        version: FORMAT_VERSION,
        entries: entries
            .into_iter()
            .map(|(_, captured)| StoredAdvert {
                public_key: captured.public_key,
                advert: captured.bytes,
            })
            .collect(),
    })?;
    let mut out = Vec::with_capacity(FILE_MAGIC.len() + body.len());
    out.extend_from_slice(FILE_MAGIC);
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_file(bytes: &[u8]) -> Option<AdvertFile> {
    let body = bytes.strip_prefix(FILE_MAGIC)?;
    let (file, rest) = postcard::take_from_bytes::<AdvertFile>(body).ok()?;
    if !rest.is_empty() || file.version != FORMAT_VERSION || file.entries.len() > MAX_ENTRIES {
        return None;
    }
    Some(file)
}

fn non_blocked_contacts(contacts: &ContactStore) -> HashSet<AgentId> {
    contacts
        .list()
        .into_iter()
        .filter(|contact| contact.trust_level != TrustLevel::Blocked)
        .map(|contact| contact.agent_id)
        .collect()
}

/// Fresh adverts of non-blocked contacts. Over the cap, trusted contacts come
/// first, then newest adverts; output is sorted canonically by `AgentId`.
fn snapshot(
    contacts: &ContactStore,
    store: &CapabilityStore,
    now_ms: u64,
) -> Vec<(AgentId, CapturedAdvert)> {
    snapshot_with_cap(contacts, store, now_ms, MAX_ENTRIES)
}

fn snapshot_with_cap(
    contacts: &ContactStore,
    store: &CapabilityStore,
    now_ms: u64,
    cap: usize,
) -> Vec<(AgentId, CapturedAdvert)> {
    let mut entries: Vec<(bool, AgentId, CapturedAdvert)> = contacts
        .list()
        .into_iter()
        .filter(|contact| contact.trust_level != TrustLevel::Blocked)
        .filter_map(|contact| {
            let advert = store.evidence_wire.advert(contact.agent_id, now_ms)?;
            let trusted = contact.trust_level == TrustLevel::Trusted;
            Some((trusted, contact.agent_id, advert))
        })
        .collect();
    entries.sort_by_key(|(trusted, agent, advert)| {
        (
            std::cmp::Reverse((*trusted, advert.created_at_unix_ms)),
            agent.0,
        )
    });
    entries.truncate(cap);
    let mut entries: Vec<(AgentId, CapturedAdvert)> = entries
        .into_iter()
        .map(|(_, agent, advert)| (agent, advert))
        .collect();
    entries.sort_by_key(|(agent, _)| agent.0);
    entries
}

fn record_version(entries: &[(AgentId, CapturedAdvert)]) -> RecordVersion {
    entries
        .iter()
        .map(|(agent, advert)| (*agent, advert.created_at_unix_ms))
        .collect()
}

fn write_file_blocking(
    data_dir: &Path,
    path: &Path,
    tmp_path: &Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    use std::io::Write as _;

    std::fs::create_dir_all(data_dir)?;
    let mut guard = TempFileGuard::empty();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(tmp_path)?;
    guard.arm(tmp_path.to_path_buf());
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    std::fs::rename(tmp_path, path)?;
    guard.disarm();

    if let Ok(dir) = std::fs::File::open(data_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

async fn write(
    data_dir: &Path,
    entries: Vec<(AgentId, CapturedAdvert)>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bytes = encode_file(entries)?;
    let data_dir = data_dir.to_path_buf();
    let path = path_in(&data_dir);
    let unique = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{FILE_NAME}.{}.{unique}.tmp", std::process::id()));
    let op = move || write_file_blocking(&data_dir, &path, &tmp_path, &bytes);
    if crate::w3h_inline::shim_active() {
        op()?;
    } else {
        tokio::task::spawn_blocking(op)
            .await
            .map_err(std::io::Error::other)??;
    }
    Ok(())
}

fn is_stale_temp_file_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let Some(middle) = name
        .strip_prefix('.')
        .and_then(|s| s.strip_prefix(FILE_NAME))
        .and_then(|s| s.strip_prefix('.'))
        .and_then(|s| s.strip_suffix(".tmp"))
    else {
        return false;
    };
    !middle.is_empty()
}

async fn sweep_stale_temp_files(data_dir: &Path) {
    let Ok(mut entries) = crate::w3h_inline::fs::read_dir(data_dir).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if is_stale_temp_file_name(&entry.file_name()) {
            let _ = crate::w3h_inline::fs::remove_file(entry.path()).await;
        }
    }
}

/// Read, verify, and ingest the persisted adverts in `data_dir`. Missing,
/// unreadable, oversized, or unrecognized files result in a cold start (`0`).
async fn load_into(
    data_dir: &Path,
    allowed_contacts: HashSet<AgentId>,
    store: Arc<CapabilityStore>,
    self_agent: AgentId,
) -> usize {
    let path = path_in(data_dir);
    let bytes = match read_bounded(&path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return 0,
        Err(error) => {
            tracing::warn!(path = %path.display(), "stored capability adverts not read: {error}");
            return 0;
        }
    };
    let path_for_log = path.clone();
    let verify = move || {
        let Some(file) = decode_file(&bytes) else {
            tracing::warn!(
                path = %path_for_log.display(),
                "stored capability adverts have an unknown format; ignored"
            );
            return 0;
        };
        file.entries
            .into_iter()
            .take(MAX_ENTRIES)
            .filter(|entry| {
                let Ok(key) = ant_quic::MlDsaPublicKey::from_bytes(&entry.public_key) else {
                    return false;
                };
                let agent_id = AgentId::from_public_key(&key);
                if !allowed_contacts.contains(&agent_id) {
                    return false;
                }
                crate::dm_capability_service::ingest_keyed_capability_advert(
                    &store,
                    self_agent,
                    &entry.public_key,
                    &entry.advert,
                    false,
                )
            })
            .count()
    };
    if crate::w3h_inline::shim_active() {
        verify()
    } else {
        match tokio::task::spawn_blocking(verify).await {
            Ok(loaded) => loaded,
            Err(error) => {
                tracing::warn!(path = %path.display(), "stored capability advert verify failed: {error}");
                0
            }
        }
    }
}

async fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    if crate::w3h_inline::fs::metadata(path).await?.len() > MAX_FILE_BYTES {
        return Err(std::io::Error::other("file is too large"));
    }
    let bytes = crate::w3h_inline::fs::read(path).await?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::Error::other("file is too large"));
    }
    Ok(bytes)
}

struct WriterContext {
    data_dir: PathBuf,
    contacts: Arc<tokio::sync::RwLock<ContactStore>>,
    store: Arc<CapabilityStore>,
    shutdown: tokio_util::sync::CancellationToken,
    debounce_delay: Duration,
    periodic_interval: Duration,
    shutdown_budget: Duration,
    #[cfg(test)]
    writes: Arc<AtomicU64>,
}

async fn write_if_changed(ctx: &WriterContext, written: &mut RecordVersion) {
    let entries = {
        let contacts = ctx.contacts.read().await;
        snapshot(&contacts, &ctx.store, now_unix_ms())
    };
    let version = record_version(&entries);
    if version == *written {
        return;
    }
    match write(&ctx.data_dir, entries).await {
        Ok(()) => {
            *written = version;
            #[cfg(test)]
            ctx.writes.fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => tracing::warn!("stored capability adverts not written: {error}"),
    }
}

async fn flush_on_shutdown(ctx: &WriterContext, written: &mut RecordVersion) {
    let _ = tokio::time::timeout(ctx.shutdown_budget, write_if_changed(ctx, written)).await;
}

async fn write_while_watching_shutdown(ctx: &WriterContext, written: &mut RecordVersion) -> bool {
    let deadline = {
        let write_fut = write_if_changed(ctx, written);
        tokio::pin!(write_fut);
        tokio::select! {
            biased;
            () = &mut write_fut => return false,
            () = ctx.shutdown.cancelled() => {
                let deadline = tokio::time::Instant::now() + ctx.shutdown_budget;
                if tokio::time::timeout_at(deadline, &mut write_fut).await.is_err() {
                    return true;
                }
                deadline
            }
        }
    };
    let _ = tokio::time::timeout_at(deadline, write_if_changed(ctx, written)).await;
    true
}

async fn run_writer(ctx: WriterContext, mut written: RecordVersion) {
    let mut flush_deadline: Option<tokio::time::Instant> = None;
    loop {
        if let Some(deadline) = flush_deadline {
            tokio::select! {
                biased;
                () = ctx.shutdown.cancelled() => {
                    flush_on_shutdown(&ctx, &mut written).await;
                    break;
                }
                () = tokio::time::sleep_until(deadline) => {
                    flush_deadline = None;
                    if write_while_watching_shutdown(&ctx, &mut written).await {
                        break;
                    }
                }
            }
        } else {
            tokio::select! {
                biased;
                () = ctx.shutdown.cancelled() => {
                    flush_on_shutdown(&ctx, &mut written).await;
                    break;
                }
                () = ctx.store.evidence_wire.advert_changed.notified() => {
                    flush_deadline = Some(tokio::time::Instant::now() + ctx.debounce_delay);
                }
                () = tokio::time::sleep(ctx.periodic_interval) => {
                    if write_while_watching_shutdown(&ctx, &mut written).await {
                        break;
                    }
                }
            }
        }
    }
}

/// Load persisted adverts before networking starts, then keep the file current
/// until shutdown.
pub(super) async fn start(state: &Arc<AppState>) -> tokio::task::JoinHandle<()> {
    sweep_stale_temp_files(&state.data_dir).await;
    let allowed_contacts = {
        let contacts = state.contacts.read().await;
        non_blocked_contacts(&contacts)
    };
    let store = state.agent.capability_store();
    let loaded = load_into(
        &state.data_dir,
        allowed_contacts,
        Arc::clone(&store),
        state.agent.agent_id(),
    )
    .await;
    tracing::info!(loaded, "stored capability adverts loaded");

    let initial_written = {
        let contacts = state.contacts.read().await;
        record_version(&snapshot(&contacts, &store, now_unix_ms()))
    };
    let ctx = WriterContext {
        data_dir: state.data_dir.clone(),
        contacts: Arc::clone(&state.contacts),
        store,
        shutdown: state.shutdown_started.clone(),
        debounce_delay: DEBOUNCE_DELAY,
        periodic_interval: PERIODIC_CHECK_INTERVAL,
        shutdown_budget: SHUTDOWN_WRITE_BUDGET,
        #[cfg(test)]
        writes: Arc::new(AtomicU64::new(0)),
    };
    tokio::spawn(run_writer(ctx, initial_written))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{AgentCertificate, AgentKeypair, MachineKeypair, UserId};
    use crate::peer_evidence::{
        record_for_test, EvidenceConfig, EvidencePolicy, IngestSource, PeerEvidenceStore, GROUP,
    };
    use std::sync::Mutex as StdMutex;

    struct Peer {
        agent: AgentKeypair,
        machine: MachineKeypair,
    }

    impl Peer {
        fn new() -> Self {
            Self {
                agent: AgentKeypair::generate().expect("agent key"),
                machine: MachineKeypair::generate().expect("machine key"),
            }
        }

        fn advert(&self, created_at_unix_ms: u64) -> CapturedAdvert {
            let record = record_for_test(
                &self.agent,
                &self.machine,
                created_at_unix_ms,
                created_at_unix_ms,
            );
            CapturedAdvert {
                bytes: record.advert,
                public_key: self.agent.public_key().as_bytes().to_vec(),
                created_at_unix_ms,
            }
        }

        fn ingest(&self, store: &CapabilityStore, created_at_unix_ms: u64) {
            let advert = self.advert(created_at_unix_ms);
            assert!(
                crate::dm_capability_service::ingest_keyed_capability_advert(
                    store,
                    SELF_AGENT,
                    &advert.public_key,
                    &advert.bytes,
                    false,
                )
            );
        }
    }

    struct GroupPeerPolicy {
        peers: StdMutex<HashSet<AgentId>>,
    }

    impl GroupPeerPolicy {
        fn with(agent: AgentId) -> Arc<Self> {
            let mut set = HashSet::new();
            set.insert(agent);
            Arc::new(Self {
                peers: StdMutex::new(set),
            })
        }
    }

    impl EvidencePolicy for GroupPeerPolicy {
        fn relation(
            &self,
            agent: AgentId,
            _: crate::identity::MachineId,
            _: Option<&AgentCertificate>,
            _: u64,
        ) -> u8 {
            if self.peers.lock().expect("policy lock").contains(&agent) {
                GROUP
            } else {
                0
            }
        }

        fn revoked(&self, _: AgentId, _: crate::identity::MachineId, _: Option<UserId>) -> bool {
            false
        }

        fn contains_agent(&self, agent: AgentId, _: u64) -> bool {
            self.peers.lock().expect("policy lock").contains(&agent)
        }
    }

    const SELF_AGENT: AgentId = AgentId([1; 32]);

    #[tokio::test]
    async fn contacts_adverts_round_trip_with_0600_and_blocked_or_strangers_excluded() {
        let dir = tempfile::tempdir().expect("dir");
        let (friend, blocked, stranger) = (Peer::new(), Peer::new(), Peer::new());
        let now = now_unix_ms();
        let before = CapabilityStore::new();
        for peer in [&friend, &blocked, &stranger] {
            peer.ingest(&before, now);
        }
        let mut contacts = ContactStore::new(dir.path().join("contacts.json"));
        contacts.set_trust(&friend.agent.agent_id(), TrustLevel::Known);
        contacts.set_trust(&blocked.agent.agent_id(), TrustLevel::Blocked);

        write(dir.path(), snapshot(&contacts, &before, now))
            .await
            .expect("write");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path_in(dir.path()))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let after = Arc::new(CapabilityStore::new());
        let loaded = load_into(
            dir.path(),
            non_blocked_contacts(&contacts),
            Arc::clone(&after),
            SELF_AGENT,
        )
        .await;
        assert_eq!(loaded, 1);

        let binding = after
            .lookup_binding(&friend.agent.agent_id())
            .expect("friend binding");
        assert_eq!(binding.machine_id, friend.machine.machine_id());
        assert!(after.lookup_binding(&blocked.agent.agent_id()).is_none());
        assert!(after.lookup_binding(&stranger.agent.agent_id()).is_none());
        // Loaded advert is captured back into `evidence_wire` so a second restart keeps it.
        assert_eq!(snapshot(&contacts, &after, now).len(), 1);
    }

    #[tokio::test]
    async fn blocked_and_stranger_entries_in_file_are_rejected_on_load() {
        let dir = tempfile::tempdir().expect("dir");
        let (friend, blocked, stranger) = (Peer::new(), Peer::new(), Peer::new());
        let now = now_unix_ms();

        // Write a file containing all three before blocking/removing.
        write(
            dir.path(),
            vec![
                (friend.agent.agent_id(), friend.advert(now)),
                (blocked.agent.agent_id(), blocked.advert(now)),
                (stranger.agent.agent_id(), stranger.advert(now)),
            ],
        )
        .await
        .expect("write");

        let mut contacts = ContactStore::new(dir.path().join("contacts.json"));
        contacts.set_trust(&friend.agent.agent_id(), TrustLevel::Known);
        contacts.set_trust(&blocked.agent.agent_id(), TrustLevel::Blocked);

        let store = Arc::new(CapabilityStore::new());
        let loaded = load_into(
            dir.path(),
            non_blocked_contacts(&contacts),
            Arc::clone(&store),
            SELF_AGENT,
        )
        .await;
        assert_eq!(loaded, 1);
        assert!(store.lookup_binding(&friend.agent.agent_id()).is_some());
        assert!(store.lookup_binding(&blocked.agent.agent_id()).is_none());
        assert!(store.lookup_binding(&stranger.agent.agent_id()).is_none());
    }

    #[test]
    fn snapshot_prioritizes_trusted_then_newest_within_cap() {
        let dir = tempfile::tempdir().expect("dir");
        let (trusted_old, known_new, known_old) = (Peer::new(), Peer::new(), Peer::new());
        let now = now_unix_ms();
        let store = CapabilityStore::new();
        trusted_old.ingest(&store, now - 5_000);
        known_new.ingest(&store, now);
        known_old.ingest(&store, now - 10_000);

        let mut contacts = ContactStore::new(dir.path().join("contacts.json"));
        contacts.set_trust(&trusted_old.agent.agent_id(), TrustLevel::Trusted);
        contacts.set_trust(&known_new.agent.agent_id(), TrustLevel::Known);
        contacts.set_trust(&known_old.agent.agent_id(), TrustLevel::Known);

        let kept = snapshot_with_cap(&contacts, &store, now, 2);
        let kept_ids: HashSet<AgentId> = kept.iter().map(|(id, _)| *id).collect();
        assert_eq!(kept_ids.len(), 2);
        assert!(kept_ids.contains(&trusted_old.agent.agent_id()));
        assert!(kept_ids.contains(&known_new.agent.agent_id()));
        assert!(!kept_ids.contains(&known_old.agent.agent_id()));
    }

    #[tokio::test]
    async fn expired_altered_and_wrong_key_adverts_are_rejected() {
        let dir = tempfile::tempdir().expect("dir");
        let now = now_unix_ms();
        let ttl_ms = crate::dm_capability::ADVERT_CACHE_TTL_SECS * 1_000;
        let (expired, altered, foreign) = (Peer::new(), Peer::new(), Peer::new());
        let mut altered_advert = altered.advert(now);
        altered_advert.bytes[200] ^= 1;
        let mut foreign_advert = foreign.advert(now);
        foreign_advert.public_key = altered.agent.public_key().as_bytes().to_vec();

        let mut contacts = ContactStore::new(dir.path().join("contacts.json"));
        for peer in [&expired, &altered, &foreign] {
            contacts.set_trust(&peer.agent.agent_id(), TrustLevel::Known);
        }

        write(
            dir.path(),
            vec![
                (expired.agent.agent_id(), expired.advert(now - ttl_ms)),
                (altered.agent.agent_id(), altered_advert),
                (foreign.agent.agent_id(), foreign_advert),
            ],
        )
        .await
        .expect("write");

        let store = Arc::new(CapabilityStore::new());
        let loaded = load_into(
            dir.path(),
            non_blocked_contacts(&contacts),
            Arc::clone(&store),
            SELF_AGENT,
        )
        .await;
        assert_eq!(loaded, 0);
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn bad_header_trailing_bytes_and_missing_file_cold_start() {
        let dir = tempfile::tempdir().expect("dir");
        let friend = Peer::new();
        let now = now_unix_ms();
        let mut contacts = ContactStore::new(dir.path().join("contacts.json"));
        contacts.set_trust(&friend.agent.agent_id(), TrustLevel::Known);
        let allowed = non_blocked_contacts(&contacts);

        // Missing file -> cold start.
        let store = Arc::new(CapabilityStore::new());
        assert_eq!(
            load_into(dir.path(), allowed.clone(), Arc::clone(&store), SELF_AGENT).await,
            0
        );

        // Trailing bytes after valid postcard body -> rejected (A15 exact consumption).
        let mut valid =
            encode_file(vec![(friend.agent.agent_id(), friend.advert(now))]).expect("encode");
        valid.push(0x00);
        std::fs::write(path_in(dir.path()), &valid).expect("write trailing");
        assert_eq!(
            load_into(dir.path(), allowed.clone(), Arc::clone(&store), SELF_AGENT).await,
            0
        );
        assert!(store.is_empty());

        // Bad magic header -> rejected.
        let mut bad_magic =
            encode_file(vec![(friend.agent.agent_id(), friend.advert(now))]).expect("encode");
        bad_magic[0] = b'Z';
        std::fs::write(path_in(dir.path()), &bad_magic).expect("write bad magic");
        assert_eq!(
            load_into(dir.path(), allowed.clone(), Arc::clone(&store), SELF_AGENT).await,
            0
        );

        // Wrong format version -> rejected.
        let raw_v2 = postcard::to_stdvec(&AdvertFile {
            version: 2,
            entries: vec![StoredAdvert {
                public_key: friend.advert(now).public_key,
                advert: friend.advert(now).bytes,
            }],
        })
        .expect("encode v2");
        let mut bad_ver = Vec::from(*FILE_MAGIC);
        bad_ver.extend_from_slice(&raw_v2);
        std::fs::write(path_in(dir.path()), &bad_ver).expect("write bad version");
        assert_eq!(
            load_into(dir.path(), allowed.clone(), Arc::clone(&store), SELF_AGENT).await,
            0
        );

        // Unreadable garbage bytes -> cold start.
        std::fs::write(path_in(dir.path()), b"not a record").expect("write garbage");
        assert_eq!(
            load_into(dir.path(), allowed.clone(), Arc::clone(&store), SELF_AGENT).await,
            0
        );
        assert!(store.is_empty());

        // Truncated valid file -> cold start.
        let valid =
            encode_file(vec![(friend.agent.agent_id(), friend.advert(now))]).expect("encode");
        for cut in [valid.len() / 2, valid.len() - 1] {
            std::fs::write(path_in(dir.path()), &valid[..cut]).expect("write truncated");
            assert_eq!(
                load_into(dir.path(), allowed.clone(), Arc::clone(&store), SELF_AGENT).await,
                0
            );
            assert!(store.is_empty());
        }

        // Oversized (> MAX_FILE_BYTES) file -> cold start.
        let oversized = vec![0xAAu8; MAX_FILE_BYTES as usize + 1];
        std::fs::write(path_in(dir.path()), &oversized).expect("write oversized");
        assert_eq!(
            load_into(dir.path(), allowed.clone(), Arc::clone(&store), SELF_AGENT).await,
            0
        );
        assert!(store.is_empty());

        // Over-cap (> MAX_ENTRIES) entry count -> rejected during decode before loading.
        let over_cap_body = postcard::to_stdvec(&AdvertFile {
            version: FORMAT_VERSION,
            entries: (0..=MAX_ENTRIES)
                .map(|_| StoredAdvert {
                    public_key: Vec::new(),
                    advert: Vec::new(),
                })
                .collect(),
        })
        .expect("encode over cap");
        let mut over_cap = Vec::from(*FILE_MAGIC);
        over_cap.extend_from_slice(&over_cap_body);
        assert!(decode_file(&over_cap).is_none());
        std::fs::write(path_in(dir.path()), &over_cap).expect("write over cap");
        assert_eq!(
            load_into(dir.path(), allowed, Arc::clone(&store), SELF_AGENT).await,
            0
        );
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn reload_skips_observe_advert_and_moved_machine_updates_on_live_advert() {
        let dir = tempfile::tempdir().expect("dir");
        let evidence_dir = dir.path().join("evidence");
        std::fs::create_dir_all(&evidence_dir).expect("mkdir");

        let agent = AgentKeypair::generate().expect("agent");
        let machine_a = MachineKeypair::generate().expect("machine a");
        let machine_b = MachineKeypair::generate().expect("machine b");
        let now = now_unix_ms();
        let t1 = now - 60_000;
        let t2 = now - 10_000;

        // Seed persisted PeerEvidenceStore with peer on machine_a at t1.
        let policy = GroupPeerPolicy::with(agent.agent_id());
        let seeded_evidence = PeerEvidenceStore::open(
            &evidence_dir,
            EvidenceConfig::default(),
            policy.clone(),
            now,
        )
        .expect("open evidence");
        seeded_evidence
            .ingest(
                record_for_test(&agent, &machine_a, t1, t1),
                IngestSource::Gossip,
                now,
            )
            .expect("seed evidence");
        drop(seeded_evidence);

        // Start EvidenceRuntime backed by that PeerEvidenceStore on a CapabilityStore.
        let store = Arc::new(CapabilityStore::new());
        assert!(store.evidence.start(
            evidence_dir,
            EvidenceConfig::default(),
            policy,
            Arc::clone(&store.evidence_wire),
        ));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !store.evidence.is_ready() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "evidence runtime did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Write a persisted advert for the peer on machine_b at t2 > t1 and reload it.
        let record_b = record_for_test(&agent, &machine_b, t2, t2);
        let pubkey = agent.public_key().as_bytes().to_vec();
        let mut contacts = ContactStore::new(dir.path().join("contacts.json"));
        contacts.set_trust(&agent.agent_id(), TrustLevel::Known);
        write(
            dir.path(),
            vec![(
                agent.agent_id(),
                CapturedAdvert {
                    bytes: record_b.advert.clone(),
                    public_key: pubkey.clone(),
                    created_at_unix_ms: t2,
                },
            )],
        )
        .await
        .expect("write");

        let loaded = load_into(
            dir.path(),
            non_blocked_contacts(&contacts),
            Arc::clone(&store),
            SELF_AGENT,
        )
        .await;
        assert_eq!(loaded, 1);

        // Reload must NOT have called observe_advert / ingest_move_advert:
        // PeerEvidenceStore must still hold machine_a (not suspended/moved).
        let view = store
            .evidence
            .usable_agent(agent.agent_id(), now)
            .expect("evidence view untouched on reload");
        assert_eq!(view.announcement.machine_id, machine_a.machine_id());

        // A newer live advert for machine_c DOES trigger observe_advert -> move watermark.
        let machine_c = MachineKeypair::generate().expect("machine c");
        let t3 = now - 5_000;
        let record_c = record_for_test(&agent, &machine_c, t3, t3);
        assert!(
            crate::dm_capability_service::ingest_keyed_capability_advert(
                &store,
                SELF_AGENT,
                &pubkey,
                &record_c.advert,
                true,
            )
        );
        assert!(store.evidence.usable_agent(agent.agent_id(), now).is_none());
        // Now test a newer live advert for machine_b moving CapabilityStore from an older
        // reloaded advert (machine_a at t1) to machine_b at t2.
        let store2 = Arc::new(CapabilityStore::new());
        let record_a = record_for_test(&agent, &machine_a, t1, t1);
        write(
            dir.path(),
            vec![(
                agent.agent_id(),
                CapturedAdvert {
                    bytes: record_a.advert,
                    public_key: pubkey.clone(),
                    created_at_unix_ms: t1,
                },
            )],
        )
        .await
        .expect("write older");
        assert_eq!(
            load_into(
                dir.path(),
                non_blocked_contacts(&contacts),
                Arc::clone(&store2),
                SELF_AGENT,
            )
            .await,
            1
        );
        assert_eq!(
            store2
                .lookup_binding(&agent.agent_id())
                .expect("loaded older binding")
                .machine_id,
            machine_a.machine_id()
        );
        assert!(
            crate::dm_capability_service::ingest_keyed_capability_advert(
                &store2,
                SELF_AGENT,
                &pubkey,
                &record_b.advert,
                true,
            )
        );
        assert_eq!(
            store2
                .lookup_binding(&agent.agent_id())
                .expect("updated to moved machine")
                .machine_id,
            machine_b.machine_id()
        );

        let _ = store.evidence.shutdown_workers().await;
    }

    #[test]
    fn temp_file_guard_cleans_up_on_drop_unless_disarmed() {
        let dir = tempfile::tempdir().expect("dir");
        let abort_tmp = dir.path().join(".abort.tmp");
        std::fs::write(&abort_tmp, b"partial").expect("write abort tmp");
        {
            let mut guard = TempFileGuard::empty();
            guard.arm(abort_tmp.clone());
        }
        assert!(!abort_tmp.exists());

        let keep_tmp = dir.path().join(".keep.tmp");
        std::fs::write(&keep_tmp, b"done").expect("write keep tmp");
        {
            let mut guard = TempFileGuard::empty();
            guard.arm(keep_tmp.clone());
            guard.disarm();
        }
        assert!(keep_tmp.exists());
    }

    #[tokio::test]
    async fn hello_capture_after_gossip_advert_keeps_contact_in_snapshot() {
        let dir = tempfile::tempdir().expect("dir");
        let peer = Peer::new();
        let now = now_unix_ms();
        let t1 = now - 30_000;
        let t2 = now - 5_000;
        let t3 = now - 1_000;

        let store = CapabilityStore::new();
        peer.ingest(&store, t1);

        let mut contacts = ContactStore::new(dir.path().join("contacts.json"));
        contacts.set_trust(&peer.agent.agent_id(), TrustLevel::Known);
        assert_eq!(snapshot(&contacts, &store, now).len(), 1);

        let record_t2 = record_for_test(&peer.agent, &peer.machine, t2, t2);
        crate::evidence_wire::ingest_hello(
            None,
            &store.evidence_wire,
            &crate::evidence_wire::Limits::default(),
            peer.machine.machine_id(),
            record_t2.clone(),
            now,
        )
        .expect("ingest_hello");

        let after_hello = snapshot(&contacts, &store, now);
        assert_eq!(after_hello.len(), 1);
        assert_eq!(after_hello[0].0, peer.agent.agent_id());
        assert_eq!(after_hello[0].1.bytes, record_t2.advert);
        assert_eq!(
            after_hello[0].1.public_key,
            peer.agent.public_key().as_bytes()
        );
        assert_eq!(after_hello[0].1.created_at_unix_ms, t2);

        // Even a direct keyless capture at a newer timestamp preserves the key.
        let record_t3 = record_for_test(&peer.agent, &peer.machine, t3, t3);
        store
            .evidence_wire
            .capture(peer.agent.agent_id(), false, &record_t3.advert, t3, now);
        let after_keyless = snapshot(&contacts, &store, now);
        assert_eq!(after_keyless.len(), 1);
        assert_eq!(after_keyless[0].1.bytes, record_t3.advert);
        assert_eq!(after_keyless[0].1.created_at_unix_ms, t3);
    }

    #[tokio::test]
    async fn sweep_removes_only_stale_advert_temp_files() {
        let dir = tempfile::tempdir().expect("dir");
        let stale_a = dir.path().join(format!(".{FILE_NAME}.123.0.tmp"));
        let stale_b = dir.path().join(format!(".{FILE_NAME}.999.42.tmp"));
        let live = path_in(dir.path());
        let unrelated = dir.path().join(".other.tmp");

        std::fs::write(&stale_a, b"stale a").expect("write stale a");
        std::fs::write(&stale_b, b"stale b").expect("write stale b");
        std::fs::write(&live, b"live").expect("write live");
        std::fs::write(&unrelated, b"other").expect("write other");

        sweep_stale_temp_files(dir.path()).await;

        assert!(!stale_a.exists());
        assert!(!stale_b.exists());
        assert!(live.exists());
        assert!(unrelated.exists());
    }

    #[tokio::test]
    async fn writer_suppresses_unchanged_writes_when_seeded() {
        let dir = tempfile::tempdir().expect("dir");
        let peer = Peer::new();
        let now = now_unix_ms();
        let store = Arc::new(CapabilityStore::new());
        peer.ingest(&store, now);

        let mut contact_store = ContactStore::new(dir.path().join("contacts.json"));
        contact_store.set_trust(&peer.agent.agent_id(), TrustLevel::Known);
        let initial_written = record_version(&snapshot(&contact_store, &store, now));

        let contacts = Arc::new(tokio::sync::RwLock::new(contact_store));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let writes = Arc::new(AtomicU64::new(0));
        let ctx = WriterContext {
            data_dir: dir.path().to_path_buf(),
            contacts,
            store: Arc::clone(&store),
            shutdown: shutdown.clone(),
            debounce_delay: Duration::from_millis(30),
            periodic_interval: Duration::from_millis(30),
            shutdown_budget: SHUTDOWN_WRITE_BUDGET,
            writes: Arc::clone(&writes),
        };
        let handle = tokio::spawn(run_writer(ctx, initial_written));

        tokio::time::sleep(Duration::from_millis(100)).await;
        store.evidence_wire.advert_changed.notify_one();
        tokio::time::sleep(Duration::from_millis(80)).await;
        shutdown.cancel();
        handle.await.expect("writer join");

        assert_eq!(writes.load(Ordering::Relaxed), 0);
        assert!(!path_in(dir.path()).exists());
    }

    #[tokio::test]
    async fn writer_coalesces_burst_of_advert_changes_within_debounce_window() {
        let dir = tempfile::tempdir().expect("dir");
        let (p1, p2, p3) = (Peer::new(), Peer::new(), Peer::new());
        let now = now_unix_ms();
        let store = Arc::new(CapabilityStore::new());

        let mut contact_store = ContactStore::new(dir.path().join("contacts.json"));
        for peer in [&p1, &p2, &p3] {
            contact_store.set_trust(&peer.agent.agent_id(), TrustLevel::Known);
        }
        let contacts = Arc::new(tokio::sync::RwLock::new(contact_store));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let writes = Arc::new(AtomicU64::new(0));
        let ctx = WriterContext {
            data_dir: dir.path().to_path_buf(),
            contacts: Arc::clone(&contacts),
            store: Arc::clone(&store),
            shutdown: shutdown.clone(),
            debounce_delay: Duration::from_millis(150),
            periodic_interval: Duration::from_secs(60),
            shutdown_budget: SHUTDOWN_WRITE_BUDGET,
            writes: Arc::clone(&writes),
        };
        let handle = tokio::spawn(run_writer(ctx, Vec::new()));

        tokio::time::sleep(Duration::from_millis(10)).await;
        p1.ingest(&store, now);
        tokio::time::sleep(Duration::from_millis(25)).await;
        p2.ingest(&store, now);
        tokio::time::sleep(Duration::from_millis(25)).await;
        p3.ingest(&store, now);
        assert_eq!(writes.load(Ordering::Relaxed), 0);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while writes.load(Ordering::Relaxed) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "debounced write did not fire"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(writes.load(Ordering::Relaxed), 1);

        shutdown.cancel();
        handle.await.expect("writer join");
        assert_eq!(writes.load(Ordering::Relaxed), 1);

        let reloaded = Arc::new(CapabilityStore::new());
        let allowed = {
            let guard = contacts.read().await;
            non_blocked_contacts(&guard)
        };
        assert_eq!(
            load_into(dir.path(), allowed, reloaded, SELF_AGENT).await,
            3
        );
    }
}
