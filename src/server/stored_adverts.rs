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
    entries: Vec<StoredAdvert>,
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
    if !rest.is_empty() || file.version != FORMAT_VERSION {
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

async fn write(
    data_dir: &Path,
    entries: Vec<(AgentId, CapturedAdvert)>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(not(test))]
    use tokio::io::AsyncWriteExt as _;

    let bytes = encode_file(entries)?;
    crate::w3h_inline::fs::create_dir_all(data_dir).await?;
    let path = path_in(data_dir);
    let unique = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = path.with_file_name(format!(".{FILE_NAME}.{}.{unique}.tmp", std::process::id()));

    let mut guard = TempFileGuard::empty();
    let mut options = crate::w3h_inline::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&tmp_path).await?;
    guard.arm(tmp_path.clone());
    file.write_all(&bytes).await?;
    file.sync_all().await?;
    drop(file);

    std::fs::rename(&tmp_path, &path)?;
    guard.disarm();

    if let Ok(dir) = crate::w3h_inline::fs::File::open(data_dir).await {
        let _ = dir.sync_all().await;
    }
    Ok(())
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
    crate::w3h_inline::fs::read(path).await
}

async fn write_if_changed(state: &AppState, written: &mut RecordVersion) {
    let entries = {
        let contacts = state.contacts.read().await;
        snapshot(&contacts, &state.agent.capability_store(), now_unix_ms())
    };
    let version = record_version(&entries);
    if version == *written {
        return;
    }
    match write(&state.data_dir, entries).await {
        Ok(()) => *written = version,
        Err(error) => tracing::warn!("stored capability adverts not written: {error}"),
    }
}

async fn flush_on_shutdown(state: &AppState, written: &mut RecordVersion) {
    let _ = tokio::time::timeout(SHUTDOWN_WRITE_BUDGET, write_if_changed(state, written)).await;
}

async fn run_writer(state: Arc<AppState>, mut written: RecordVersion) {
    let store = state.agent.capability_store();
    let mut flush_deadline: Option<tokio::time::Instant> = None;
    loop {
        if let Some(deadline) = flush_deadline {
            tokio::select! {
                biased;
                () = state.shutdown_started.cancelled() => {
                    flush_on_shutdown(&state, &mut written).await;
                    break;
                }
                () = tokio::time::sleep_until(deadline) => {
                    flush_deadline = None;
                    write_if_changed(&state, &mut written).await;
                }
            }
        } else {
            tokio::select! {
                biased;
                () = state.shutdown_started.cancelled() => {
                    flush_on_shutdown(&state, &mut written).await;
                    break;
                }
                () = store.evidence_wire.advert_changed.notified() => {
                    flush_deadline = Some(tokio::time::Instant::now() + DEBOUNCE_DELAY);
                }
                () = tokio::time::sleep(PERIODIC_CHECK_INTERVAL) => {
                    write_if_changed(&state, &mut written).await;
                }
            }
        }
    }
}

/// Load persisted adverts before networking starts, then keep the file current
/// until shutdown.
pub(super) async fn start(state: &Arc<AppState>) -> tokio::task::JoinHandle<()> {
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
    tokio::spawn(run_writer(Arc::clone(state), initial_written))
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
}
