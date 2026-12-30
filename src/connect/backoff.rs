//! Dial discipline shared by every [`crate::network::NetworkNode`] dial seam:
//! the durable dead-peer backoff and the connected-peer dial guard counters.
//!
//! The backoff only gates background redials. Dials made because something
//! wants the peer now (a send, an explicit connect) always go out, and their
//! results feed the same record.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::Location;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ant_quic::PeerId;
use serde::{Deserialize, Serialize};

pub(crate) const DEAD_PEER_BASE_BACKOFF: Duration = Duration::from_secs(60);
pub(crate) const DEAD_PEER_MAX_BACKOFF: Duration = Duration::from_secs(3600);
/// File name inside the peer cache directory.
pub(crate) const DEAD_PEER_BACKOFF_FILE: &str = "dead_peer_backoff.json";

const JITTER: f64 = 0.15;
/// Redials stay open this long after the first failure, so the 1/2/4/8/16 s
/// reconnect ladder still recovers a peer that is only restarting.
const FIRST_EPISODE_WINDOW: Duration = Duration::from_secs(45);
/// One redial tries several addresses, each as its own dial. They count as
/// one failure, and the later addresses are not held back by the first.
const EPISODE_WINDOW: Duration = Duration::from_secs(15);
const FORGET_AFTER: Duration = Duration::from_secs(24 * 3600);
const MAX_PEERS: usize = 4096;
pub(crate) const MAX_LINKED_PEERS: usize = 4096;
const FILE_VERSION: u32 = 1;

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Backoff after `failures` failed episodes: 1, 2, 4, 8, 16, 32, 60 minutes,
/// scaled by ±15 % (`jitter_unit` in `0..=1`) and never above one hour.
#[must_use]
pub(crate) fn dead_peer_delay(failures: u32, jitter_unit: f64) -> Duration {
    let doublings = failures.saturating_sub(1).min(6);
    let nominal = DEAD_PEER_BASE_BACKOFF
        .saturating_mul(1 << doublings)
        .min(DEAD_PEER_MAX_BACKOFF);
    let unit = if jitter_unit.is_finite() {
        jitter_unit.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let factor = 1.0 - JITTER + 2.0 * JITTER * unit;
    nominal.mul_f64(factor).min(DEAD_PEER_MAX_BACKOFF)
}

/// Times are unix milliseconds, so they stay meaningful across a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct DeadPeer {
    failures: u32,
    episode_started_ms: u64,
    last_failure_ms: u64,
    next_retry_ms: u64,
    /// Every failure happened while this node had no connection at all, so
    /// the fault may be local. Dropped at the next successful connection.
    while_isolated: bool,
}

impl DeadPeer {
    fn in_episode(&self, now_ms: u64) -> bool {
        let window = if self.failures <= 1 {
            FIRST_EPISODE_WINDOW
        } else {
            EPISODE_WINDOW
        };
        now_ms
            .checked_sub(self.episode_started_ms)
            .is_some_and(|age| age < millis(window))
    }

    fn hold(&self, now_ms: u64) -> Option<Duration> {
        if self.in_episode(now_ms) {
            return None;
        }
        let left = Duration::from_millis(self.next_retry_ms.saturating_sub(now_ms));
        // A longer wait than the cap means the wall clock went backwards.
        (!left.is_zero() && left <= DEAD_PEER_MAX_BACKOFF).then_some(left)
    }

    fn is_forgotten(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_failure_ms) > millis(FORGET_AFTER)
            || self.last_failure_ms > now_ms.saturating_add(millis(DEAD_PEER_MAX_BACKOFF))
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct BackoffFile {
    version: u32,
    peers: BTreeMap<String, DeadPeer>,
}

/// Per-peer dial failure record, optionally backed by a file.
#[derive(Debug, Default)]
pub(crate) struct DeadPeerBackoff {
    peers: Mutex<HashMap<[u8; 32], DeadPeer>>,
    path: Option<PathBuf>,
    save_lock: tokio::sync::Mutex<()>,
}

impl DeadPeerBackoff {
    /// Load the record from `path`. A missing or unreadable file starts empty.
    pub(crate) async fn open(path: Option<PathBuf>, now_ms: u64) -> Self {
        let peers = match path.as_deref() {
            Some(path) => load(path, now_ms).await,
            None => HashMap::new(),
        };
        Self {
            peers: Mutex::new(peers),
            path,
            save_lock: tokio::sync::Mutex::new(()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<[u8; 32], DeadPeer>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record one failed dial. Returns true when the record should be saved.
    pub(crate) fn record_failure(
        &self,
        peer: [u8; 32],
        now_ms: u64,
        isolated: bool,
        jitter_unit: f64,
    ) -> bool {
        let mut peers = self.lock();
        let previous = peers
            .get(&peer)
            .copied()
            .filter(|entry| !entry.is_forgotten(now_ms));
        let same_episode = previous.is_some_and(|entry| entry.in_episode(now_ms));
        let failures = match previous {
            None => 1,
            Some(entry) if same_episode => entry.failures,
            // Only a dial made on demand fails inside the hold. It must not
            // push the next background retry further out.
            Some(entry) if entry.hold(now_ms).is_some() => return false,
            // With no connection at all the fault may be local, and this may be
            // the only peer there is. Keep retrying at the current step.
            Some(entry) if isolated => entry.failures,
            Some(entry) => entry.failures.saturating_add(1),
        };
        let delay = dead_peer_delay(failures, jitter_unit);
        let entry = DeadPeer {
            failures,
            episode_started_ms: previous
                .filter(|_| same_episode)
                .map_or(now_ms, |entry| entry.episode_started_ms),
            last_failure_ms: now_ms,
            next_retry_ms: now_ms.saturating_add(millis(delay)),
            while_isolated: isolated && previous.is_none_or(|entry| entry.while_isolated),
        };
        if !peers.contains_key(&peer) && peers.len() >= MAX_PEERS {
            let oldest = peers
                .iter()
                .min_by_key(|(_, entry)| entry.last_failure_ms)
                .map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                peers.remove(&oldest);
            }
        }
        peers.insert(peer, entry);
        !same_episode
    }

    /// Record a live connection to `peer`, in either direction: its backoff
    /// ends at once. Returns true when the record should be saved.
    pub(crate) fn record_contact(&self, peer: &[u8; 32]) -> bool {
        let mut peers = self.lock();
        let before = peers.len();
        peers.retain(|id, entry| id != peer && !entry.while_isolated);
        peers.len() != before
    }

    /// Time left before a background redial of `peer` may go out.
    pub(crate) fn hold(&self, peer: &[u8; 32], now_ms: u64) -> Option<Duration> {
        self.lock().get(peer)?.hold(now_ms)
    }

    /// Write the current record. Saves run one at a time and each one takes
    /// its snapshot under the lock, so the last write is the newest state.
    pub(crate) async fn save(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let _saving = self.save_lock.lock().await;
        let file = BackoffFile {
            version: FILE_VERSION,
            peers: self
                .lock()
                .iter()
                .map(|(id, entry)| (hex::encode(id), *entry))
                .collect(),
        };
        let result = match serde_json::to_vec(&file) {
            Ok(bytes) => crate::storage::write_private_bytes(path, bytes)
                .await
                .map_err(|error| error.to_string()),
            Err(error) => Err(error.to_string()),
        };
        if let Err(error) = result {
            tracing::warn!(
                target: "x0x::connect",
                path = %path.display(),
                %error,
                "failed to save the dead-peer backoff record"
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn failures(&self, peer: &[u8; 32]) -> Option<u32> {
        self.lock().get(peer).map(|entry| entry.failures)
    }

    #[cfg(test)]
    pub(crate) fn age_for_test(&self, peer: &[u8; 32], by: Duration) {
        let delta = millis(by);
        if let Some(entry) = self.lock().get_mut(peer) {
            entry.episode_started_ms = entry.episode_started_ms.saturating_sub(delta);
            entry.last_failure_ms = entry.last_failure_ms.saturating_sub(delta);
            entry.next_retry_ms = entry.next_retry_ms.saturating_sub(delta);
        }
    }
}

/// Read the record file. `Ok(None)` when there is none yet.
async fn read_file(path: &Path) -> Result<Option<BackoffFile>, String> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let file: BackoffFile = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    if file.version != FILE_VERSION {
        return Err(format!("unknown version {}", file.version));
    }
    Ok(Some(file))
}

async fn load(path: &Path, now_ms: u64) -> HashMap<[u8; 32], DeadPeer> {
    let file = match read_file(path).await {
        Ok(Some(file)) => file,
        Ok(None) => return HashMap::new(),
        Err(error) => {
            tracing::warn!(
                target: "x0x::connect",
                path = %path.display(),
                %error,
                "unusable dead-peer backoff record; starting empty"
            );
            return HashMap::new();
        }
    };
    let mut entries: Vec<([u8; 32], DeadPeer)> = file
        .peers
        .into_iter()
        .filter(|(_, entry)| !entry.is_forgotten(now_ms))
        .filter_map(|(id, entry)| {
            let id: [u8; 32] = hex::decode(id).ok()?.try_into().ok()?;
            Some((id, entry))
        })
        .collect();
    if entries.len() > MAX_PEERS {
        entries.sort_by_key(|(_, entry)| std::cmp::Reverse(entry.last_failure_ms));
        entries.truncate(MAX_PEERS);
    }
    entries.into_iter().collect()
}

/// Peers that have opened a connection. Bounded at [`MAX_LINKED_PEERS`];
/// entries that outlive their connection are pruned when checked or when the
/// set fills.
#[derive(Debug, Default)]
pub(crate) struct LinkedPeers {
    peers: Mutex<HashSet<PeerId>>,
}

impl LinkedPeers {
    fn lock(&self) -> MutexGuard<'_, HashSet<PeerId>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn insert_live(&self, peer: PeerId, mut is_live: impl FnMut(&PeerId) -> bool) {
        if !is_live(&peer) {
            return;
        }
        let mut peers = self.lock();
        if !peers.contains(&peer) && peers.len() >= MAX_LINKED_PEERS {
            peers.retain(|existing| is_live(existing));
            if peers.len() >= MAX_LINKED_PEERS {
                return;
            }
        }
        if is_live(&peer) {
            peers.insert(peer);
        }
    }

    pub(crate) fn remove(&self, peer: &PeerId) {
        self.lock().remove(peer);
    }

    pub(crate) fn retain(&self, is_live: impl FnMut(&PeerId) -> bool) {
        self.lock().retain(is_live);
    }

    pub(crate) fn has_any_live(&self, mut is_live: impl FnMut(&PeerId) -> bool) -> bool {
        let mut peers = self.lock();
        let mut stale = Vec::new();
        let mut found_live = false;
        for &peer in peers.iter() {
            if is_live(&peer) {
                found_live = true;
                break;
            }
            stale.push(peer);
        }
        if !found_live {
            peers.clear();
        } else if !stale.is_empty() {
            for peer in stale {
                peers.remove(&peer);
            }
        }
        found_live
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

/// Who asked for a dial: the seam it came through and the calling source line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DialCaller {
    pub(crate) origin: &'static str,
    pub(crate) location: &'static Location<'static>,
}

impl DialCaller {
    #[track_caller]
    pub(crate) fn here(origin: &'static str) -> Self {
        Self {
            origin,
            location: Location::caller(),
        }
    }
}

impl std::fmt::Display for DialCaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}@{}:{}",
            self.origin,
            self.location.file(),
            self.location.line()
        )
    }
}

/// Counts dials skipped because the peer was already connected, per caller.
/// The key set is bounded by the number of dial call sites in the binary.
#[derive(Debug, Default)]
pub(crate) struct ConnectedDialGuard {
    skipped: Mutex<BTreeMap<(&'static str, &'static str, u32), u64>>,
}

impl ConnectedDialGuard {
    /// Count and log one skipped dial. A caller's first skip is a warning;
    /// repeats are debug, with the running count.
    pub(crate) fn record_skip(&self, peer: &[u8; 32], caller: DialCaller) {
        let key = (
            caller.origin,
            caller.location.file(),
            caller.location.line(),
        );
        let count = {
            let mut skipped = self.skipped.lock().unwrap_or_else(PoisonError::into_inner);
            let count = skipped.entry(key).or_insert(0);
            *count = count.saturating_add(1);
            *count
        };
        let peer_id_prefix = crate::network::hex_prefix(peer, 4);
        if count == 1 {
            tracing::warn!(
                target: "x0x::connect",
                %caller,
                %peer_id_prefix,
                "dial skipped: peer is already connected (further skips from this caller log at debug)"
            );
        } else {
            tracing::debug!(
                target: "x0x::connect",
                %caller,
                %peer_id_prefix,
                skipped_by_caller = count,
                "dial skipped: peer is already connected"
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> BTreeMap<String, u64> {
        self.skipped
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|((origin, file, line), count)| (format!("{origin}@{file}:{line}"), *count))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; 32] = [7; 32];
    const OTHER: [u8; 32] = [8; 32];
    const START_MS: u64 = 1_800_000_000_000;
    const MID: f64 = 0.5;

    #[test]
    fn delay_doubles_from_one_minute_to_the_one_hour_cap() {
        let minutes: Vec<u64> = (1..=9)
            .map(|failures| dead_peer_delay(failures, MID).as_secs() / 60)
            .collect();
        assert_eq!(minutes, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(dead_peer_delay(u32::MAX, 1.0), DEAD_PEER_MAX_BACKOFF);
    }

    #[test]
    fn jitter_stays_within_fifteen_percent_and_below_the_cap() {
        for failures in 1..=8 {
            let nominal = dead_peer_delay(failures, MID).as_secs_f64();
            let low = dead_peer_delay(failures, 0.0).as_secs_f64();
            let high = dead_peer_delay(failures, 1.0).as_secs_f64();
            assert!((low / nominal - 0.85).abs() < 1e-6, "{failures}: {low}");
            let expected_high = (nominal * 1.15).min(3600.0);
            assert!((high - expected_high).abs() < 1e-3, "{failures}: {high}");
        }
    }

    /// Fail, wait out the hold, fail again: each hold is the next step.
    #[tokio::test]
    async fn repeated_failures_walk_the_schedule() {
        let backoff = DeadPeerBackoff::open(None, START_MS).await;
        let mut now = START_MS;
        let mut waited = Vec::new();
        for _ in 0..8 {
            assert_eq!(backoff.hold(&PEER, now), None, "a retry is due");
            assert!(backoff.record_failure(PEER, now, false, MID));
            now += millis(FIRST_EPISODE_WINDOW);
            let hold = backoff.hold(&PEER, now).expect("held");
            waited.push((hold + FIRST_EPISODE_WINDOW).as_secs() / 60);
            now += millis(hold);
        }
        assert_eq!(waited, [1, 2, 4, 8, 16, 32, 60, 60]);
    }

    #[tokio::test]
    async fn dials_of_one_episode_count_once_and_are_not_held() {
        let backoff = DeadPeerBackoff::open(None, START_MS).await;
        assert!(backoff.record_failure(PEER, START_MS, false, MID));
        for secs in [1, 5, 14, 44] {
            let now = START_MS + secs * 1000;
            assert_eq!(backoff.hold(&PEER, now), None, "{secs}s");
            assert!(!backoff.record_failure(PEER, now, false, MID));
        }
        assert_eq!(backoff.failures(&PEER), Some(1));
        assert!(backoff.hold(&PEER, START_MS + 45_000).is_some());
    }

    #[tokio::test]
    async fn a_demand_dial_failure_inside_the_hold_changes_nothing() {
        let backoff = DeadPeerBackoff::open(None, START_MS).await;
        backoff.record_failure(PEER, START_MS, false, MID);
        let now = START_MS + 50_000;
        let hold = backoff.hold(&PEER, now);
        assert!(hold.is_some());
        assert!(!backoff.record_failure(PEER, now, false, MID));
        assert_eq!(backoff.hold(&PEER, now), hold);
    }

    #[tokio::test]
    async fn contact_resets_the_peer_and_only_that_peer() {
        let backoff = DeadPeerBackoff::open(None, START_MS).await;
        backoff.record_failure(PEER, START_MS, false, MID);
        backoff.record_failure(OTHER, START_MS, false, MID);
        assert!(backoff.record_contact(&PEER));
        assert!(!backoff.record_contact(&PEER));
        let now = START_MS + 50_000;
        assert_eq!(backoff.hold(&PEER, now), None);
        assert!(backoff.hold(&OTHER, now).is_some());
    }

    /// While this node is offline every dial fails. Regaining any connection
    /// clears those records but keeps one earned while online.
    #[tokio::test]
    async fn failures_while_isolated_are_dropped_on_any_connection() {
        let backoff = DeadPeerBackoff::open(None, START_MS).await;
        backoff.record_failure(OTHER, START_MS, false, MID);
        let later = START_MS + 120_000;
        backoff.record_failure(OTHER, later, true, MID);
        backoff.record_failure(PEER, later, true, MID);
        assert_eq!(
            backoff.failures(&OTHER),
            Some(1),
            "no escalation while offline"
        );
        assert!(backoff.record_contact(&[9; 32]));
        assert_eq!(backoff.failures(&PEER), None);
        assert_eq!(backoff.failures(&OTHER), Some(1));
    }

    #[tokio::test]
    async fn an_isolated_node_keeps_retrying_its_only_peer_every_minute() {
        let backoff = DeadPeerBackoff::open(None, START_MS).await;
        let mut now = START_MS;
        for _ in 0..10 {
            assert_eq!(backoff.hold(&PEER, now), None);
            backoff.record_failure(PEER, now, true, MID);
            now += 60_000;
        }
        assert_eq!(backoff.failures(&PEER), Some(1));
    }

    #[tokio::test]
    async fn backoff_survives_a_reload_and_so_does_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEAD_PEER_BACKOFF_FILE);
        let backoff = DeadPeerBackoff::open(Some(path.clone()), START_MS).await;
        backoff.record_failure(PEER, START_MS, false, MID);
        let second = START_MS + 61_000;
        backoff.record_failure(PEER, second, false, MID);
        backoff.save().await;

        let now = second + 20_000;
        let reloaded = DeadPeerBackoff::open(Some(path.clone()), now).await;
        assert_eq!(reloaded.failures(&PEER), Some(2));
        assert_eq!(
            reloaded.hold(&PEER, now),
            Some(Duration::from_secs(100)),
            "the restart keeps the rest of the two-minute hold"
        );

        assert!(reloaded.record_contact(&PEER));
        reloaded.save().await;
        let after_reset = DeadPeerBackoff::open(Some(path), now).await;
        assert_eq!(after_reset.failures(&PEER), None);
    }

    #[tokio::test]
    async fn a_corrupt_file_and_stale_or_future_records_start_clean() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEAD_PEER_BACKOFF_FILE);
        tokio::fs::write(&path, b"{not json").await.unwrap();
        let backoff = DeadPeerBackoff::open(Some(path.clone()), START_MS).await;
        assert_eq!(backoff.failures(&PEER), None);

        backoff.record_failure(PEER, START_MS, false, MID);
        backoff.save().await;
        for now in [START_MS + 25 * 3_600_000, START_MS - 25 * 3_600_000] {
            let reloaded = DeadPeerBackoff::open(Some(path.clone()), now).await;
            assert_eq!(reloaded.failures(&PEER), None);
        }
    }

    #[test]
    fn non_finite_jitter_falls_back_to_nominal_delay() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(dead_peer_delay(1, bad), dead_peer_delay(1, MID));
        }
    }

    #[tokio::test]
    async fn overwriting_a_forgotten_entry_at_capacity_evicts_nothing() {
        let backoff = DeadPeerBackoff::open(None, START_MS).await;
        let peer_id = |i: usize| {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            id
        };
        let oldest_live = peer_id(1);
        backoff.record_failure(peer_id(0), START_MS, false, MID);
        let later = START_MS + 25 * 3_600_000;
        for i in 1..MAX_PEERS {
            backoff.record_failure(peer_id(i), later + i as u64, false, MID);
        }
        assert_eq!(backoff.lock().len(), MAX_PEERS);

        backoff.record_failure(peer_id(0), later + MAX_PEERS as u64, false, MID);
        assert_eq!(backoff.lock().len(), MAX_PEERS);
        assert_eq!(backoff.failures(&oldest_live), Some(1));
    }

    #[tokio::test]
    async fn load_keeps_most_recent_entries_when_file_exceeds_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEAD_PEER_BACKOFF_FILE);
        let mut peers = BTreeMap::new();
        for i in 0..(MAX_PEERS + 16) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            peers.insert(
                hex::encode(id),
                DeadPeer {
                    failures: 1,
                    episode_started_ms: START_MS + i as u64,
                    last_failure_ms: START_MS + i as u64,
                    next_retry_ms: START_MS + i as u64 + 60_000,
                    while_isolated: false,
                },
            );
        }
        let file = BackoffFile {
            version: FILE_VERSION,
            peers,
        };
        tokio::fs::write(&path, serde_json::to_vec(&file).unwrap())
            .await
            .unwrap();

        let loaded = DeadPeerBackoff::open(Some(path), START_MS + 10_000).await;
        assert_eq!(loaded.lock().len(), MAX_PEERS);
        let mut oldest = [0u8; 32];
        oldest[..8].copy_from_slice(&0u64.to_be_bytes());
        let mut newest = [0u8; 32];
        newest[..8].copy_from_slice(&((MAX_PEERS + 15) as u64).to_be_bytes());
        assert_eq!(loaded.failures(&oldest), None);
        assert_eq!(loaded.failures(&newest), Some(1));
    }

    #[test]
    fn linked_peers_prunes_stale_entries_and_enforces_cap() {
        let linked = LinkedPeers::default();
        let make_peer = |i: usize| {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            PeerId(id)
        };

        // Already-closed peers are never inserted.
        linked.insert_live(make_peer(0), |_| false);
        assert_eq!(linked.len(), 0);

        // Filling to capacity then having peers die lets a new live peer in
        // by pruning dead entries on insert.
        for i in 0..MAX_LINKED_PEERS {
            linked.insert_live(make_peer(i), |_| true);
        }
        assert_eq!(linked.len(), MAX_LINKED_PEERS);

        // Live peers beyond the cap do not grow the set past MAX_LINKED_PEERS.
        let extra = make_peer(MAX_LINKED_PEERS + 1);
        linked.insert_live(extra, |_| true);
        assert_eq!(linked.len(), MAX_LINKED_PEERS);

        // Once earlier peers are dead, inserting a live peer prunes them.
        linked.insert_live(extra, |p| *p == extra);
        assert_eq!(linked.len(), 1);
        assert!(linked.has_any_live(|p| *p == extra));

        // When no peer is live, `has_any_live` clears all stale entries.
        assert!(!linked.has_any_live(|_| false));
        assert_eq!(linked.len(), 0);
    }
}
