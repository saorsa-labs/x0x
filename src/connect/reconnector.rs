use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::identity::{AgentId, MachineId};

pub const DEFAULT_SCAN_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_secs(5);
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(300);
pub const DEFAULT_RECENT_DM_WINDOW: Duration = Duration::from_secs(3600);
pub const DEFAULT_MAX_CONCURRENT: usize = 4;
pub const DEFAULT_MAX_TRACKED_PEERS: usize = 64;
pub const DEFAULT_LEAF_MAX_CONCURRENT: usize = 2;
pub const DEFAULT_LEAF_MAX_TRACKED_PEERS: usize = 32;
pub const DEFAULT_ESTIMATED_DIAL_BYTES: u64 = 4096;

/// Configuration bounds for the background online-peer reconnector.
#[derive(Debug, Clone, Copy)]
pub struct ReconnectorConfig {
    pub scan_interval: Duration,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub recent_dm_window: Duration,
    pub max_concurrent: usize,
    pub max_tracked_peers: usize,
    pub leaf_max_concurrent: usize,
    pub leaf_max_tracked_peers: usize,
    pub estimated_dial_bytes: u64,
}

impl Default for ReconnectorConfig {
    fn default() -> Self {
        Self {
            scan_interval: DEFAULT_SCAN_INTERVAL,
            base_backoff: DEFAULT_BASE_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            recent_dm_window: DEFAULT_RECENT_DM_WINDOW,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            max_tracked_peers: DEFAULT_MAX_TRACKED_PEERS,
            leaf_max_concurrent: DEFAULT_LEAF_MAX_CONCURRENT,
            leaf_max_tracked_peers: DEFAULT_LEAF_MAX_TRACKED_PEERS,
            estimated_dial_bytes: DEFAULT_ESTIMATED_DIAL_BYTES,
        }
    }
}

impl ReconnectorConfig {
    #[must_use]
    pub fn effective_max_concurrent(self, leaf_mode: bool) -> usize {
        if leaf_mode {
            self.max_concurrent.min(self.leaf_max_concurrent).max(1)
        } else {
            self.max_concurrent.max(1)
        }
    }

    #[must_use]
    pub fn effective_max_tracked_peers(self, leaf_mode: bool) -> usize {
        if leaf_mode {
            self.max_tracked_peers
                .min(self.leaf_max_tracked_peers)
                .max(1)
        } else {
            self.max_tracked_peers.max(1)
        }
    }
}

/// Outbound dial strategy chosen for a reconnect attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialPath {
    Direct,
    Coordinated,
}

/// Transport path reported when a reconnect attempt succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EstablishedPath {
    Direct,
    HolePunch,
    Relay,
    Coordinated,
}

/// Result of a single reconnect dial attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialOutcome {
    Connected(EstablishedPath),
    Failed,
    Skipped,
}

/// Per-path counters exposed in `/diagnostics/connect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReconnectPathCounts {
    pub direct: u64,
    pub coordinated: u64,
    pub hole_punch: u64,
    pub relay: u64,
}

/// Serializable diagnostics snapshot for the background online reconnector.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReconnectDiagnosticsSnapshot {
    pub attempts: u64,
    pub successes: u64,
    pub failures: u64,
    pub path_used: ReconnectPathCounts,
    pub peers_tracked: usize,
    pub in_flight: usize,
}

/// Atomic counters shared between the background reconnector and `/diagnostics/connect`.
#[derive(Debug, Default)]
pub struct ReconnectDiagnostics {
    attempts: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    path_direct: AtomicU64,
    path_coordinated: AtomicU64,
    path_hole_punch: AtomicU64,
    path_relay: AtomicU64,
    peers_tracked: AtomicUsize,
    in_flight: AtomicUsize,
}

impl ReconnectDiagnostics {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_attempt(&self, path: DialPath) {
        self.attempts.fetch_add(1, Ordering::Relaxed);
        match path {
            DialPath::Direct => {
                self.path_direct.fetch_add(1, Ordering::Relaxed);
            }
            DialPath::Coordinated => {
                self.path_coordinated.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_success(&self, established: EstablishedPath) {
        self.successes.fetch_add(1, Ordering::Relaxed);
        match established {
            EstablishedPath::HolePunch => {
                self.path_hole_punch.fetch_add(1, Ordering::Relaxed);
            }
            EstablishedPath::Relay => {
                self.path_relay.fetch_add(1, Ordering::Relaxed);
            }
            EstablishedPath::Direct | EstablishedPath::Coordinated => {}
        }
    }

    pub fn record_failure(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn set_peers_tracked(&self, count: usize) {
        self.peers_tracked.store(count, Ordering::Relaxed);
    }

    pub fn set_in_flight(&self, count: usize) {
        self.in_flight.store(count, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> ReconnectDiagnosticsSnapshot {
        ReconnectDiagnosticsSnapshot {
            attempts: self.attempts.load(Ordering::Relaxed),
            successes: self.successes.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            path_used: ReconnectPathCounts {
                direct: self.path_direct.load(Ordering::Relaxed),
                coordinated: self.path_coordinated.load(Ordering::Relaxed),
                hole_punch: self.path_hole_punch.load(Ordering::Relaxed),
                relay: self.path_relay.load(Ordering::Relaxed),
            },
            peers_tracked: self.peers_tracked.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
        }
    }
}

/// Snapshot of a discovered machine and its eligibility inputs.
#[derive(Debug, Clone)]
pub struct ReconnectCandidate {
    pub agent_id: AgentId,
    pub machine_id: MachineId,
    pub addresses: Vec<SocketAddr>,
    pub announced_at: u64,
    pub last_seen: u64,
    pub has_live_presence: bool,
    pub nat_type: Option<String>,
    pub can_receive_direct: Option<bool>,
    pub reachable_via: Vec<MachineId>,
    pub relay_candidates: Vec<MachineId>,
    pub is_contact: bool,
    pub last_dm_activity_ms: Option<u64>,
    pub is_connected: bool,
    pub is_revoked: bool,
    pub is_denied: bool,
    pub is_suppressed: bool,
}

/// Point-in-time peer state read by one reconnector scan.
#[derive(Debug, Clone)]
pub struct ReconnectScanSnapshot {
    pub candidates: Vec<ReconnectCandidate>,
    pub announce_freshness_secs: u64,
    pub leaf_mode: bool,
}

/// Monotonic and wall-clock timestamps read together by the reconnector.
#[derive(Debug, Clone, Copy)]
pub struct ReconnectClockReading {
    pub mono: Duration,
    pub unix_secs: u64,
    pub unix_ms: u64,
}

/// Clock seam for deterministic backoff and freshness testing.
pub trait ReconnectClock: Send + Sync {
    fn now(&self) -> ReconnectClockReading;
}

/// Production clock backed by `Instant` and system unix time.
#[derive(Debug)]
pub struct SystemReconnectClock {
    epoch: Instant,
}

impl Default for SystemReconnectClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemReconnectClock {
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl ReconnectClock for SystemReconnectClock {
    fn now(&self) -> ReconnectClockReading {
        let unix_ms = crate::dm::now_unix_ms();
        ReconnectClockReading {
            mono: self.epoch.elapsed(),
            unix_secs: unix_ms / 1000,
            unix_ms,
        }
    }
}

/// Peer state snapshot provider seam.
#[async_trait::async_trait]
pub trait ReconnectPeerSource: Send + Sync {
    async fn snapshot(&self) -> ReconnectScanSnapshot;
}

/// Outbound dialer seam.
#[async_trait::async_trait]
pub trait ReconnectDialer: Send + Sync {
    async fn pre_dial(
        &self,
        _candidate: &ReconnectCandidate,
        _path: DialPath,
        _shutdown: &CancellationToken,
    ) -> bool {
        true
    }

    async fn dial(
        &self,
        candidate: &ReconnectCandidate,
        path: DialPath,
        shutdown: &CancellationToken,
    ) -> DialOutcome;
}

#[must_use]
pub fn is_symmetric_nat(nat_type: Option<&str>) -> bool {
    nat_type.is_some_and(|nat| nat.eq_ignore_ascii_case("Symmetric"))
}

#[must_use]
pub fn candidate_is_eligible(
    candidate: &ReconnectCandidate,
    now_secs: u64,
    now_ms: u64,
    announce_freshness_secs: u64,
    recent_dm_window_ms: u64,
) -> bool {
    if candidate.machine_id.0 == [0u8; 32] {
        return false;
    }
    if candidate.is_connected
        || candidate.is_revoked
        || candidate.is_denied
        || candidate.is_suppressed
    {
        return false;
    }
    let cutoff = now_secs.saturating_sub(announce_freshness_secs);
    let fresh = candidate.has_live_presence
        || crate::discovery_record_is_live(candidate.announced_at, candidate.last_seen, cutoff);
    if !fresh {
        return false;
    }
    let recent_dm = candidate
        .last_dm_activity_ms
        .is_some_and(|ts| now_ms.saturating_sub(ts) <= recent_dm_window_ms);
    candidate.is_contact || recent_dm
}

#[must_use]
pub fn select_dial_path(candidate: &ReconnectCandidate, direct_failed: bool) -> DialPath {
    if direct_failed
        || is_symmetric_nat(candidate.nat_type.as_deref())
        || candidate.can_receive_direct == Some(false)
        || candidate.addresses.is_empty()
    {
        DialPath::Coordinated
    } else {
        DialPath::Direct
    }
}

#[must_use]
pub fn backoff_delay(base: Duration, cap: Duration, failures: u32, jitter_unit: f64) -> Duration {
    let shift = failures.min(16);
    let multiplier = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    let nominal = base.saturating_mul(multiplier).min(cap);
    let factor = 0.8 + jitter_unit.clamp(0.0, 1.0) * 0.2;
    nominal.mul_f64(factor).min(cap)
}

#[derive(Debug, Clone)]
struct TrackedPeer {
    failures: u32,
    direct_failed: bool,
    next_attempt_at: Duration,
    in_flight: bool,
    stale_while_inflight: bool,
    is_contact: bool,
    has_recent_dm: bool,
    last_seen: u64,
}

#[derive(Debug, Clone, Copy)]
struct CompletedDial {
    machine_id: MachineId,
    path: DialPath,
    outcome: DialOutcome,
}

/// Bounded background reconnector for known-online contacts and recent DM peers.
pub struct OnlineReconnector {
    config: ReconnectorConfig,
    clock: Arc<dyn ReconnectClock>,
    source: Arc<dyn ReconnectPeerSource>,
    dialer: Arc<dyn ReconnectDialer>,
    diagnostics: Arc<ReconnectDiagnostics>,
    jitter: Arc<dyn Fn() -> f64 + Send + Sync>,
    tracked: HashMap<MachineId, TrackedPeer>,
    in_flight: HashMap<MachineId, JoinHandle<()>>,
    done_tx: mpsc::UnboundedSender<CompletedDial>,
    done_rx: mpsc::UnboundedReceiver<CompletedDial>,
}

impl OnlineReconnector {
    #[must_use]
    pub fn new(
        config: ReconnectorConfig,
        clock: Arc<dyn ReconnectClock>,
        source: Arc<dyn ReconnectPeerSource>,
        dialer: Arc<dyn ReconnectDialer>,
        diagnostics: Arc<ReconnectDiagnostics>,
    ) -> Self {
        let (done_tx, done_rx) = mpsc::unbounded_channel();
        Self {
            config,
            clock,
            source,
            dialer,
            diagnostics,
            jitter: Arc::new(rand::random::<f64>),
            tracked: HashMap::new(),
            in_flight: HashMap::new(),
            done_tx,
            done_rx,
        }
    }

    #[must_use]
    pub fn with_jitter(mut self, jitter: Arc<dyn Fn() -> f64 + Send + Sync>) -> Self {
        self.jitter = jitter;
        self
    }

    #[must_use]
    pub fn diagnostics(&self) -> &Arc<ReconnectDiagnostics> {
        &self.diagnostics
    }

    #[must_use]
    pub fn tracked_len(&self) -> usize {
        self.tracked.len()
    }

    #[must_use]
    pub fn in_flight_len(&self) -> usize {
        self.in_flight.len()
    }

    pub fn drain_completions(&mut self) {
        while let Ok(completed) = self.done_rx.try_recv() {
            self.apply_completion(completed);
        }
    }

    fn apply_completion(&mut self, completed: CompletedDial) {
        self.in_flight.remove(&completed.machine_id);
        self.diagnostics.set_in_flight(self.in_flight.len());

        match completed.outcome {
            DialOutcome::Connected(established) => {
                self.diagnostics.record_success(established);
                self.tracked.remove(&completed.machine_id);
            }
            DialOutcome::Failed => {
                self.diagnostics.record_failure();
                let remove = match self.tracked.get_mut(&completed.machine_id) {
                    Some(entry) if entry.stale_while_inflight => true,
                    Some(entry) => {
                        entry.in_flight = false;
                        if completed.path == DialPath::Direct {
                            entry.direct_failed = true;
                        }
                        entry.failures = entry.failures.saturating_add(1);
                        let now = self.clock.now().mono;
                        let delay = backoff_delay(
                            self.config.base_backoff,
                            self.config.max_backoff,
                            entry.failures,
                            (self.jitter)(),
                        );
                        entry.next_attempt_at = now.saturating_add(delay);
                        false
                    }
                    None => false,
                };
                if remove {
                    self.tracked.remove(&completed.machine_id);
                }
            }
            DialOutcome::Skipped => {
                self.tracked.remove(&completed.machine_id);
            }
        }
        self.diagnostics.set_peers_tracked(self.tracked.len());
    }

    pub async fn wait_for_completions(&mut self) {
        while !self.in_flight.is_empty() {
            match self.done_rx.recv().await {
                Some(completed) => self.apply_completion(completed),
                None => break,
            }
        }
    }

    pub async fn step(&mut self, shutdown: &CancellationToken) -> usize {
        self.drain_completions();
        if shutdown.is_cancelled() {
            return 0;
        }

        let snapshot = self.source.snapshot().await;
        let reading = self.clock.now();
        let max_concurrent = self.config.effective_max_concurrent(snapshot.leaf_mode);
        let max_tracked = self.config.effective_max_tracked_peers(snapshot.leaf_mode);
        let recent_dm_window_ms =
            u64::try_from(self.config.recent_dm_window.as_millis()).unwrap_or(u64::MAX);

        let mut forbidden: HashMap<MachineId, bool> = HashMap::new();
        let mut eligible: HashMap<MachineId, ReconnectCandidate> = HashMap::new();
        for candidate in snapshot.candidates {
            if candidate.is_revoked || candidate.is_denied || candidate.is_suppressed {
                forbidden.insert(candidate.machine_id, true);
                eligible.remove(&candidate.machine_id);
                continue;
            }
            if forbidden.contains_key(&candidate.machine_id) {
                continue;
            }
            if candidate_is_eligible(
                &candidate,
                reading.unix_secs,
                reading.unix_ms,
                snapshot.announce_freshness_secs,
                recent_dm_window_ms,
            ) {
                eligible.insert(candidate.machine_id, candidate);
            }
        }

        let mut abort_ids = Vec::new();
        let mut remove_ids = Vec::new();
        for (&machine_id, entry) in &mut self.tracked {
            if let Some(candidate) = eligible.get(&machine_id) {
                entry.stale_while_inflight = false;
                entry.is_contact = candidate.is_contact;
                entry.has_recent_dm = candidate
                    .last_dm_activity_ms
                    .is_some_and(|ts| reading.unix_ms.saturating_sub(ts) <= recent_dm_window_ms);
                entry.last_seen = candidate.last_seen;
            } else if entry.in_flight {
                if forbidden.contains_key(&machine_id) {
                    abort_ids.push(machine_id);
                } else {
                    entry.stale_while_inflight = true;
                }
            } else {
                remove_ids.push(machine_id);
            }
        }
        for machine_id in remove_ids {
            self.tracked.remove(&machine_id);
        }
        for machine_id in abort_ids {
            if let Some(handle) = self.in_flight.remove(&machine_id) {
                handle.abort();
            }
            self.tracked.remove(&machine_id);
        }

        let mut new_candidates: Vec<&ReconnectCandidate> = eligible
            .values()
            .filter(|c| !self.tracked.contains_key(&c.machine_id))
            .collect();
        new_candidates.sort_by(|a, b| {
            let a_recent = a
                .last_dm_activity_ms
                .is_some_and(|ts| reading.unix_ms.saturating_sub(ts) <= recent_dm_window_ms);
            let b_recent = b
                .last_dm_activity_ms
                .is_some_and(|ts| reading.unix_ms.saturating_sub(ts) <= recent_dm_window_ms);
            (
                b.is_contact && b_recent,
                b.is_contact,
                b.last_seen,
                b.machine_id.0,
            )
                .cmp(&(
                    a.is_contact && a_recent,
                    a.is_contact,
                    a.last_seen,
                    a.machine_id.0,
                ))
        });

        for candidate in new_candidates {
            if self.tracked.len() >= max_tracked {
                break;
            }
            let delay = backoff_delay(
                self.config.base_backoff,
                self.config.max_backoff,
                0,
                (self.jitter)(),
            );
            let has_recent_dm = candidate
                .last_dm_activity_ms
                .is_some_and(|ts| reading.unix_ms.saturating_sub(ts) <= recent_dm_window_ms);
            self.tracked.insert(
                candidate.machine_id,
                TrackedPeer {
                    failures: 0,
                    direct_failed: false,
                    next_attempt_at: reading.mono.saturating_add(delay),
                    in_flight: false,
                    stale_while_inflight: false,
                    is_contact: candidate.is_contact,
                    has_recent_dm,
                    last_seen: candidate.last_seen,
                },
            );
        }

        if self.tracked.len() > max_tracked {
            let mut evictable: Vec<(MachineId, bool, bool, u64)> = self
                .tracked
                .iter()
                .filter(|(_, entry)| !entry.in_flight)
                .map(|(&id, entry)| (id, entry.is_contact, entry.has_recent_dm, entry.last_seen))
                .collect();
            evictable.sort_by_key(|&(id, is_contact, has_recent_dm, last_seen)| {
                (is_contact && has_recent_dm, is_contact, last_seen, id.0)
            });
            let to_drop = self.tracked.len().saturating_sub(max_tracked);
            for (id, ..) in evictable.into_iter().take(to_drop) {
                self.tracked.remove(&id);
            }
        }

        self.diagnostics.set_peers_tracked(self.tracked.len());

        let available = max_concurrent.saturating_sub(self.in_flight.len());
        if available == 0 {
            self.diagnostics.set_in_flight(self.in_flight.len());
            return 0;
        }

        let mut due: Vec<(MachineId, Duration, u32)> = self
            .tracked
            .iter()
            .filter(|(id, entry)| {
                !entry.in_flight
                    && !entry.stale_while_inflight
                    && reading.mono >= entry.next_attempt_at
                    && eligible.contains_key(*id)
            })
            .map(|(&id, entry)| (id, entry.next_attempt_at, entry.failures))
            .collect();
        due.sort_by_key(|&(id, due_at, failures)| (due_at, failures, id.0));

        let mut spawned = 0usize;
        for (machine_id, _, _) in due.into_iter().take(available) {
            let Some(candidate) = eligible.get(&machine_id).cloned() else {
                continue;
            };
            let Some(entry) = self.tracked.get_mut(&machine_id) else {
                continue;
            };
            let path = select_dial_path(&candidate, entry.direct_failed);
            entry.in_flight = true;

            let dialer = Arc::clone(&self.dialer);
            let diagnostics = Arc::clone(&self.diagnostics);
            let done_tx = self.done_tx.clone();
            let task_shutdown = shutdown.clone();
            let handle = tokio::spawn(async move {
                let outcome = if dialer.pre_dial(&candidate, path, &task_shutdown).await {
                    diagnostics.record_attempt(path);
                    dialer.dial(&candidate, path, &task_shutdown).await
                } else {
                    DialOutcome::Skipped
                };
                let _ = done_tx.send(CompletedDial {
                    machine_id,
                    path,
                    outcome,
                });
            });
            self.in_flight.insert(machine_id, handle);
            spawned += 1;
        }

        self.diagnostics.set_in_flight(self.in_flight.len());
        spawned
    }

    pub async fn run(mut self, wake: Arc<Notify>, shutdown: CancellationToken) {
        let mut interval = tokio::time::interval(self.config.scan_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(completed) = self.done_rx.recv() => {
                    self.apply_completion(completed);
                    self.drain_completions();
                    let _ = self.step(&shutdown).await;
                }
                () = wake.notified() => {
                    let _ = self.step(&shutdown).await;
                }
                _ = interval.tick() => {
                    let _ = self.step(&shutdown).await;
                }
            }
        }

        for (_, handle) in self.in_flight.drain() {
            handle.abort();
        }
        self.diagnostics.set_in_flight(0);
        self.tracked.clear();
        self.diagnostics.set_peers_tracked(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::sync::Semaphore;

    #[derive(Debug)]
    struct FakeClock {
        state: Mutex<ReconnectClockReading>,
    }

    impl FakeClock {
        fn new(unix_secs: u64) -> Arc<Self> {
            Arc::new(Self {
                state: Mutex::new(ReconnectClockReading {
                    mono: Duration::ZERO,
                    unix_secs,
                    unix_ms: unix_secs.saturating_mul(1000),
                }),
            })
        }

        fn advance(&self, delta: Duration) {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.mono = guard.mono.saturating_add(delta);
            let ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
            guard.unix_ms = guard.unix_ms.saturating_add(ms);
            guard.unix_secs = guard.unix_ms / 1000;
        }
    }

    impl ReconnectClock for FakeClock {
        fn now(&self) -> ReconnectClockReading {
            *self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    #[derive(Default)]
    struct FakePeerSource {
        snapshot: Mutex<Option<ReconnectScanSnapshot>>,
    }

    impl FakePeerSource {
        fn with_snapshot(snapshot: ReconnectScanSnapshot) -> Arc<Self> {
            Arc::new(Self {
                snapshot: Mutex::new(Some(snapshot)),
            })
        }

        fn set_snapshot(&self, snapshot: ReconnectScanSnapshot) {
            *self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot);
        }
    }

    #[async_trait::async_trait]
    impl ReconnectPeerSource for FakePeerSource {
        async fn snapshot(&self) -> ReconnectScanSnapshot {
            self.snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
                .unwrap_or(ReconnectScanSnapshot {
                    candidates: Vec::new(),
                    announce_freshness_secs: 1200,
                    leaf_mode: false,
                })
        }
    }

    struct RecordingDialer {
        calls: Mutex<Vec<(MachineId, DialPath)>>,
        outcomes: Mutex<Vec<DialOutcome>>,
        default_outcome: DialOutcome,
        active: AtomicUsize,
        max_active: AtomicUsize,
        gate: Option<CancellationToken>,
        entered: Option<Arc<Semaphore>>,
    }

    impl RecordingDialer {
        fn always(outcome: DialOutcome) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
                default_outcome: outcome,
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                gate: None,
                entered: None,
            })
        }

        fn scripted(outcomes: Vec<DialOutcome>, default_outcome: DialOutcome) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(outcomes),
                default_outcome,
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                gate: None,
                entered: None,
            })
        }

        fn gated(
            outcome: DialOutcome,
            gate: CancellationToken,
            entered: Arc<Semaphore>,
        ) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
                default_outcome: outcome,
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                gate: Some(gate),
                entered: Some(entered),
            })
        }

        fn calls(&self) -> Vec<(MachineId, DialPath)> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }

        fn max_active(&self) -> usize {
            self.max_active.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl ReconnectDialer for RecordingDialer {
        async fn dial(
            &self,
            candidate: &ReconnectCandidate,
            path: DialPath,
            _shutdown: &CancellationToken,
        ) -> DialOutcome {
            let now_active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            let mut prev = self.max_active.load(Ordering::SeqCst);
            while now_active > prev {
                match self.max_active.compare_exchange(
                    prev,
                    now_active,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => break,
                    Err(actual) => prev = actual,
                }
            }
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((candidate.machine_id, path));

            if let Some(ref entered) = self.entered {
                entered.add_permits(1);
            }
            if let Some(ref gate) = self.gate {
                gate.cancelled().await;
            }

            let outcome = {
                let mut guard = self
                    .outcomes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.is_empty() {
                    self.default_outcome
                } else {
                    guard.remove(0)
                }
            };
            self.active.fetch_sub(1, Ordering::SeqCst);
            outcome
        }
    }

    fn candidate(seed: u8, now_secs: u64) -> ReconnectCandidate {
        ReconnectCandidate {
            agent_id: AgentId([seed; 32]),
            machine_id: MachineId([seed.wrapping_add(100); 32]),
            addresses: vec!["203.0.113.10:5483".parse().expect("valid addr")],
            announced_at: now_secs,
            last_seen: now_secs,
            has_live_presence: false,
            nat_type: Some("FullCone".to_string()),
            can_receive_direct: Some(true),
            reachable_via: Vec::new(),
            relay_candidates: Vec::new(),
            is_contact: true,
            last_dm_activity_ms: None,
            is_connected: false,
            is_revoked: false,
            is_denied: false,
            is_suppressed: false,
        }
    }

    #[tokio::test]
    async fn dropped_link_fresh_presence_contact_redialled_within_backoff() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let peer = candidate(1, now);
        let machine_id = peer.machine_id;
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer.clone()],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::scripted(
            vec![
                DialOutcome::Failed,
                DialOutcome::Connected(EstablishedPath::HolePunch),
            ],
            DialOutcome::Failed,
        );
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 1);
        assert_eq!(diag.snapshot().peers_tracked, 1);

        clock.advance(Duration::from_secs(4));
        assert_eq!(engine.step(&shutdown).await, 0);
        assert!(dialer.calls().is_empty());

        clock.advance(Duration::from_secs(1));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        assert_eq!(dialer.calls(), vec![(machine_id, DialPath::Direct)]);
        assert_eq!(diag.snapshot().attempts, 1);
        assert_eq!(diag.snapshot().failures, 1);
        assert_eq!(diag.snapshot().path_used.direct, 1);

        clock.advance(Duration::from_secs(9));
        assert_eq!(engine.step(&shutdown).await, 0);

        clock.advance(Duration::from_secs(1));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;

        assert_eq!(
            dialer.calls(),
            vec![
                (machine_id, DialPath::Direct),
                (machine_id, DialPath::Coordinated),
            ]
        );
        let snap = diag.snapshot();
        assert_eq!(snap.attempts, 2);
        assert_eq!(snap.successes, 1);
        assert_eq!(snap.failures, 1);
        assert_eq!(snap.path_used.direct, 1);
        assert_eq!(snap.path_used.coordinated, 1);
        assert_eq!(snap.path_used.hole_punch, 1);
        assert_eq!(snap.peers_tracked, 0);

        let mut connected_peer = peer;
        connected_peer.is_connected = true;
        source.set_snapshot(ReconnectScanSnapshot {
            candidates: vec![connected_peer],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        clock.advance(Duration::from_secs(30));
        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(dialer.calls().len(), 2);
    }

    #[tokio::test]
    async fn stale_presence_peer_is_not_redialled() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let mut stale = candidate(2, now - 1201);
        stale.has_live_presence = false;
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![stale],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::always(DialOutcome::Connected(EstablishedPath::Direct));
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 0.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 0);
        clock.advance(Duration::from_secs(60));
        assert_eq!(engine.step(&shutdown).await, 0);
        assert!(dialer.calls().is_empty());
        assert_eq!(diag.snapshot().attempts, 0);
    }

    #[tokio::test]
    async fn stops_redialling_when_presence_goes_stale() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let peer = candidate(3, now);
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer],
            announce_freshness_secs: 120,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::always(DialOutcome::Failed);
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        assert_eq!(dialer.calls().len(), 1);

        clock.advance(Duration::from_secs(120));
        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 0);
        assert_eq!(dialer.calls().len(), 1);
    }

    #[tokio::test]
    async fn non_contact_eligibility_follows_recent_dm_window() {
        let now = 1_700_000_000u64;
        let now_ms = now * 1000;
        let clock = FakeClock::new(now);

        let mut stranger = candidate(4, now);
        stranger.is_contact = false;
        stranger.last_dm_activity_ms = None;

        let mut old_dm_peer = candidate(5, now);
        old_dm_peer.is_contact = false;
        old_dm_peer.last_dm_activity_ms = Some(now_ms - 3_600_001);

        let mut recent_dm_peer = candidate(6, now);
        recent_dm_peer.is_contact = false;
        recent_dm_peer.last_dm_activity_ms = Some(now_ms - 60_000);
        let recent_machine = recent_dm_peer.machine_id;

        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![stranger, old_dm_peer, recent_dm_peer],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::always(DialOutcome::Connected(EstablishedPath::Direct));
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 1);

        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        assert_eq!(dialer.calls(), vec![(recent_machine, DialPath::Direct)]);
    }

    #[tokio::test]
    async fn symmetric_nat_peer_takes_coordinated_path_immediately() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let mut sym = candidate(7, now);
        sym.nat_type = Some("Symmetric".to_string());
        sym.can_receive_direct = Some(true);
        let sym_machine = sym.machine_id;

        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![sym],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::always(DialOutcome::Connected(EstablishedPath::Relay));
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;

        assert_eq!(dialer.calls(), vec![(sym_machine, DialPath::Coordinated)]);
        let snap = diag.snapshot();
        assert_eq!(snap.attempts, 1);
        assert_eq!(snap.successes, 1);
        assert_eq!(snap.path_used.direct, 0);
        assert_eq!(snap.path_used.coordinated, 1);
        assert_eq!(snap.path_used.relay, 1);
    }

    #[tokio::test]
    async fn concurrency_cap_and_tracked_peer_cap_hold() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let peers: Vec<ReconnectCandidate> = (1u8..=80u8).map(|i| candidate(i, now)).collect();
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: peers,
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let gate = CancellationToken::new();
        let entered = Arc::new(Semaphore::new(0));
        let dialer = RecordingDialer::gated(
            DialOutcome::Connected(EstablishedPath::Direct),
            gate.clone(),
            Arc::clone(&entered),
        );
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), DEFAULT_MAX_TRACKED_PEERS);
        assert_eq!(diag.snapshot().peers_tracked, DEFAULT_MAX_TRACKED_PEERS);

        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, DEFAULT_MAX_CONCURRENT);
        assert_eq!(engine.in_flight_len(), DEFAULT_MAX_CONCURRENT);
        assert_eq!(diag.snapshot().in_flight, DEFAULT_MAX_CONCURRENT);

        let _permits = entered
            .acquire_many(DEFAULT_MAX_CONCURRENT as u32)
            .await
            .expect("permits");
        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(dialer.max_active(), DEFAULT_MAX_CONCURRENT);

        gate.cancel();
        engine.wait_for_completions().await;
        assert_eq!(dialer.max_active(), DEFAULT_MAX_CONCURRENT);
        assert_eq!(engine.in_flight_len(), 0);
    }

    #[tokio::test]
    async fn leaf_mode_enforces_tighter_concurrency_and_tracked_bounds() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let peers: Vec<ReconnectCandidate> = (1u8..=50u8).map(|i| candidate(i, now)).collect();
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: peers,
            announce_freshness_secs: 1200,
            leaf_mode: true,
        });
        let gate = CancellationToken::new();
        let entered = Arc::new(Semaphore::new(0));
        let dialer = RecordingDialer::gated(
            DialOutcome::Connected(EstablishedPath::Direct),
            gate.clone(),
            Arc::clone(&entered),
        );
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), DEFAULT_LEAF_MAX_TRACKED_PEERS);

        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, DEFAULT_LEAF_MAX_CONCURRENT);
        let _permits = entered
            .acquire_many(DEFAULT_LEAF_MAX_CONCURRENT as u32)
            .await
            .expect("permits");
        assert_eq!(dialer.max_active(), DEFAULT_LEAF_MAX_CONCURRENT);

        gate.cancel();
        engine.wait_for_completions().await;
    }

    #[tokio::test]
    async fn live_presence_beacon_keeps_peer_eligible_when_announce_old() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let mut peer = candidate(20, now - 5000);
        peer.has_live_presence = true;
        let machine_id = peer.machine_id;
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer.clone()],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::always(DialOutcome::Failed);
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 1);
        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        assert_eq!(dialer.calls(), vec![(machine_id, DialPath::Direct)]);

        let mut expired = peer;
        expired.has_live_presence = false;
        source.set_snapshot(ReconnectScanSnapshot {
            candidates: vec![expired],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        clock.advance(Duration::from_secs(20));
        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 0);
        assert_eq!(dialer.calls().len(), 1);
    }

    #[tokio::test]
    async fn revoked_and_denied_machines_are_never_dialled() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);

        let mut revoked = candidate(10, now);
        revoked.is_revoked = true;

        let mut denied = candidate(11, now);
        denied.is_denied = true;

        let mut suppressed = candidate(12, now);
        suppressed.is_suppressed = true;

        let revoked_later = candidate(13, now);
        let revoked_later_id = revoked_later.machine_id;

        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![revoked, denied, suppressed, revoked_later.clone()],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::always(DialOutcome::Connected(EstablishedPath::Direct));
        let diag = Arc::new(ReconnectDiagnostics::new());
        let mut engine = OnlineReconnector::new(
            ReconnectorConfig::default(),
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 1);

        let mut now_revoked = revoked_later;
        now_revoked.is_revoked = true;
        source.set_snapshot(ReconnectScanSnapshot {
            candidates: vec![now_revoked],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });

        clock.advance(Duration::from_secs(10));
        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 0);
        assert!(
            !dialer.calls().iter().any(|(id, _)| *id == revoked_later_id),
            "revoked machine must never be dialled"
        );
        assert!(dialer.calls().is_empty());
        assert_eq!(diag.snapshot().attempts, 0);
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        let base = Duration::from_secs(5);
        let cap = Duration::from_secs(300);
        assert_eq!(backoff_delay(base, cap, 0, 1.0), Duration::from_secs(5));
        assert_eq!(backoff_delay(base, cap, 0, 0.0), Duration::from_secs(4));
        assert_eq!(backoff_delay(base, cap, 1, 1.0), Duration::from_secs(10));
        assert_eq!(backoff_delay(base, cap, 2, 1.0), Duration::from_secs(20));
        assert_eq!(backoff_delay(base, cap, 6, 1.0), Duration::from_secs(300));
        assert_eq!(backoff_delay(base, cap, 20, 1.0), Duration::from_secs(300));
        assert_eq!(backoff_delay(base, cap, 20, 0.0), Duration::from_secs(240));
    }
}
