use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::{mpsc, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::identity::{AgentId, MachineId};
use crate::network::DisconnectReason;

pub const DEFAULT_SCAN_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_BASE_BACKOFF: Duration = Duration::from_secs(5);
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(300);
pub const DEFAULT_SUCCESS_COOLDOWN: Duration = Duration::from_secs(600);
pub const DEFAULT_WAKE_MIN_INTERVAL: Duration = Duration::from_secs(1);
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
    pub success_cooldown: Duration,
    pub wake_min_interval: Duration,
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
            success_cooldown: DEFAULT_SUCCESS_COOLDOWN,
            wake_min_interval: DEFAULT_WAKE_MIN_INTERVAL,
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

/// Outbound dial-strategy attempt counts exposed in `/diagnostics/connect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReconnectAttemptPaths {
    pub direct: u64,
    pub coordinated: u64,
}

/// Established transport-path counts on reconnect success exposed in `/diagnostics/connect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReconnectEstablishedPaths {
    pub direct: u64,
    pub hole_punch: u64,
    pub relay: u64,
    pub coordinated: u64,
}

/// Per-path attempt and established counters exposed in `/diagnostics/connect`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReconnectPathCounts {
    pub attempted: ReconnectAttemptPaths,
    pub established: ReconnectEstablishedPaths,
}

/// Bounded-redial (schedule_reconnect) dial counters exposed in /diagnostics/connect (#2612).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BoundedRedialCounts {
    pub attempts: u64,
    pub successes: u64,
    pub superseded: u64,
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
    /// Additive (#2612): dials made by the immediate post-disconnect bounded
    /// redial. Never added to attempts or successes.
    pub bounded_redial: BoundedRedialCounts,
}

/// Atomic counters shared between the background reconnector and `/diagnostics/connect`.
#[derive(Debug, Default)]
pub struct ReconnectDiagnostics {
    attempts: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    attempted_direct: AtomicU64,
    attempted_coordinated: AtomicU64,
    established_direct: AtomicU64,
    established_hole_punch: AtomicU64,
    established_relay: AtomicU64,
    established_coordinated: AtomicU64,
    peers_tracked: AtomicUsize,
    in_flight: AtomicUsize,
    bounded_redial_attempts: AtomicU64,
    bounded_redial_successes: AtomicU64,
    bounded_redial_superseded: AtomicU64,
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
                self.attempted_direct.fetch_add(1, Ordering::Relaxed);
            }
            DialPath::Coordinated => {
                self.attempted_coordinated.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_success(&self, established: EstablishedPath) {
        self.successes.fetch_add(1, Ordering::Relaxed);
        match established {
            EstablishedPath::Direct => {
                self.established_direct.fetch_add(1, Ordering::Relaxed);
            }
            EstablishedPath::HolePunch => {
                self.established_hole_punch.fetch_add(1, Ordering::Relaxed);
            }
            EstablishedPath::Relay => {
                self.established_relay.fetch_add(1, Ordering::Relaxed);
            }
            EstablishedPath::Coordinated => {
                self.established_coordinated.fetch_add(1, Ordering::Relaxed);
            }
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

    /// Count one bounded-redial dial as started (#2612).
    pub fn record_bounded_redial_attempt(&self) {
        self.bounded_redial_attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one bounded-redial dial that returned a connection to the target (#2612).
    pub fn record_bounded_redial_success(&self) {
        self.bounded_redial_successes
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one bounded-redial dial stopped before it returned (#2612).
    pub fn record_bounded_redial_superseded(&self) {
        self.bounded_redial_superseded
            .fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> ReconnectDiagnosticsSnapshot {
        ReconnectDiagnosticsSnapshot {
            attempts: self.attempts.load(Ordering::Relaxed),
            successes: self.successes.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            path_used: ReconnectPathCounts {
                attempted: ReconnectAttemptPaths {
                    direct: self.attempted_direct.load(Ordering::Relaxed),
                    coordinated: self.attempted_coordinated.load(Ordering::Relaxed),
                },
                established: ReconnectEstablishedPaths {
                    direct: self.established_direct.load(Ordering::Relaxed),
                    hole_punch: self.established_hole_punch.load(Ordering::Relaxed),
                    relay: self.established_relay.load(Ordering::Relaxed),
                    coordinated: self.established_coordinated.load(Ordering::Relaxed),
                },
            },
            peers_tracked: self.peers_tracked.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
            bounded_redial: BoundedRedialCounts {
                attempts: self.bounded_redial_attempts.load(Ordering::Relaxed),
                successes: self.bounded_redial_successes.load(Ordering::Relaxed),
                superseded: self.bounded_redial_superseded.load(Ordering::Relaxed),
            },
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
    pub is_contact: bool,
    pub last_outbound_dm_ms: Option<u64>,
    pub last_disconnect_reason: Option<DisconnectReason>,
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

/// Whether the peer advertises no NAT type, or "Unknown", without
/// observer-verified direct reachability. Such a peer may sit behind any NAT,
/// so a direct-only dial cannot be relied on to reach it.
#[must_use]
pub fn is_unverified_unknown_nat(nat_type: Option<&str>, can_receive_direct: Option<bool>) -> bool {
    can_receive_direct != Some(true)
        && nat_type.is_none_or(|nat| nat.eq_ignore_ascii_case("Unknown"))
}

/// Whether a peer's advertised NAT/reachability profile requires coordinated
/// traversal (multi-coordinator hole-punch + MASQUE relay) even before a
/// direct transport disconnect has been observed.
///
/// An Unknown or missing NAT type counts unless `can_receive_direct` is
/// `Some(true)`; see [`is_unverified_unknown_nat`].
#[must_use]
pub fn candidate_needs_coordinated_bootstrap(candidate: &ReconnectCandidate) -> bool {
    is_symmetric_nat(candidate.nat_type.as_deref())
        || candidate.can_receive_direct == Some(false)
        || is_unverified_unknown_nat(candidate.nat_type.as_deref(), candidate.can_receive_direct)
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
    let disconnect_eligible = match candidate.last_disconnect_reason {
        Some(reason) => reason.reconnect_eligible(),
        None => candidate_needs_coordinated_bootstrap(candidate),
    };
    if !disconnect_eligible {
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
        .last_outbound_dm_ms
        .is_some_and(|ts| now_ms.saturating_sub(ts) <= recent_dm_window_ms);
    candidate.is_contact || recent_dm
}

#[must_use]
pub fn select_dial_path(candidate: &ReconnectCandidate, direct_failed: bool) -> DialPath {
    if direct_failed
        || candidate_needs_coordinated_bootstrap(candidate)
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
struct CooldownEntry {
    failures: u32,
    direct_failed: bool,
    expires_at: Duration,
}

struct InFlightDial {
    path: DialPath,
    handle: JoinHandle<()>,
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
    cooldowns: HashMap<MachineId, CooldownEntry>,
    in_flight: HashMap<MachineId, InFlightDial>,
    done_tx: mpsc::UnboundedSender<CompletedDial>,
    done_rx: mpsc::UnboundedReceiver<CompletedDial>,
    immediate_next_step: bool,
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
            cooldowns: HashMap::new(),
            in_flight: HashMap::new(),
            done_tx,
            done_rx,
            immediate_next_step: false,
        }
    }

    /// Clear peer backoff, direct-path failure flags, and success cooldowns so
    /// eligible peers are redialed immediately on the next step.
    pub fn reset_backoff(&mut self) {
        let now = self.clock.now().mono;
        self.cooldowns.clear();
        for entry in self.tracked.values_mut() {
            entry.failures = 0;
            entry.direct_failed = false;
            entry.next_attempt_at = now;
        }
        self.immediate_next_step = true;
    }

    /// Signal a running reconnector to clear backoff/cooldowns and step immediately.
    pub fn reset_backoff_and_wake(reset_flag: &AtomicBool, wake: &Notify) {
        reset_flag.store(true, Ordering::Release);
        wake.notify_one();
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

    fn reap_finished_in_flight(&mut self) {
        self.drain_completions();
        if !self
            .in_flight
            .values()
            .any(|slot| slot.handle.is_finished())
        {
            return;
        }
        self.drain_completions();
        let finished: Vec<(MachineId, DialPath)> = self
            .in_flight
            .iter()
            .filter(|(_, slot)| slot.handle.is_finished())
            .map(|(&machine_id, slot)| (machine_id, slot.path))
            .collect();
        for (machine_id, path) in finished {
            self.apply_completion(CompletedDial {
                machine_id,
                path,
                outcome: DialOutcome::Failed,
            });
        }
    }

    fn apply_completion(&mut self, completed: CompletedDial) {
        self.in_flight.remove(&completed.machine_id);
        self.diagnostics.set_in_flight(self.in_flight.len());

        match completed.outcome {
            DialOutcome::Connected(established) => {
                self.diagnostics.record_success(established);
                if let Some(entry) = self.tracked.remove(&completed.machine_id) {
                    if !self.config.success_cooldown.is_zero() {
                        let now = self.clock.now().mono;
                        self.cooldowns.insert(
                            completed.machine_id,
                            CooldownEntry {
                                // Reset failure backoff on success so a re-drop within
                                // `success_cooldown` starts at base backoff while retaining
                                // `direct_failed` path knowledge.
                                failures: 0,
                                direct_failed: entry.direct_failed,
                                expires_at: now.saturating_add(self.config.success_cooldown),
                            },
                        );
                    }
                }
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
                // The usual skip of a peer that already failed is its durable
                // backoff. Keep what those failures taught us (use the
                // coordinated path) and look again later.
                match self.tracked.get_mut(&completed.machine_id) {
                    Some(entry) if entry.failures > 0 && !entry.stale_while_inflight => {
                        entry.in_flight = false;
                        let delay = backoff_delay(
                            self.config.base_backoff,
                            self.config.max_backoff,
                            entry.failures,
                            (self.jitter)(),
                        );
                        entry.next_attempt_at = self.clock.now().mono.saturating_add(delay);
                    }
                    _ => {
                        self.tracked.remove(&completed.machine_id);
                    }
                }
            }
        }
        self.diagnostics.set_peers_tracked(self.tracked.len());
    }

    pub async fn wait_for_completions(&mut self) {
        while !self.in_flight.is_empty() {
            self.reap_finished_in_flight();
            if self.in_flight.is_empty() {
                break;
            }
            let Some(&machine_id) = self.in_flight.keys().next() else {
                break;
            };
            if let Some(slot) = self.in_flight.get_mut(&machine_id) {
                let _ = (&mut slot.handle).await;
            }
            self.reap_finished_in_flight();
        }
    }

    pub async fn step(&mut self, shutdown: &CancellationToken) -> usize {
        self.reap_finished_in_flight();
        if shutdown.is_cancelled() {
            return 0;
        }

        let snapshot = self.source.snapshot().await;
        let reading = self.clock.now();
        self.cooldowns.retain(|_, c| reading.mono < c.expires_at);

        let max_concurrent = self.config.effective_max_concurrent(snapshot.leaf_mode);
        let max_tracked = self.config.effective_max_tracked_peers(snapshot.leaf_mode);
        let recent_dm_window_ms =
            u64::try_from(self.config.recent_dm_window.as_millis()).unwrap_or(u64::MAX);

        let mut forbidden: HashMap<MachineId, bool> = HashMap::new();
        let mut eligible: HashMap<MachineId, ReconnectCandidate> = HashMap::new();
        for candidate in snapshot.candidates {
            let blocked_reason = candidate
                .last_disconnect_reason
                .is_some_and(|reason| !reason.reconnect_eligible());
            if candidate.is_revoked
                || candidate.is_denied
                || candidate.is_suppressed
                || blocked_reason
            {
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
                    .last_outbound_dm_ms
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
            if let Some(slot) = self.in_flight.remove(&machine_id) {
                slot.handle.abort();
            }
            self.tracked.remove(&machine_id);
            self.cooldowns.remove(&machine_id);
        }

        let mut new_candidates: Vec<&ReconnectCandidate> = eligible
            .values()
            .filter(|c| !self.tracked.contains_key(&c.machine_id))
            .collect();
        new_candidates.sort_by(|a, b| {
            let a_recent = a
                .last_outbound_dm_ms
                .is_some_and(|ts| reading.unix_ms.saturating_sub(ts) <= recent_dm_window_ms);
            let b_recent = b
                .last_outbound_dm_ms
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

        let immediate_new = std::mem::take(&mut self.immediate_next_step);
        for candidate in new_candidates {
            if self.tracked.len() >= max_tracked {
                break;
            }
            let (failures, direct_failed) = self
                .cooldowns
                .remove(&candidate.machine_id)
                .filter(|c| reading.mono < c.expires_at)
                .map_or((0, false), |c| (c.failures, c.direct_failed));
            let delay = if immediate_new {
                Duration::ZERO
            } else {
                backoff_delay(
                    self.config.base_backoff,
                    self.config.max_backoff,
                    failures,
                    (self.jitter)(),
                )
            };
            let has_recent_dm = candidate
                .last_outbound_dm_ms
                .is_some_and(|ts| reading.unix_ms.saturating_sub(ts) <= recent_dm_window_ms);
            self.tracked.insert(
                candidate.machine_id,
                TrackedPeer {
                    failures,
                    direct_failed,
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

        let max_cooldowns = max_tracked.saturating_mul(4);
        if self.cooldowns.len() > max_cooldowns {
            let mut entries: Vec<(MachineId, Duration)> = self
                .cooldowns
                .iter()
                .map(|(&id, c)| (id, c.expires_at))
                .collect();
            entries.sort_by_key(|&(id, expires_at)| (expires_at, id.0));
            let to_drop = self.cooldowns.len().saturating_sub(max_cooldowns);
            for (id, _) in entries.into_iter().take(to_drop) {
                self.cooldowns.remove(&id);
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
            self.in_flight
                .insert(machine_id, InFlightDial { path, handle });
            spawned += 1;
        }

        self.diagnostics.set_in_flight(self.in_flight.len());
        spawned
    }

    pub async fn run(self, wake: Arc<Notify>, shutdown: CancellationToken) {
        self.run_with_reset(wake, Arc::new(AtomicBool::new(false)), shutdown)
            .await;
    }

    /// Run the background reconnector loop with an external resume-reset flag.
    pub async fn run_with_reset(
        mut self,
        wake: Arc<Notify>,
        reset_flag: Arc<AtomicBool>,
        shutdown: CancellationToken,
    ) {
        let mut interval = tokio::time::interval(self.config.scan_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;

        let mut last_step_at: Option<tokio::time::Instant> = None;
        let mut deferred_deadline: Option<tokio::time::Instant> = None;

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(completed) = self.done_rx.recv() => {
                    self.apply_completion(completed);
                    self.drain_completions();
                    if reset_flag.swap(false, Ordering::AcqRel) {
                        self.reset_backoff();
                    }
                    let _ = self.step(&shutdown).await;
                    last_step_at = Some(tokio::time::Instant::now());
                    deferred_deadline = None;
                }
                () = wake.notified() => {
                    if reset_flag.swap(false, Ordering::AcqRel) {
                        self.reset_backoff();
                        let _ = self.step(&shutdown).await;
                        last_step_at = Some(tokio::time::Instant::now());
                        deferred_deadline = None;
                        continue;
                    }
                    let now = tokio::time::Instant::now();
                    let min_interval = self.config.wake_min_interval;
                    let allowed_at = last_step_at
                        .map_or(now, |last| last + min_interval);
                    if min_interval.is_zero() || now >= allowed_at {
                        let _ = self.step(&shutdown).await;
                        last_step_at = Some(tokio::time::Instant::now());
                        deferred_deadline = None;
                    } else if deferred_deadline.is_none() {
                        deferred_deadline = Some(allowed_at);
                    }
                }
                () = async {
                    match deferred_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    deferred_deadline = None;
                    if reset_flag.swap(false, Ordering::AcqRel) {
                        self.reset_backoff();
                    }
                    let _ = self.step(&shutdown).await;
                    last_step_at = Some(tokio::time::Instant::now());
                }
                _ = interval.tick() => {
                    if reset_flag.swap(false, Ordering::AcqRel) {
                        self.reset_backoff();
                    }
                    let _ = self.step(&shutdown).await;
                    last_step_at = Some(tokio::time::Instant::now());
                    deferred_deadline = None;
                }
            }
        }

        for (_, slot) in self.in_flight.drain() {
            slot.handle.abort();
        }
        self.diagnostics.set_in_flight(0);
        self.tracked.clear();
        self.cooldowns.clear();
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
        snapshot_calls: AtomicUsize,
    }

    impl FakePeerSource {
        fn with_snapshot(snapshot: ReconnectScanSnapshot) -> Arc<Self> {
            Arc::new(Self {
                snapshot: Mutex::new(Some(snapshot)),
                snapshot_calls: AtomicUsize::new(0),
            })
        }

        fn set_snapshot(&self, snapshot: ReconnectScanSnapshot) {
            *self
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(snapshot);
        }

        fn snapshot_calls(&self) -> usize {
            self.snapshot_calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl ReconnectPeerSource for FakePeerSource {
        async fn snapshot(&self) -> ReconnectScanSnapshot {
            self.snapshot_calls.fetch_add(1, Ordering::SeqCst);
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
        release: Option<Arc<Semaphore>>,
        entered: Option<Arc<Semaphore>>,
        exited: Option<Arc<Semaphore>>,
    }

    impl RecordingDialer {
        fn always(outcome: DialOutcome) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
                default_outcome: outcome,
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                release: None,
                entered: None,
                exited: None,
            })
        }

        fn scripted(outcomes: Vec<DialOutcome>, default_outcome: DialOutcome) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(outcomes),
                default_outcome,
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                release: None,
                entered: None,
                exited: None,
            })
        }

        fn gated(
            outcome: DialOutcome,
            release: Arc<Semaphore>,
            entered: Arc<Semaphore>,
            exited: Arc<Semaphore>,
        ) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                outcomes: Mutex::new(Vec::new()),
                default_outcome: outcome,
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                release: Some(release),
                entered: Some(entered),
                exited: Some(exited),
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
            if let Some(ref release) = self.release {
                let permit = release.acquire().await.expect("release permit");
                permit.forget();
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
            if let Some(ref exited) = self.exited {
                exited.add_permits(1);
            }
            outcome
        }
    }

    struct PanickingDialer {
        panic_count: AtomicUsize,
        calls: Mutex<Vec<(MachineId, DialPath)>>,
    }

    impl PanickingDialer {
        fn new(panic_count: usize) -> Arc<Self> {
            Arc::new(Self {
                panic_count: AtomicUsize::new(panic_count),
                calls: Mutex::new(Vec::new()),
            })
        }

        fn calls(&self) -> Vec<(MachineId, DialPath)> {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    #[async_trait::async_trait]
    impl ReconnectDialer for PanickingDialer {
        async fn dial(
            &self,
            candidate: &ReconnectCandidate,
            path: DialPath,
            _shutdown: &CancellationToken,
        ) -> DialOutcome {
            self.calls
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((candidate.machine_id, path));
            let remaining = self
                .panic_count
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                    Some(v.saturating_sub(1))
                })
                .unwrap_or(0);
            if remaining > 0 {
                panic!("simulated dial task panic");
            }
            DialOutcome::Connected(EstablishedPath::Direct)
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
            is_contact: true,
            last_outbound_dm_ms: None,
            last_disconnect_reason: Some(DisconnectReason::Transport),
            is_connected: false,
            is_revoked: false,
            is_denied: false,
            is_suppressed: false,
        }
    }

    /// A peer skipped because of its durable backoff keeps its failure count
    /// and its coordinated path.
    #[tokio::test]
    async fn skipped_dial_of_a_failed_peer_keeps_its_reconnect_state() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![candidate(1, now)],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::scripted(
            vec![DialOutcome::Failed, DialOutcome::Skipped],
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
        for wait in [5, 10, 10] {
            clock.advance(Duration::from_secs(wait - 1));
            assert_eq!(engine.step(&shutdown).await, 0, "not due before {wait}s");
            clock.advance(Duration::from_secs(1));
            assert_eq!(engine.step(&shutdown).await, 1, "due at {wait}s");
            engine.wait_for_completions().await;
            assert_eq!(engine.tracked_len(), 1);
        }
        let paths: Vec<DialPath> = dialer.calls().iter().map(|(_, path)| *path).collect();
        assert_eq!(
            paths,
            [
                DialPath::Direct,
                DialPath::Coordinated,
                DialPath::Coordinated
            ]
        );
        assert_eq!(diag.snapshot().failures, 2, "a skip is not a failure");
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
        assert_eq!(diag.snapshot().path_used.attempted.direct, 1);
        assert_eq!(diag.snapshot().path_used.established.direct, 0);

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
        assert_eq!(snap.path_used.attempted.direct, 1);
        assert_eq!(snap.path_used.attempted.coordinated, 1);
        assert_eq!(snap.path_used.established.hole_punch, 1);
        assert_eq!(snap.peers_tracked, 0);

        let mut connected_peer = peer;
        connected_peer.is_connected = true;
        connected_peer.last_disconnect_reason = None;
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
    async fn non_transport_and_never_connected_peers_are_never_dialled_past_suppression_ttl() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);

        let mut admin_dropped = candidate(40, now);
        admin_dropped.last_disconnect_reason = Some(DisconnectReason::Admin);
        admin_dropped.is_suppressed = false;

        let mut pool_evicted = candidate(41, now);
        pool_evicted.last_disconnect_reason = Some(DisconnectReason::PoolEviction);
        pool_evicted.is_suppressed = false;

        let mut never_connected = candidate(42, now);
        never_connected.last_disconnect_reason = None;
        never_connected.is_suppressed = false;

        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![admin_dropped, pool_evicted, never_connected],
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
        assert_eq!(engine.tracked_len(), 0);
        clock.advance(Duration::from_secs(180));
        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 0);
        assert!(dialer.calls().is_empty());
        assert_eq!(diag.snapshot().attempts, 0);
    }

    #[tokio::test]
    async fn flapping_link_preserves_direct_failed_during_cooldown_and_uses_base_backoff() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let peer = candidate(45, now);
        let machine_id = peer.machine_id;
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer.clone()],
            announce_freshness_secs: 7200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::scripted(
            vec![
                DialOutcome::Failed,
                DialOutcome::Connected(EstablishedPath::Coordinated),
                DialOutcome::Connected(EstablishedPath::Coordinated),
                DialOutcome::Connected(EstablishedPath::Direct),
            ],
            DialOutcome::Connected(EstablishedPath::Direct),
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

        // Direct fails at 5 s, Coordinated succeeds at +10 s -> sets direct_failed=true, failures=0.
        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        clock.advance(Duration::from_secs(10));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        assert_eq!(
            dialer.calls(),
            vec![
                (machine_id, DialPath::Direct),
                (machine_id, DialPath::Coordinated),
            ]
        );

        // Re-drop within success_cooldown: first dial uses base backoff (5 s), keeping Coordinated.
        clock.advance(Duration::from_secs(1));
        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(4));
        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(1));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        assert_eq!(dialer.calls().len(), 3);
        assert_eq!(dialer.calls()[2], (machine_id, DialPath::Coordinated));

        // Stay connected past success_cooldown expiry, then drop again: direct_failed resets.
        let mut connected_peer = peer.clone();
        connected_peer.is_connected = true;
        connected_peer.last_disconnect_reason = None;
        source.set_snapshot(ReconnectScanSnapshot {
            candidates: vec![connected_peer],
            announce_freshness_secs: 7200,
            leaf_mode: false,
        });
        clock.advance(DEFAULT_SUCCESS_COOLDOWN + Duration::from_secs(1));
        assert_eq!(engine.step(&shutdown).await, 0);

        source.set_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer],
            announce_freshness_secs: 7200,
            leaf_mode: false,
        });
        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;
        assert_eq!(dialer.calls().len(), 4);
        assert_eq!(dialer.calls()[3], (machine_id, DialPath::Direct));
    }

    #[tokio::test]
    async fn redrop_within_success_cooldown_uses_base_backoff_after_prior_failures() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let peer = candidate(46, now);
        let machine_id = peer.machine_id;
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer.clone()],
            announce_freshness_secs: 7200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::scripted(
            vec![
                DialOutcome::Failed,
                DialOutcome::Failed,
                DialOutcome::Failed,
                DialOutcome::Failed,
                DialOutcome::Failed,
                DialOutcome::Failed,
                DialOutcome::Connected(EstablishedPath::HolePunch),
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

        // Initial tracking, then 6 failures escalating backoff 5 -> 10 -> 20 -> 40 -> 80 -> 160 -> 300 s.
        assert_eq!(engine.step(&shutdown).await, 0);
        for wait_secs in [5u64, 10, 20, 40, 80, 160, 300] {
            clock.advance(Duration::from_secs(wait_secs));
            assert_eq!(engine.step(&shutdown).await, 1);
            engine.wait_for_completions().await;
        }
        assert_eq!(dialer.calls().len(), 7);
        assert_eq!(diag.snapshot().failures, 6);
        assert_eq!(diag.snapshot().successes, 1);

        // Connected for 60 s (well inside the 600 s success_cooldown), then drops again.
        let mut connected_peer = peer.clone();
        connected_peer.is_connected = true;
        connected_peer.last_disconnect_reason = None;
        source.set_snapshot(ReconnectScanSnapshot {
            candidates: vec![connected_peer],
            announce_freshness_secs: 7200,
            leaf_mode: false,
        });
        clock.advance(Duration::from_secs(60));
        assert_eq!(engine.step(&shutdown).await, 0);

        source.set_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer],
            announce_freshness_secs: 7200,
            leaf_mode: false,
        });
        assert_eq!(engine.step(&shutdown).await, 0);
        assert_eq!(engine.tracked_len(), 1);

        // First dial after re-drop must fire at base backoff (5 s), not 300 s.
        clock.advance(Duration::from_secs(4));
        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(1));
        assert_eq!(engine.step(&shutdown).await, 1);
        engine.wait_for_completions().await;

        assert_eq!(dialer.calls().len(), 8);
        assert_eq!(dialer.calls()[7], (machine_id, DialPath::Coordinated));
        assert_eq!(diag.snapshot().successes, 2);
    }

    #[tokio::test]
    async fn panicking_dial_task_is_reaped_as_failure_and_never_leaks_slots() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let peer1 = candidate(50, now);
        let peer2 = candidate(51, now);
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![peer1.clone(), peer2.clone()],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = PanickingDialer::new(1);
        let diag = Arc::new(ReconnectDiagnostics::new());
        let config = ReconnectorConfig {
            max_concurrent: 1,
            ..ReconnectorConfig::default()
        };
        let mut engine = OnlineReconnector::new(
            config,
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

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline {
            if engine
                .in_flight
                .values()
                .all(|slot| slot.handle.is_finished())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(engine
            .in_flight
            .values()
            .all(|slot| slot.handle.is_finished()));

        assert_eq!(engine.step(&shutdown).await, 1);
        assert_eq!(diag.snapshot().failures, 1);

        engine.wait_for_completions().await;
        assert_eq!(engine.in_flight_len(), 0);
        assert_eq!(diag.snapshot().in_flight, 0);
        assert_eq!(diag.snapshot().successes, 1);
        assert_eq!(dialer.calls().len(), 2);
        assert_eq!(dialer.calls()[0].0, peer1.machine_id);
        assert_eq!(dialer.calls()[1].0, peer2.machine_id);
    }

    #[tokio::test]
    async fn wake_bursts_are_rate_limited_and_coalesced() {
        let now = 1_700_000_000u64;
        let clock = FakeClock::new(now);
        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: Vec::new(),
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });
        let dialer = RecordingDialer::always(DialOutcome::Failed);
        let diag = Arc::new(ReconnectDiagnostics::new());
        let config = ReconnectorConfig {
            scan_interval: Duration::from_secs(60),
            wake_min_interval: Duration::from_millis(150),
            ..ReconnectorConfig::default()
        };
        let engine = OnlineReconnector::new(
            config,
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        );
        let wake = Arc::new(Notify::new());
        let shutdown = CancellationToken::new();
        let handle = tokio::spawn(engine.run(Arc::clone(&wake), shutdown.clone()));

        tokio::time::sleep(Duration::from_millis(20)).await;
        for _ in 0..10 {
            wake.notify_one();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            source.snapshot_calls() <= 2,
            "wake burst must not trigger unbounded steps (got {})",
            source.snapshot_calls()
        );

        tokio::time::sleep(Duration::from_millis(220)).await;
        assert_eq!(source.snapshot_calls(), 2);

        shutdown.cancel();
        handle.await.expect("reconnector run exited cleanly");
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
        stranger.last_outbound_dm_ms = None;

        let mut old_dm_peer = candidate(5, now);
        old_dm_peer.is_contact = false;
        old_dm_peer.last_outbound_dm_ms = Some(now_ms - 3_600_001);

        let mut recent_dm_peer = candidate(6, now);
        recent_dm_peer.is_contact = false;
        recent_dm_peer.last_outbound_dm_ms = Some(now_ms - 60_000);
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
        assert_eq!(snap.path_used.attempted.direct, 0);
        assert_eq!(snap.path_used.attempted.coordinated, 1);
        assert_eq!(snap.path_used.established.relay, 1);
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
        let release = Arc::new(Semaphore::new(0));
        let entered = Arc::new(Semaphore::new(0));
        let exited = Arc::new(Semaphore::new(0));
        let dialer = RecordingDialer::gated(
            DialOutcome::Connected(EstablishedPath::Direct),
            Arc::clone(&release),
            Arc::clone(&entered),
            Arc::clone(&exited),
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

        release.add_permits(1);
        let _exited_one = exited.acquire().await.expect("one exited");
        let completed = engine.done_rx.recv().await.expect("completion");
        engine.apply_completion(completed);
        assert_eq!(engine.in_flight_len(), DEFAULT_MAX_CONCURRENT - 1);

        assert_eq!(engine.step(&shutdown).await, 1);
        assert_eq!(engine.in_flight_len(), DEFAULT_MAX_CONCURRENT);
        let _entered_next = entered.acquire().await.expect("fifth entered");
        assert_eq!(dialer.calls().len(), DEFAULT_MAX_CONCURRENT + 1);
        assert_eq!(dialer.max_active(), DEFAULT_MAX_CONCURRENT);

        release.add_permits(DEFAULT_MAX_CONCURRENT);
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
        let release = Arc::new(Semaphore::new(0));
        let entered = Arc::new(Semaphore::new(0));
        let exited = Arc::new(Semaphore::new(0));
        let dialer = RecordingDialer::gated(
            DialOutcome::Connected(EstablishedPath::Direct),
            Arc::clone(&release),
            Arc::clone(&entered),
            Arc::clone(&exited),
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

        release.add_permits(DEFAULT_LEAF_MAX_CONCURRENT);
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

    #[tokio::test]
    async fn issue2455_never_connected_symmetric_nat_contact_and_recent_dm_eligible_and_dialled_coordinated(
    ) {
        let now = 1_700_000_000u64;
        let now_ms = now * 1000;
        let clock = FakeClock::new(now);

        // Symmetric-NAT contact that has never had a direct QUIC connection yet.
        let mut sym_contact = candidate(60, now);
        sym_contact.nat_type = Some("Symmetric".to_string());
        sym_contact.can_receive_direct = Some(true);
        sym_contact.last_disconnect_reason = None;
        let sym_contact_machine = sym_contact.machine_id;

        // Non-direct recent DM peer that has never had a direct QUIC connection yet.
        let mut non_direct_dm = candidate(61, now);
        non_direct_dm.is_contact = false;
        non_direct_dm.last_outbound_dm_ms = Some(now_ms - 30_000);
        non_direct_dm.nat_type = Some("PortRestricted".to_string());
        non_direct_dm.can_receive_direct = Some(false);
        non_direct_dm.last_disconnect_reason = None;
        let non_direct_dm_machine = non_direct_dm.machine_id;

        // Symmetric-NAT peer disconnected by Admin must remain ineligible.
        let mut sym_admin = candidate(62, now);
        sym_admin.nat_type = Some("Symmetric".to_string());
        sym_admin.can_receive_direct = Some(false);
        sym_admin.last_disconnect_reason = Some(DisconnectReason::Admin);
        sym_admin.is_suppressed = false;

        // Direct-capable contact that has never connected stays ineligible.
        let mut full_cone_never = candidate(63, now);
        full_cone_never.nat_type = Some("FullCone".to_string());
        full_cone_never.can_receive_direct = Some(true);
        full_cone_never.last_disconnect_reason = None;

        // Symmetric-NAT stranger (not contact, no recent DM) stays ineligible.
        let mut sym_stranger = candidate(64, now);
        sym_stranger.is_contact = false;
        sym_stranger.last_outbound_dm_ms = None;
        sym_stranger.nat_type = Some("Symmetric".to_string());
        sym_stranger.can_receive_direct = Some(false);
        sym_stranger.last_disconnect_reason = None;

        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![
                sym_contact,
                non_direct_dm,
                sym_admin,
                full_cone_never,
                sym_stranger,
            ],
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
        assert_eq!(
            engine.tracked_len(),
            2,
            "symmetric contact and non-direct recent DM peer must both be tracked"
        );

        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 2);
        engine.wait_for_completions().await;

        let mut calls = dialer.calls();
        calls.sort_by_key(|(id, _)| id.0);
        let mut expected = vec![
            (sym_contact_machine, DialPath::Coordinated),
            (non_direct_dm_machine, DialPath::Coordinated),
        ];
        expected.sort_by_key(|(id, _)| id.0);
        assert_eq!(calls, expected);

        let snap = diag.snapshot();
        assert_eq!(snap.attempts, 2);
        assert_eq!(snap.successes, 2);
        assert_eq!(snap.path_used.attempted.direct, 0);
        assert_eq!(snap.path_used.attempted.coordinated, 2);
        assert_eq!(snap.path_used.established.relay, 2);
    }

    #[tokio::test]
    async fn reconnector_resets_backoff_and_wakes_on_system_resume() {
        let now = 1_800_000_000u64;
        let clock = FakeClock::new(now);

        let mut backed_off = candidate(70, now);
        backed_off.is_contact = true;
        let backed_off_machine = backed_off.machine_id;

        let mut cooled_down = candidate(71, now);
        cooled_down.is_contact = true;
        let cooled_down_machine = cooled_down.machine_id;

        let mut revoked = candidate(72, now);
        revoked.is_revoked = true;
        let revoked_machine = revoked.machine_id;

        let mut admin_closed = candidate(73, now);
        admin_closed.last_disconnect_reason = Some(DisconnectReason::Admin);
        let admin_machine = admin_closed.machine_id;

        let source = FakePeerSource::with_snapshot(ReconnectScanSnapshot {
            candidates: vec![
                backed_off.clone(),
                cooled_down.clone(),
                revoked.clone(),
                admin_closed.clone(),
            ],
            announce_freshness_secs: 1200,
            leaf_mode: false,
        });

        let outcomes = Arc::new(Mutex::new(HashMap::from([
            (backed_off_machine, DialOutcome::Failed),
            (
                cooled_down_machine,
                DialOutcome::Connected(EstablishedPath::Direct),
            ),
        ])));
        let outcomes_ref = Arc::clone(&outcomes);
        struct ScriptedResumeDialer {
            calls: Mutex<Vec<(MachineId, DialPath)>>,
            outcomes: Arc<Mutex<HashMap<MachineId, DialOutcome>>>,
        }
        #[async_trait::async_trait]
        impl ReconnectDialer for ScriptedResumeDialer {
            async fn dial(
                &self,
                candidate: &ReconnectCandidate,
                path: DialPath,
                _shutdown: &CancellationToken,
            ) -> DialOutcome {
                self.calls
                    .lock()
                    .unwrap()
                    .push((candidate.machine_id, path));
                self.outcomes
                    .lock()
                    .unwrap()
                    .get(&candidate.machine_id)
                    .copied()
                    .unwrap_or(DialOutcome::Failed)
            }
        }
        let dialer = Arc::new(ScriptedResumeDialer {
            calls: Mutex::new(Vec::new()),
            outcomes: outcomes_ref,
        });
        let diag = Arc::new(ReconnectDiagnostics::new());
        let cfg = ReconnectorConfig {
            scan_interval: Duration::from_secs(300),
            base_backoff: Duration::from_secs(60),
            max_backoff: Duration::from_secs(600),
            success_cooldown: Duration::from_secs(600),
            wake_min_interval: Duration::from_secs(60),
            ..ReconnectorConfig::default()
        };
        let mut engine = OnlineReconnector::new(
            cfg,
            Arc::clone(&clock) as Arc<dyn ReconnectClock>,
            Arc::clone(&source) as Arc<dyn ReconnectPeerSource>,
            Arc::clone(&dialer) as Arc<dyn ReconnectDialer>,
            Arc::clone(&diag),
        )
        .with_jitter(Arc::new(|| 1.0));
        let shutdown = CancellationToken::new();

        // Track candidates, advance past base_backoff (60s), and run initial dials.
        assert_eq!(engine.step(&shutdown).await, 0);
        clock.advance(Duration::from_secs(60));
        assert_eq!(engine.step(&shutdown).await, 2);
        engine.wait_for_completions().await;

        // `backed_off` failed (backoff >= 120s); `cooled_down` succeeded (cooldown 600s).
        dialer.calls.lock().unwrap().clear();
        {
            let mut map = outcomes.lock().unwrap();
            map.insert(
                backed_off_machine,
                DialOutcome::Connected(EstablishedPath::Direct),
            );
            map.insert(
                cooled_down_machine,
                DialOutcome::Connected(EstablishedPath::Direct),
            );
        }
        // Without resume, stepping 5s later dials nothing.
        clock.advance(Duration::from_secs(5));
        assert_eq!(engine.step(&shutdown).await, 0);

        // Spawn loop and trigger `reset_backoff_and_wake`; both eligible peers dial
        // immediately despite backoff/cooldown/wake_min_interval, while revoked & admin stay skipped.
        let wake = Arc::new(Notify::new());
        let reset_flag = Arc::new(AtomicBool::new(false));
        let handle = tokio::spawn(engine.run_with_reset(
            Arc::clone(&wake),
            Arc::clone(&reset_flag),
            shutdown.clone(),
        ));
        tokio::task::yield_now().await;
        OnlineReconnector::reset_backoff_and_wake(&reset_flag, &wake);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let calls = dialer.calls.lock().unwrap().clone();
            if calls.iter().any(|(id, _)| *id == backed_off_machine)
                && calls.iter().any(|(id, _)| *id == cooled_down_machine)
            {
                assert!(
                    !calls
                        .iter()
                        .any(|(id, _)| *id == revoked_machine || *id == admin_machine),
                    "forbidden peers must remain excluded on resume: {calls:?}"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for resume dials; saw {calls:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        shutdown.cancel();
        let _ = handle.await;
    }

    #[test]
    fn issue2455_never_connected_unknown_or_missing_nat_eligible_and_dialled_coordinated() {
        let now = 1_700_000_000u64;
        let now_ms = now * 1000;
        let window_ms = 600_000;

        for nat in [
            Some("Unknown".to_string()),
            Some("unknown".to_string()),
            None,
        ] {
            let mut contact = candidate(70, now);
            contact.nat_type = nat.clone();
            contact.can_receive_direct = None;
            contact.last_disconnect_reason = None;
            assert!(
                candidate_needs_coordinated_bootstrap(&contact),
                "NAT {nat:?} without verified direct reachability needs coordination"
            );
            assert!(
                candidate_is_eligible(&contact, now, now_ms, 1200, window_ms),
                "never-connected contact with NAT {nat:?} must be eligible"
            );
            assert_eq!(
                select_dial_path(&contact, false),
                DialPath::Coordinated,
                "{nat:?}"
            );

            let mut recent_dm = candidate(71, now);
            recent_dm.is_contact = false;
            recent_dm.last_outbound_dm_ms = Some(now_ms - 30_000);
            recent_dm.nat_type = nat.clone();
            recent_dm.can_receive_direct = None;
            recent_dm.last_disconnect_reason = None;
            assert!(
                candidate_is_eligible(&recent_dm, now, now_ms, 1200, window_ms),
                "never-connected recent-DM peer with NAT {nat:?} must be eligible"
            );
            assert_eq!(
                select_dial_path(&recent_dm, false),
                DialPath::Coordinated,
                "{nat:?}"
            );

            let mut stranger = recent_dm.clone();
            stranger.last_outbound_dm_ms = None;
            assert!(
                !candidate_is_eligible(&stranger, now, now_ms, 1200, window_ms),
                "stranger with NAT {nat:?} must stay ineligible"
            );
        }
    }

    #[test]
    fn issue2455_verified_direct_peer_keeps_direct_path() {
        let now = 1_700_000_000u64;
        let now_ms = now * 1000;

        let mut full_cone = candidate(72, now);
        full_cone.nat_type = Some("FullCone".to_string());
        full_cone.can_receive_direct = Some(true);
        assert_eq!(select_dial_path(&full_cone, false), DialPath::Direct);
        full_cone.last_disconnect_reason = None;
        assert!(!candidate_needs_coordinated_bootstrap(&full_cone));
        assert!(!candidate_is_eligible(
            &full_cone, now, now_ms, 1200, 600_000
        ));

        for nat in [Some("Unknown".to_string()), None] {
            let mut verified = candidate(73, now);
            verified.nat_type = nat.clone();
            verified.can_receive_direct = Some(true);
            assert_eq!(
                select_dial_path(&verified, false),
                DialPath::Direct,
                "verified-direct peer with NAT {nat:?} keeps the direct path"
            );
            verified.last_disconnect_reason = None;
            assert!(
                !candidate_needs_coordinated_bootstrap(&verified),
                "verified-direct peer with NAT {nat:?} needs no coordinated bootstrap"
            );
            assert!(
                !candidate_is_eligible(&verified, now, now_ms, 1200, 600_000),
                "never-connected verified-direct peer with NAT {nat:?} stays ineligible"
            );
        }

        let mut unknown_unreachable = candidate(74, now);
        unknown_unreachable.nat_type = Some("Unknown".to_string());
        unknown_unreachable.can_receive_direct = Some(false);
        assert_eq!(
            select_dial_path(&unknown_unreachable, false),
            DialPath::Coordinated
        );
    }
}
