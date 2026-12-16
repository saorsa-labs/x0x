//! Sleep/wake, local-interface, and external-address change detection.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::Serialize;

/// Default wall-clock vs monotonic-clock jump threshold (seconds) to detect sleep/wake.
pub const DEFAULT_RESUME_DETECT_JUMP_SECS: u64 = 15;

/// Default interval (seconds) between local interface & sleep/wake polls.
pub const DEFAULT_INTERFACE_POLL_SECS: u64 = 5;

/// Consecutive matching polls required before a changed external IP set fires.
pub const DEFAULT_EXTERNAL_ADDR_STABLE_POLLS: u32 = 3;

/// Default debounce window for coalescing bursty resume/interface/NAT triggers.
pub const DEFAULT_RESUME_DEBOUNCE: Duration = Duration::from_secs(2);

/// Timeout applied to each direct peer liveness probe on network resume.
pub const RESUME_PEER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Timeout applied to each relayed (MASQUE) peer liveness probe on network resume.
pub const RESUME_RELAY_PEER_PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Delay between the first failed resume liveness probe and the confirming retry.
pub const RESUME_PEER_PROBE_RETRY_DELAY: Duration = Duration::from_secs(2);

/// Number of consecutive failed liveness probes required before disconnecting a peer.
pub const RESUME_PEER_PROBE_ATTEMPTS: usize = 2;

/// Maximum concurrent active peer probes issued on a single network resume.
pub const RESUME_PEER_PROBE_MAX_CONCURRENT: usize = 8;

/// Minimum interval between identity re-announces triggered by resume events
/// when the node's IP addresses did not change.
pub const RESUME_REANNOUNCE_MIN_INTERVAL: Duration = Duration::from_secs(30);

/// Floor interval between identity re-announces even when an IP address changed.
pub const RESUME_REANNOUNCE_IP_CHANGE_FLOOR: Duration = Duration::from_secs(10);

/// Configuration for the sleep/wake and interface/NAT change watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkResumeConfig {
    /// Clock jump threshold in seconds (`0` disables jump detection).
    pub resume_detect_jump_secs: u64,
    /// Poll interval in seconds (`0` disables polling).
    pub interface_poll_secs: u64,
    /// Coalescing debounce window.
    pub debounce: Duration,
}

impl Default for NetworkResumeConfig {
    fn default() -> Self {
        Self {
            resume_detect_jump_secs: DEFAULT_RESUME_DETECT_JUMP_SECS,
            interface_poll_secs: DEFAULT_INTERFACE_POLL_SECS,
            debounce: DEFAULT_RESUME_DEBOUNCE,
        }
    }
}

/// Cause of a detected network/sleep resume event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum NetworkResumeReason {
    /// Monotonic/wall clock jump exceeded `resume_detect_jump_secs`.
    SleepWake {
        /// Detected jump duration in seconds.
        jump_secs: u64,
    },
    /// Local interface address set changed.
    InterfaceChange,
    /// Observed external address changed.
    ExternalAddrChange,
}

impl NetworkResumeReason {
    /// Wire/SSE string representation of `reason`.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SleepWake { .. } => "sleep_wake",
            Self::InterfaceChange => "interface_change",
            Self::ExternalAddrChange => "external_addr_change",
        }
    }

    /// Sleep jump duration in seconds, if this was a `SleepWake` event.
    #[must_use]
    pub fn jump_secs(&self) -> Option<u64> {
        match self {
            Self::SleepWake { jump_secs } => Some(*jump_secs),
            Self::InterfaceChange | Self::ExternalAddrChange => None,
        }
    }

    /// Whether this reason directly reflects an address/NAT change.
    #[must_use]
    pub fn is_address_change(&self) -> bool {
        matches!(self, Self::InterfaceChange | Self::ExternalAddrChange)
    }

    fn priority(&self) -> u8 {
        match self {
            Self::SleepWake { .. } => 3,
            Self::InterfaceChange => 2,
            Self::ExternalAddrChange => 1,
        }
    }

    fn merge(self, other: Self) -> Self {
        if other.priority() > self.priority() {
            other
        } else {
            self
        }
    }

    /// Serialize into the JSON payload carried by `system.network_resume` SSE/WS events.
    #[must_use]
    pub fn to_event_data(&self, at_unix: u64) -> serde_json::Value {
        match self {
            Self::SleepWake { jump_secs } => serde_json::json!({
                "reason": self.as_str(),
                "jump_secs": jump_secs,
                "at_unix": at_unix,
            }),
            Self::InterfaceChange | Self::ExternalAddrChange => serde_json::json!({
                "reason": self.as_str(),
                "at_unix": at_unix,
            }),
        }
    }
}

/// Broadcast payload emitted when the daemon detects a sleep/wake or network change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkResumeEvent {
    /// Trigger reason.
    pub reason: NetworkResumeReason,
    /// Unix timestamp in seconds when the event fired.
    pub at_unix: u64,
}

/// Debounced trigger emitted by [`NetworkResumeDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkResumeTrigger {
    /// Event metadata to broadcast.
    pub event: NetworkResumeEvent,
    /// Whether local or external addresses changed alongside this trigger.
    pub ip_changed: bool,
}

/// Outcome summary returned by `Agent::handle_network_resume`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkResumeReport {
    /// Number of connected peers probed.
    pub probed_total: usize,
    /// Number of connected peers that answered the liveness probe.
    pub probed_alive: usize,
    /// Number of dead peers disconnected after failing the liveness probe.
    pub disconnected_dead: usize,
    /// Whether the background reconnector backoff was reset and woken.
    pub reconnector_woken: bool,
    /// Whether bootstrap seeds were re-dialed because zero peers remained connected.
    pub redialed_seeds: bool,
    /// Whether an identity re-announce was published.
    pub reannounced: bool,
}

/// Paired wall-clock and monotonic timestamp used by [`ResumeClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeClockReading {
    /// Unix timestamp in seconds.
    pub unix_secs: u64,
    /// Monotonic duration since clock epoch.
    pub mono: Duration,
}

/// Clock seam for deterministic sleep/wake and debounce testing.
pub trait ResumeClock: Send + Sync {
    /// Read current wall and monotonic time together.
    fn now(&self) -> ResumeClockReading;
}

/// Production clock backed by `std::time::SystemTime` and `std::time::Instant`.
#[derive(Debug)]
pub struct SystemResumeClock {
    epoch: Instant,
}

impl Default for SystemResumeClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemResumeClock {
    /// Create a new production resume clock anchored at `Instant::now()`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl ResumeClock for SystemResumeClock {
    fn now(&self) -> ResumeClockReading {
        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        ResumeClockReading {
            unix_secs,
            mono: self.epoch.elapsed(),
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn canonical_ip_set(ips: BTreeSet<IpAddr>) -> BTreeSet<IpAddr> {
    ips.into_iter().map(canonical_ip).collect()
}

/// Outcome of a single peer liveness probe during network resume recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeProbeOutcome {
    /// Peer replied to the liveness probe within timeout.
    Alive,
    /// Probe could not be evaluated (peer already absent or probe budget full).
    Inconclusive,
    /// Probe timed out waiting for a reply.
    Timeout,
    /// Probe failed with a transport/connection error.
    Failed,
}

/// Decision reached after probing a connected peer on network resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumePeerVerdict {
    /// Peer answered and should remain connected.
    Alive,
    /// Liveness could not be confirmed; keep connection rather than dropping a live peer.
    Inconclusive,
    /// Two consecutive probes failed or timed out; connection is dead.
    Dead,
}

/// Classify a `probe_peer` result for resume recovery.
#[must_use]
pub fn classify_probe_result(
    res: Option<Result<Duration, ant_quic::NodeError>>,
) -> ResumeProbeOutcome {
    match res {
        Some(Ok(_)) => ResumeProbeOutcome::Alive,
        Some(Err(ant_quic::NodeError::Endpoint(
            ant_quic::EndpointError::PeerNotFound(_) | ant_quic::EndpointError::ProbeOverBudget,
        )))
        | None => ResumeProbeOutcome::Inconclusive,
        Some(Err(ant_quic::NodeError::Endpoint(ant_quic::EndpointError::ProbeTimeout))) => {
            ResumeProbeOutcome::Timeout
        }
        Some(Err(_)) => ResumeProbeOutcome::Failed,
    }
}

/// Select the per-probe timeout for a direct or relayed peer link.
#[must_use]
pub fn probe_timeout_for_peer(is_relayed: bool) -> Duration {
    if is_relayed {
        RESUME_RELAY_PEER_PROBE_TIMEOUT
    } else {
        RESUME_PEER_PROBE_TIMEOUT
    }
}

/// Probe a peer up to [`RESUME_PEER_PROBE_ATTEMPTS`] times before declaring it dead.
///
/// A single timeout or error never disconnects the peer; `Inconclusive`
/// (`PeerNotFound`, `ProbeOverBudget`, or shutdown cancellation) returns
/// immediately without disconnecting.
pub async fn probe_peer_twice<F, Fut>(
    is_relayed: bool,
    retry_delay: Duration,
    shutdown: &tokio_util::sync::CancellationToken,
    mut probe_once: F,
) -> ResumePeerVerdict
where
    F: FnMut(Duration) -> Fut,
    Fut: std::future::Future<Output = ResumeProbeOutcome>,
{
    let timeout = probe_timeout_for_peer(is_relayed);
    for attempt in 0..RESUME_PEER_PROBE_ATTEMPTS {
        if shutdown.is_cancelled() {
            return ResumePeerVerdict::Inconclusive;
        }
        let outcome = tokio::select! {
            biased;
            () = shutdown.cancelled() => return ResumePeerVerdict::Inconclusive,
            outcome = probe_once(timeout) => outcome,
        };
        match outcome {
            ResumeProbeOutcome::Alive => return ResumePeerVerdict::Alive,
            ResumeProbeOutcome::Inconclusive => return ResumePeerVerdict::Inconclusive,
            ResumeProbeOutcome::Timeout | ResumeProbeOutcome::Failed => {
                if attempt + 1 >= RESUME_PEER_PROBE_ATTEMPTS {
                    return ResumePeerVerdict::Dead;
                }
                if !retry_delay.is_zero() {
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => return ResumePeerVerdict::Inconclusive,
                        () = tokio::time::sleep(retry_delay) => {}
                    }
                }
            }
        }
    }
    ResumePeerVerdict::Inconclusive
}

/// Shared rate limiter for identity re-announces triggered by network resume.
#[derive(Debug)]
pub struct ResumeReannounceGate {
    last_reannounce_mono: Option<Duration>,
    min_interval: Duration,
    ip_change_floor: Duration,
}

impl Default for ResumeReannounceGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ResumeReannounceGate {
    /// Create a gate using the default 30 s interval and 10 s IP-change floor.
    #[must_use]
    pub fn new() -> Self {
        Self::with_intervals(
            RESUME_REANNOUNCE_MIN_INTERVAL,
            RESUME_REANNOUNCE_IP_CHANGE_FLOOR,
        )
    }

    /// Create a gate with explicit non-IP-change and IP-change minimum intervals.
    #[must_use]
    pub fn with_intervals(min_interval: Duration, ip_change_floor: Duration) -> Self {
        Self {
            last_reannounce_mono: None,
            min_interval,
            ip_change_floor,
        }
    }

    /// Return `true` and record `now_mono` if a re-announce is permitted.
    pub fn allow(&mut self, now_mono: Duration, ip_changed: bool) -> bool {
        let required = if ip_changed {
            self.ip_change_floor
        } else {
            self.min_interval
        };
        let allowed = self
            .last_reannounce_mono
            .is_none_or(|prev| now_mono.saturating_sub(prev) >= required);
        if allowed {
            self.last_reannounce_mono = Some(now_mono);
        }
        allowed
    }
}

/// Pure state machine detecting sleep/wake jumps, local interface changes, and
/// external IP set changes with leading-edge debounce and N-poll stability.
#[derive(Debug)]
pub struct NetworkResumeDetector {
    config: NetworkResumeConfig,
    last_reading: ResumeClockReading,
    last_local_addrs: BTreeSet<IpAddr>,
    confirmed_external_ips: BTreeSet<IpAddr>,
    candidate_external_ips: Option<(BTreeSet<IpAddr>, u32)>,
    external_addr_stable_polls: u32,
    last_trigger_mono: Option<Duration>,
    pending: Option<(NetworkResumeReason, bool)>,
}

impl NetworkResumeDetector {
    /// Create a detector initialized with baseline clock, local addresses, and external IP set.
    #[must_use]
    pub fn new(
        config: NetworkResumeConfig,
        initial_reading: ResumeClockReading,
        initial_local_addrs: BTreeSet<IpAddr>,
        initial_external_ips: BTreeSet<IpAddr>,
    ) -> Self {
        Self {
            config,
            last_reading: initial_reading,
            last_local_addrs: canonical_ip_set(initial_local_addrs),
            confirmed_external_ips: canonical_ip_set(initial_external_ips),
            candidate_external_ips: None,
            external_addr_stable_polls: DEFAULT_EXTERNAL_ADDR_STABLE_POLLS,
            last_trigger_mono: None,
            pending: None,
        }
    }

    /// Override the consecutive poll count required to confirm a polled external IP change.
    #[must_use]
    pub fn with_external_addr_stable_polls(mut self, polls: u32) -> Self {
        self.external_addr_stable_polls = polls.max(1);
        self
    }

    /// Observe a periodic poll sample and return a debounced trigger if any condition fired.
    pub fn poll(
        &mut self,
        reading: ResumeClockReading,
        local_addrs: BTreeSet<IpAddr>,
        external_ips: BTreeSet<IpAddr>,
    ) -> Option<NetworkResumeTrigger> {
        let wall_delta = reading
            .unix_secs
            .saturating_sub(self.last_reading.unix_secs);
        let mono_delta = reading
            .mono
            .saturating_sub(self.last_reading.mono)
            .as_secs();
        self.last_reading = reading;

        // Only wall-vs-monotonic divergence indicates sleep: a busy runtime stalls
        // both clocks together, so mono_delta alone must not trigger SleepWake.
        let jump_secs = wall_delta.saturating_sub(mono_delta);

        let sleep_reason = (self.config.resume_detect_jump_secs > 0
            && jump_secs > self.config.resume_detect_jump_secs)
            .then_some(NetworkResumeReason::SleepWake { jump_secs });

        let local_addrs = canonical_ip_set(local_addrs);
        let iface_changed = local_addrs != self.last_local_addrs;
        if iface_changed {
            self.last_local_addrs = local_addrs;
        }

        let ext_changed = self.observe_polled_external_ips(external_ips);

        let ip_changed = iface_changed || ext_changed;
        let reason = match (sleep_reason, iface_changed, ext_changed) {
            (Some(r), _, _) => Some(r),
            (None, true, _) => Some(NetworkResumeReason::InterfaceChange),
            (None, false, true) => Some(NetworkResumeReason::ExternalAddrChange),
            (None, false, false) => None,
        };

        match reason {
            Some(reason) => self.record_or_emit(reading, reason, ip_changed),
            None => self.flush_pending(reading),
        }
    }

    fn observe_polled_external_ips(&mut self, external_ips: BTreeSet<IpAddr>) -> bool {
        let canonical = canonical_ip_set(external_ips);
        if canonical.is_empty() {
            self.candidate_external_ips = None;
            return false;
        }
        if self.confirmed_external_ips.is_empty() {
            self.confirmed_external_ips = canonical;
            self.candidate_external_ips = None;
            return false;
        }
        if canonical == self.confirmed_external_ips {
            self.candidate_external_ips = None;
            return false;
        }
        let streak = match &mut self.candidate_external_ips {
            Some((prev_candidate, count)) if *prev_candidate == canonical => {
                *count = count.saturating_add(1);
                *count
            }
            slot => {
                *slot = Some((canonical.clone(), 1));
                1
            }
        };
        if streak >= self.external_addr_stable_polls {
            self.confirmed_external_ips = canonical;
            self.candidate_external_ips = None;
            true
        } else {
            false
        }
    }

    /// Observe an external address reported by `NetworkEvent::ExternalAddressDiscovered`.
    pub fn note_external_addr(
        &mut self,
        reading: ResumeClockReading,
        address: SocketAddr,
    ) -> Option<NetworkResumeTrigger> {
        let ip = canonical_ip(address.ip());
        if self.confirmed_external_ips.is_empty() {
            self.confirmed_external_ips.insert(ip);
            self.candidate_external_ips = None;
            return self.flush_pending(reading);
        }
        if self.confirmed_external_ips.contains(&ip) {
            return self.flush_pending(reading);
        }
        self.confirmed_external_ips.clear();
        self.confirmed_external_ips.insert(ip);
        self.candidate_external_ips = None;
        self.record_or_emit(reading, NetworkResumeReason::ExternalAddrChange, true)
    }

    /// Flush a coalesced pending trigger if the debounce window has elapsed.
    pub fn flush_pending(&mut self, reading: ResumeClockReading) -> Option<NetworkResumeTrigger> {
        let (_, _) = self.pending?;
        if self.debounce_ready(reading.mono) {
            let (reason, ip_changed) = self.pending.take()?;
            self.last_trigger_mono = Some(reading.mono);
            return Some(NetworkResumeTrigger {
                event: NetworkResumeEvent {
                    reason,
                    at_unix: reading.unix_secs,
                },
                ip_changed,
            });
        }
        None
    }

    /// Remaining duration until a pending debounced trigger becomes ready to flush.
    #[must_use]
    pub fn next_pending_delay(&self, now_mono: Duration) -> Option<Duration> {
        self.pending.as_ref()?;
        match self.last_trigger_mono {
            Some(last) => {
                let target = last.saturating_add(self.config.debounce);
                Some(target.saturating_sub(now_mono))
            }
            None => Some(Duration::ZERO),
        }
    }

    fn debounce_ready(&self, now_mono: Duration) -> bool {
        self.config.debounce.is_zero()
            || self
                .last_trigger_mono
                .is_none_or(|last| now_mono.saturating_sub(last) >= self.config.debounce)
    }

    fn record_or_emit(
        &mut self,
        reading: ResumeClockReading,
        reason: NetworkResumeReason,
        ip_changed: bool,
    ) -> Option<NetworkResumeTrigger> {
        if self.debounce_ready(reading.mono) {
            let (merged_reason, merged_ip) = match self.pending.take() {
                Some((prev_reason, prev_ip)) => (prev_reason.merge(reason), prev_ip || ip_changed),
                None => (reason, ip_changed),
            };
            self.last_trigger_mono = Some(reading.mono);
            Some(NetworkResumeTrigger {
                event: NetworkResumeEvent {
                    reason: merged_reason,
                    at_unix: reading.unix_secs,
                },
                ip_changed: merged_ip,
            })
        } else {
            self.pending = Some(match self.pending.take() {
                Some((prev_reason, prev_ip)) => (prev_reason.merge(reason), prev_ip || ip_changed),
                None => (reason, ip_changed),
            });
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn reading(unix_secs: u64, mono_secs: u64) -> ResumeClockReading {
        ResumeClockReading {
            unix_secs,
            mono: Duration::from_secs(mono_secs),
        }
    }

    fn addrs(ips: &[&str]) -> BTreeSet<IpAddr> {
        ips.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn sa(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(ip.parse::<Ipv4Addr>().unwrap(), port))
    }

    #[test]
    fn network_resume_detector_detects_sleep_wake_clock_jump() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            BTreeSet::new(),
        );

        // Normal 5s poll tick does not trigger.
        assert!(det
            .poll(reading(1005, 5), addrs(&["192.168.1.10"]), BTreeSet::new())
            .is_none());

        // Wall clock jumps 25s while monotonic advances 0s (macOS sleep/wake).
        let trig = det
            .poll(reading(1030, 5), addrs(&["192.168.1.10"]), BTreeSet::new())
            .expect("sleep jump triggers");
        assert_eq!(
            trig.event.reason,
            NetworkResumeReason::SleepWake { jump_secs: 25 }
        );
        assert_eq!(trig.event.at_unix, 1030);
        assert!(!trig.ip_changed);

        // Threshold can be disabled with 0.
        let mut disabled = NetworkResumeDetector::new(
            NetworkResumeConfig {
                resume_detect_jump_secs: 0,
                interface_poll_secs: 5,
                debounce: Duration::from_secs(2),
            },
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            BTreeSet::new(),
        );
        assert!(disabled
            .poll(reading(1500, 5), addrs(&["192.168.1.10"]), BTreeSet::new())
            .is_none());
    }

    #[test]
    fn network_resume_detector_detects_interface_and_external_addr_changes() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            BTreeSet::new(),
        );

        // First external address establishes baseline without triggering.
        assert!(det
            .note_external_addr(reading(1001, 1), sa("198.51.100.1", 5483))
            .is_none());

        // Identical external address is a no-op.
        assert!(det
            .note_external_addr(reading(1002, 2), sa("198.51.100.1", 5483))
            .is_none());

        // Changed external address triggers ExternalAddrChange with ip_changed = true.
        let ext_trig = det
            .note_external_addr(reading(1003, 3), sa("203.0.113.9", 5483))
            .expect("external addr change triggers");
        assert_eq!(
            ext_trig.event.reason,
            NetworkResumeReason::ExternalAddrChange
        );
        assert!(ext_trig.ip_changed);

        // Interface change after debounce triggers InterfaceChange.
        let iface_trig = det
            .poll(
                reading(1008, 8),
                addrs(&["192.168.1.10", "10.0.0.5"]),
                addrs(&["203.0.113.9"]),
            )
            .expect("interface change triggers");
        assert_eq!(
            iface_trig.event.reason,
            NetworkResumeReason::InterfaceChange
        );
        assert!(iface_trig.ip_changed);
    }

    #[test]
    fn network_resume_detector_debounces_and_merges_pending_reasons() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.51.100.1"]),
        );

        // Leading-edge external addr change fires at t=1.
        let first = det
            .note_external_addr(reading(1001, 1), sa("198.51.100.2", 5483))
            .expect("leading edge fires");
        assert_eq!(first.event.reason, NetworkResumeReason::ExternalAddrChange);

        // Burst within 2s debounce queues instead of firing immediately.
        assert!(det
            .note_external_addr(reading(1001, 1), sa("198.51.100.3", 5483))
            .is_none());
        assert!(det
            .poll(
                reading(1022, 2),
                addrs(&["10.0.0.2"]),
                addrs(&["198.51.100.3"]),
            )
            .is_none());
        assert_eq!(
            det.next_pending_delay(Duration::from_secs(2)),
            Some(Duration::from_secs(1))
        );

        // Once debounce expires, flush emits highest-priority SleepWake with merged ip_changed.
        let flushed = det
            .flush_pending(reading(1023, 3))
            .expect("pending flushes after 2s");
        assert!(matches!(
            flushed.event.reason,
            NetworkResumeReason::SleepWake { .. }
        ));
        assert!(flushed.ip_changed);
    }

    #[test]
    fn resume_reannounce_gate_enforces_ip_change_floor_and_min_interval() {
        let mut gate = ResumeReannounceGate::new();

        assert!(gate.allow(Duration::from_secs(1), false));
        assert!(!gate.allow(Duration::from_secs(5), true));
        assert!(!gate.allow(Duration::from_secs(10), true));
        assert!(gate.allow(Duration::from_secs(11), true));

        assert!(!gate.allow(Duration::from_secs(21), false));
        assert!(!gate.allow(Duration::from_secs(40), false));
        assert!(gate.allow(Duration::from_secs(41), false));
    }

    #[test]
    fn network_resume_detector_does_not_ping_pong_between_event_and_poll_external_addr() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.51.100.1"]),
        );

        // Event reports A -> B: fires once with ip_changed = true.
        let trig = det
            .note_external_addr(reading(1003, 3), sa("203.0.113.9", 5483))
            .expect("event fires once");
        assert_eq!(trig.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert!(trig.ip_changed);

        // Subsequent polls seeing stale A before N-poll threshold do not flip back.
        assert!(det
            .poll(
                reading(1008, 8),
                addrs(&["192.168.1.10"]),
                addrs(&["198.51.100.1"]),
            )
            .is_none());

        // Later poll catching up to B resets candidate streak and does not double-fire.
        assert!(det
            .poll(
                reading(1013, 13),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.113.9"]),
            )
            .is_none());
    }

    #[test]
    fn network_resume_detector_poll_ignores_alternating_external_addrs_and_port_churn() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.51.100.1", "2001:db8::1"]),
        );

        // Port changes on an already-known external IP do not trigger.
        assert!(det
            .note_external_addr(reading(1001, 1), sa("198.51.100.1", 40001))
            .is_none());
        assert!(det
            .note_external_addr(reading(1002, 2), sa("198.51.100.1", 40002))
            .is_none());

        // Transient single-poll drop on dual-stack set emits nothing.
        assert!(det
            .poll(
                reading(1007, 7),
                addrs(&["192.168.1.10"]),
                addrs(&["198.51.100.1"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(1012, 12),
                addrs(&["192.168.1.10"]),
                addrs(&["198.51.100.1", "2001:db8::1"]),
            )
            .is_none());

        // Alternating A / B / A / B / A / B across polls emits zero triggers.
        let mut unix = 1017u64;
        let mut mono = 17u64;
        for step in 0..6 {
            let ext = if step % 2 == 0 {
                addrs(&["203.0.113.1"])
            } else {
                addrs(&["198.51.100.2"])
            };
            assert!(
                det.poll(reading(unix, mono), addrs(&["192.168.1.10"]), ext)
                    .is_none(),
                "alternating external IP poll {step} must not fire"
            );
            unix += 5;
            mono += 5;
        }

        // Sustained new IP set fires only after DEFAULT_EXTERNAL_ADDR_STABLE_POLLS (3).
        assert!(det
            .poll(
                reading(unix, mono),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.113.99"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(unix + 5, mono + 5),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.113.99"]),
            )
            .is_none());
        let trig = det
            .poll(
                reading(unix + 10, mono + 10),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.113.99"]),
            )
            .expect("3rd consecutive matching poll fires ExternalAddrChange");
        assert_eq!(trig.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert!(trig.ip_changed);

        // Subsequent polls with the same confirmed IP set do not re-fire.
        assert!(det
            .poll(
                reading(unix + 15, mono + 15),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.113.99"]),
            )
            .is_none());
    }

    #[test]
    fn network_resume_detector_ignores_busy_runtime_stall_without_wall_mono_gap() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            BTreeSet::new(),
        );

        // Both wall and monotonic advance by 30 s (runtime busy, no host sleep).
        assert!(det
            .poll(reading(1030, 30), addrs(&["192.168.1.10"]), BTreeSet::new())
            .is_none());
    }

    #[tokio::test]
    async fn resume_probe_twice_requires_two_failures_and_protects_relayed_and_inconclusive() {
        use std::collections::VecDeque;
        use std::sync::{Arc, Mutex};

        let shutdown = tokio_util::sync::CancellationToken::new();

        // Direct link: single timeout followed by Alive succeeds on retry.
        let direct_outcomes = Arc::new(Mutex::new(VecDeque::from([
            ResumeProbeOutcome::Timeout,
            ResumeProbeOutcome::Alive,
        ])));
        let direct_timeouts = Arc::new(Mutex::new(Vec::new()));
        let verdict = probe_peer_twice(false, Duration::ZERO, &shutdown, |timeout| {
            let outcomes = Arc::clone(&direct_outcomes);
            let timeouts = Arc::clone(&direct_timeouts);
            async move {
                timeouts.lock().unwrap().push(timeout);
                outcomes.lock().unwrap().pop_front().unwrap()
            }
        })
        .await;
        assert_eq!(verdict, ResumePeerVerdict::Alive);
        assert_eq!(
            *direct_timeouts.lock().unwrap(),
            vec![RESUME_PEER_PROBE_TIMEOUT, RESUME_PEER_PROBE_TIMEOUT]
        );

        // Relayed link: single timeout followed by Alive uses longer relay timeout and keeps peer.
        let relay_outcomes = Arc::new(Mutex::new(VecDeque::from([
            ResumeProbeOutcome::Timeout,
            ResumeProbeOutcome::Alive,
        ])));
        let relay_timeouts = Arc::new(Mutex::new(Vec::new()));
        let verdict = probe_peer_twice(true, Duration::ZERO, &shutdown, |timeout| {
            let outcomes = Arc::clone(&relay_outcomes);
            let timeouts = Arc::clone(&relay_timeouts);
            async move {
                timeouts.lock().unwrap().push(timeout);
                outcomes.lock().unwrap().pop_front().unwrap()
            }
        })
        .await;
        assert_eq!(verdict, ResumePeerVerdict::Alive);
        assert_eq!(
            *relay_timeouts.lock().unwrap(),
            vec![
                RESUME_RELAY_PEER_PROBE_TIMEOUT,
                RESUME_RELAY_PEER_PROBE_TIMEOUT
            ]
        );

        // Two consecutive timeouts declare Dead (both direct and relayed).
        let mut attempts = 0usize;
        let dead = probe_peer_twice(true, Duration::ZERO, &shutdown, |_| {
            attempts += 1;
            async { ResumeProbeOutcome::Timeout }
        })
        .await;
        assert_eq!(dead, ResumePeerVerdict::Dead);
        assert_eq!(attempts, RESUME_PEER_PROBE_ATTEMPTS);

        // Inconclusive outcomes (ProbeOverBudget / PeerNotFound) stop after 1 attempt without Dead.
        for make_err in [
            || ant_quic::EndpointError::ProbeOverBudget,
            || ant_quic::EndpointError::PeerNotFound(ant_quic::PeerId([0xaa; 32])),
        ] {
            let mut count = 0usize;
            let res = probe_peer_twice(false, Duration::ZERO, &shutdown, |_| {
                count += 1;
                let outcome =
                    classify_probe_result(Some(Err(ant_quic::NodeError::Endpoint(make_err()))));
                async move { outcome }
            })
            .await;
            assert_eq!(res, ResumePeerVerdict::Inconclusive);
            assert_eq!(count, 1);
        }

        // Shutdown cancellation during retry delay returns Inconclusive instead of Dead.
        let cancel_token = tokio_util::sync::CancellationToken::new();
        let cancel_trigger = cancel_token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            cancel_trigger.cancel();
        });
        let cancelled = probe_peer_twice(false, Duration::from_secs(5), &cancel_token, |_| async {
            ResumeProbeOutcome::Timeout
        })
        .await;
        assert_eq!(cancelled, ResumePeerVerdict::Inconclusive);
    }
}
