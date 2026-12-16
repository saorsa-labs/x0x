//! Sleep/wake, local-interface, and external-address change detection.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::Serialize;

/// Default wall-clock vs monotonic-clock jump threshold (seconds) to detect sleep/wake.
pub const DEFAULT_RESUME_DETECT_JUMP_SECS: u64 = 15;

/// Default interval (seconds) between local interface & sleep/wake polls.
pub const DEFAULT_INTERFACE_POLL_SECS: u64 = 5;

/// Default debounce window for coalescing bursty resume/interface/NAT triggers.
pub const DEFAULT_RESUME_DEBOUNCE: Duration = Duration::from_secs(2);

/// Timeout applied to each active peer liveness probe on network resume.
pub const RESUME_PEER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum concurrent active peer probes issued on a single network resume.
pub const RESUME_PEER_PROBE_MAX_CONCURRENT: usize = 8;

/// Minimum interval between identity re-announces triggered by resume events
/// when the node's IP addresses did not change.
pub const RESUME_REANNOUNCE_MIN_INTERVAL: Duration = Duration::from_secs(30);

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

/// Pure state machine detecting sleep/wake jumps, local interface changes, and
/// external address changes with leading-edge debounce and re-announce gating.
#[derive(Debug)]
pub struct NetworkResumeDetector {
    config: NetworkResumeConfig,
    last_reading: ResumeClockReading,
    last_local_addrs: BTreeSet<IpAddr>,
    last_polled_external_addr: Option<SocketAddr>,
    last_event_external_addr: Option<SocketAddr>,
    last_trigger_mono: Option<Duration>,
    pending: Option<(NetworkResumeReason, bool)>,
    last_reannounce_mono: Option<Duration>,
    reannounce_min_interval: Duration,
}

impl NetworkResumeDetector {
    /// Create a detector initialized with baseline clock, local addresses, and external address.
    #[must_use]
    pub fn new(
        config: NetworkResumeConfig,
        initial_reading: ResumeClockReading,
        initial_local_addrs: BTreeSet<IpAddr>,
        initial_external_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            config,
            last_reading: initial_reading,
            last_local_addrs: initial_local_addrs,
            last_polled_external_addr: initial_external_addr,
            last_event_external_addr: initial_external_addr,
            last_trigger_mono: None,
            pending: None,
            last_reannounce_mono: None,
            reannounce_min_interval: RESUME_REANNOUNCE_MIN_INTERVAL,
        }
    }

    /// Override the re-announce rate-limit interval (defaults to 30 s).
    #[must_use]
    pub fn with_reannounce_min_interval(mut self, interval: Duration) -> Self {
        self.reannounce_min_interval = interval;
        self
    }

    /// Observe a periodic poll sample and return a debounced trigger if any condition fired.
    pub fn poll(
        &mut self,
        reading: ResumeClockReading,
        local_addrs: BTreeSet<IpAddr>,
        external_addr: Option<SocketAddr>,
    ) -> Option<NetworkResumeTrigger> {
        let wall_delta = reading
            .unix_secs
            .saturating_sub(self.last_reading.unix_secs);
        let mono_delta = reading
            .mono
            .saturating_sub(self.last_reading.mono)
            .as_secs();
        self.last_reading = reading;

        let wall_vs_mono = wall_delta.saturating_sub(mono_delta);
        let mono_overshoot = if self.config.interface_poll_secs > 0 {
            mono_delta.saturating_sub(self.config.interface_poll_secs)
        } else {
            0
        };
        let jump_secs = wall_vs_mono.max(mono_overshoot);

        let sleep_reason = (self.config.resume_detect_jump_secs > 0
            && jump_secs > self.config.resume_detect_jump_secs)
            .then_some(NetworkResumeReason::SleepWake { jump_secs });

        let iface_changed = local_addrs != self.last_local_addrs;
        if iface_changed {
            self.last_local_addrs = local_addrs;
        }

        let ext_changed = match (self.last_polled_external_addr, external_addr) {
            (Some(prev), Some(curr)) if prev != curr => {
                self.last_polled_external_addr = Some(curr);
                self.last_event_external_addr != Some(curr)
            }
            (None, Some(curr)) => {
                self.last_polled_external_addr = Some(curr);
                false
            }
            _ => false,
        };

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

    /// Observe an external address reported by `NetworkEvent::ExternalAddressDiscovered`.
    pub fn note_external_addr(
        &mut self,
        reading: ResumeClockReading,
        address: SocketAddr,
    ) -> Option<NetworkResumeTrigger> {
        match self.last_event_external_addr {
            None => {
                self.last_event_external_addr = Some(address);
                self.flush_pending(reading)
            }
            Some(prev) if prev == address => self.flush_pending(reading),
            Some(_) => {
                self.last_event_external_addr = Some(address);
                if self.last_polled_external_addr == Some(address) {
                    self.flush_pending(reading)
                } else {
                    self.record_or_emit(reading, NetworkResumeReason::ExternalAddrChange, true)
                }
            }
        }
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

    /// Apply the 30 s re-announce gate, resetting immediately when an IP address changed.
    pub fn allow_reannounce(&mut self, now_mono: Duration, ip_changed: bool) -> bool {
        if ip_changed {
            self.last_reannounce_mono = None;
        }
        let allowed = self
            .last_reannounce_mono
            .is_none_or(|prev| now_mono.saturating_sub(prev) >= self.reannounce_min_interval);
        if allowed {
            self.last_reannounce_mono = Some(now_mono);
        }
        allowed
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
            None,
        );

        // Normal 5s poll tick does not trigger.
        assert!(det
            .poll(reading(1005, 5), addrs(&["192.168.1.10"]), None)
            .is_none());

        // Wall clock jumps 25s while monotonic advances 0s (macOS sleep/wake).
        let trig = det
            .poll(reading(1030, 5), addrs(&["192.168.1.10"]), None)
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
            None,
        );
        assert!(disabled
            .poll(reading(1500, 5), addrs(&["192.168.1.10"]), None)
            .is_none());
    }

    #[test]
    fn network_resume_detector_detects_interface_and_external_addr_changes() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            None,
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
                Some(sa("203.0.113.9", 5483)),
            )
            .expect("interface change triggers");
        assert_eq!(
            iface_trig.event.reason,
            NetworkResumeReason::InterfaceChange
        );
        assert!(iface_trig.ip_changed);
    }

    #[test]
    fn network_resume_detector_debounces_and_resets_reannounce_gate_on_ip_change() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            Some(sa("198.51.100.1", 5483)),
        );

        // Leading-edge external addr change fires at t=1.
        let first = det
            .note_external_addr(reading(1001, 1), sa("198.51.100.2", 5483))
            .expect("leading edge fires");
        assert_eq!(first.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert!(det.allow_reannounce(Duration::from_secs(1), false));

        // Burst within 2s debounce queues instead of firing immediately.
        assert!(det
            .note_external_addr(reading(1001, 1), sa("198.51.100.3", 5483))
            .is_none());
        assert!(det
            .poll(
                reading(1022, 2),
                addrs(&["10.0.0.2"]),
                Some(sa("198.51.100.3", 5483))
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

        // Without IP change, re-announce is rate-limited for 30s.
        assert!(!det.allow_reannounce(Duration::from_secs(10), false));
        // With IP change, re-announce gate resets immediately.
        assert!(det.allow_reannounce(Duration::from_secs(10), true));
        // After >= 30s without IP change, re-announce is allowed again.
        assert!(!det.allow_reannounce(Duration::from_secs(20), false));
        assert!(det.allow_reannounce(Duration::from_secs(40), false));
    }

    #[test]
    fn network_resume_detector_does_not_ping_pong_between_event_and_poll_external_addr() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            Some(sa("198.51.100.1", 5483)),
        );

        // Event reports A -> B: fires once with ip_changed = true.
        let trig = det
            .note_external_addr(reading(1003, 3), sa("203.0.113.9", 5483))
            .expect("event fires once");
        assert_eq!(trig.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert!(trig.ip_changed);

        // Subsequent poll still seeing stale A does not fire or flip ip_changed.
        assert!(det
            .poll(
                reading(1008, 8),
                addrs(&["192.168.1.10"]),
                Some(sa("198.51.100.1", 5483))
            )
            .is_none());

        // Later poll catching up to B does not double-fire.
        assert!(det
            .poll(
                reading(1013, 13),
                addrs(&["192.168.1.10"]),
                Some(sa("203.0.113.9", 5483))
            )
            .is_none());
    }
}
