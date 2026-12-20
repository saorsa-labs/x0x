//! Sleep/wake, local-interface, and external-address change detection.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use serde::Serialize;

/// Default wall-clock vs monotonic-clock jump threshold (seconds) to detect sleep/wake.
pub const DEFAULT_RESUME_DETECT_JUMP_SECS: u64 = 15;

/// Default interval (seconds) between local interface & sleep/wake polls.
pub const DEFAULT_INTERFACE_POLL_SECS: u64 = 5;

/// Consecutive matching polls required before a changed external IP set fires.
pub const DEFAULT_EXTERNAL_ADDR_STABLE_POLLS: u32 = 3;

/// Consecutive matching polls required before a changed local interface IP set fires.
pub const DEFAULT_LOCAL_ADDR_STABLE_POLLS: u32 = 2;

/// Default cooldown (seconds) between non-sleep resume sweeps.
pub const DEFAULT_RESUME_SWEEP_COOLDOWN_SECS: u64 = 60;

/// Cap on confirmed external IPs retained by silent superset updates.
const MAX_CONFIRMED_EXTERNAL_IPS: usize = 16;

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
    /// Minimum interval in seconds between non-sleep resume sweeps (`0` disables).
    pub resume_sweep_cooldown_secs: u64,
}

impl Default for NetworkResumeConfig {
    fn default() -> Self {
        Self {
            resume_detect_jump_secs: DEFAULT_RESUME_DETECT_JUMP_SECS,
            interface_poll_secs: DEFAULT_INTERFACE_POLL_SECS,
            debounce: DEFAULT_RESUME_DEBOUNCE,
            resume_sweep_cooldown_secs: DEFAULT_RESUME_SWEEP_COOLDOWN_SECS,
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

fn is_usable_local_addr(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

fn canonical_local_addrs(ips: BTreeSet<IpAddr>) -> BTreeSet<IpAddr> {
    ips.into_iter()
        .map(canonical_ip)
        .filter(|ip| is_usable_local_addr(*ip))
        .collect()
}

fn canonical_routable_external_ips(ips: BTreeSet<IpAddr>) -> BTreeSet<IpAddr> {
    ips.into_iter()
        .map(canonical_ip)
        .filter(|ip| crate::is_globally_routable(*ip))
        .collect()
}

/// Return `true` when `name` identifies a container, bridge, or VPN tunnel
/// interface whose churn should not trigger network resume sweeps.
#[must_use]
pub fn is_virtual_or_tunnel_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const PREFIXES: &[&str] = &[
        "docker",
        "br-",
        "veth",
        "utun",
        "tailscale",
        "wg",
        "virbr",
        "cni",
        "podman",
        "flannel",
        "tun",
        "tap",
    ];
    PREFIXES.iter().any(|prefix| lower.starts_with(prefix))
}

/// Filter `(interface_name, ip, is_ipv6_temporary)` samples for resume interface
/// change detection, dropping virtual/tunnel interfaces, temporary IPv6
/// addresses, and loopback/link-local/unspecified/multicast addresses.
pub fn filter_resume_local_interface_ips<'a>(
    entries: impl IntoIterator<Item = (&'a str, IpAddr, bool)>,
) -> BTreeSet<IpAddr> {
    entries
        .into_iter()
        .filter(|(name, _, _)| !is_virtual_or_tunnel_interface(name))
        .filter_map(|(_, raw_ip, is_ipv6_temporary)| {
            let ip = canonical_ip(raw_ip);
            if is_ipv6_temporary && ip.is_ipv6() {
                return None;
            }
            is_usable_local_addr(ip).then_some(ip)
        })
        .collect()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_linux_if_inet6_temporary_addrs(content: &str) -> BTreeSet<Ipv6Addr> {
    const IFA_F_TEMPORARY: u32 = 0x01;
    const IFA_F_DADFAILED: u32 = 0x08;
    const IFA_F_DEPRECATED: u32 = 0x20;
    const IFA_F_TENTATIVE: u32 = 0x40;
    const UNSTABLE: u32 = IFA_F_TEMPORARY | IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE;

    let mut unstable = BTreeSet::new();
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [addr_hex, _ifindex, _prefix, _scope, flags_hex, ..] = fields[..] else {
            continue;
        };
        if addr_hex.len() != 32 {
            continue;
        }
        let (Ok(bits), Ok(flags)) = (
            u128::from_str_radix(addr_hex, 16),
            u32::from_str_radix(flags_hex, 16),
        ) else {
            continue;
        };
        if flags & UNSTABLE != 0 {
            unstable.insert(Ipv6Addr::from(bits));
        }
    }
    unstable
}

#[cfg(target_os = "macos")]
mod macos_ipv6_flags {
    use std::net::Ipv6Addr;

    // _IOWR('i', 73, struct in6_ifreq) from <netinet6/in6_var.h>.
    const SIOCGIFAFLAG_IN6: libc::c_ulong = 0xc120_6949;
    const IN6_IFF_TENTATIVE: i32 = 0x0002;
    const IN6_IFF_DUPLICATED: i32 = 0x0004;
    const IN6_IFF_DEPRECATED: i32 = 0x0010;
    const IN6_IFF_TEMPORARY: i32 = 0x0080;
    const UNSTABLE: i32 =
        IN6_IFF_TEMPORARY | IN6_IFF_DEPRECATED | IN6_IFF_TENTATIVE | IN6_IFF_DUPLICATED;

    #[repr(C)]
    struct In6Ifreq {
        ifr_name: [libc::c_char; libc::IFNAMSIZ],
        ifr_ifru: In6IfreqUnion,
    }

    #[repr(C)]
    union In6IfreqUnion {
        ifru_addr: libc::sockaddr_in6,
        ifru_flags6: libc::c_int,
        _size: [u64; 34],
    }

    const _: () = assert!(std::mem::size_of::<In6Ifreq>() == 288);

    pub(super) struct In6FlagSocket(libc::c_int);

    impl In6FlagSocket {
        pub(super) fn open() -> Option<Self> {
            // SAFETY: socket(2) takes no pointers; negative fd returns None.
            let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
            (fd >= 0).then_some(Self(fd))
        }

        pub(super) fn is_temporary_or_unstable(
            &self,
            interface_name: &str,
            addr: Ipv6Addr,
        ) -> bool {
            // SAFETY: In6Ifreq and sockaddr_in6 are POD structs; zeroed bytes are valid.
            let mut req: In6Ifreq = unsafe { std::mem::zeroed() };
            let name = interface_name.as_bytes();
            let len = name.len().min(libc::IFNAMSIZ - 1);
            for (dst, src) in req.ifr_name.iter_mut().zip(&name[..len]) {
                *dst = libc::c_char::from_ne_bytes([*src]);
            }
            // SAFETY: sockaddr_in6 is POD; zeroed bytes are valid.
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr.s6_addr = addr.octets();
            req.ifr_ifru.ifru_addr = sin6;

            // SAFETY: `req` is a valid, stack-allocated `In6Ifreq` of size 288 bytes.
            let rc = unsafe { libc::ioctl(self.0, SIOCGIFAFLAG_IN6, &raw mut req) };
            if rc < 0 {
                return false;
            }
            // SAFETY: On ioctl success the kernel writes `ifru_flags6`.
            let flags = unsafe { req.ifr_ifru.ifru_flags6 };
            flags & UNSTABLE != 0
        }
    }

    impl Drop for In6FlagSocket {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an open file descriptor owned by this struct.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// Collect canonical local interface IP addresses for resume change detection,
/// excluding virtual/bridge/tunnel interfaces, link-local/loopback/unspecified
/// addresses, and temporary/deprecated/tentative IPv6 addresses.
#[must_use]
pub fn collect_resume_local_interface_ips() -> BTreeSet<IpAddr> {
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return BTreeSet::new();
    };

    #[cfg(target_os = "linux")]
    let linux_temp_v6 = std::fs::read_to_string("/proc/net/if_inet6")
        .map(|content| parse_linux_if_inet6_temporary_addrs(&content))
        .unwrap_or_default();

    #[cfg(target_os = "macos")]
    let mut macos_flag_sock: Option<Option<macos_ipv6_flags::In6FlagSocket>> = None;

    let mut entries = Vec::with_capacity(interfaces.len());
    for iface in &interfaces {
        let raw_ip = iface.ip();
        let canon = canonical_ip(raw_ip);
        let mut is_ipv6_temporary = false;
        if let IpAddr::V6(v6) = canon {
            if !is_virtual_or_tunnel_interface(&iface.name) && is_usable_local_addr(canon) {
                #[cfg(target_os = "linux")]
                {
                    is_ipv6_temporary = linux_temp_v6.contains(&v6);
                }
                #[cfg(target_os = "macos")]
                {
                    let sock = macos_flag_sock
                        .get_or_insert_with(macos_ipv6_flags::In6FlagSocket::open)
                        .as_ref();
                    if let Some(sock) = sock {
                        is_ipv6_temporary = sock.is_temporary_or_unstable(&iface.name, v6);
                    }
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    let _ = v6;
                }
            }
        }
        entries.push((iface.name.as_str(), raw_ip, is_ipv6_temporary));
    }

    filter_resume_local_interface_ips(entries)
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
    candidate_local_addrs: Option<(BTreeSet<IpAddr>, u32)>,
    local_addr_stable_polls: u32,
    confirmed_external_ips: BTreeSet<IpAddr>,
    candidate_external_ips: Option<(BTreeSet<IpAddr>, u32)>,
    external_addr_stable_polls: u32,
    last_trigger_mono: Option<Duration>,
    last_non_sleep_sweep_mono: Option<Duration>,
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
            last_local_addrs: canonical_local_addrs(initial_local_addrs),
            candidate_local_addrs: None,
            local_addr_stable_polls: DEFAULT_LOCAL_ADDR_STABLE_POLLS,
            confirmed_external_ips: canonical_routable_external_ips(initial_external_ips),
            candidate_external_ips: None,
            external_addr_stable_polls: DEFAULT_EXTERNAL_ADDR_STABLE_POLLS,
            last_trigger_mono: None,
            last_non_sleep_sweep_mono: None,
            pending: None,
        }
    }

    /// Override the consecutive poll count required to confirm a polled external IP change.
    #[must_use]
    pub fn with_external_addr_stable_polls(mut self, polls: u32) -> Self {
        self.external_addr_stable_polls = polls.max(1);
        self
    }

    /// Override the consecutive poll count required to confirm a polled local interface change.
    #[must_use]
    pub fn with_local_addr_stable_polls(mut self, polls: u32) -> Self {
        self.local_addr_stable_polls = polls.max(1);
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

        let ready_local = self.observe_polled_local_addrs(local_addrs);
        let ready_ext = self.observe_polled_external_ips(external_ips);

        let iface_changed = ready_local.is_some();
        let ext_changed = ready_ext.is_some();
        let ip_changed = iface_changed || ext_changed;
        let reason = match (sleep_reason, iface_changed, ext_changed) {
            (Some(r), _, _) => Some(r),
            (None, true, _) => Some(NetworkResumeReason::InterfaceChange),
            (None, false, true) => Some(NetworkResumeReason::ExternalAddrChange),
            (None, false, false) => None,
        };

        match reason {
            Some(reason) => {
                if !matches!(reason, NetworkResumeReason::SleepWake { .. })
                    && !self.non_sleep_cooldown_ready(reading.mono)
                {
                    return self.flush_pending(reading);
                }
                if let Some(local) = ready_local {
                    self.last_local_addrs = local;
                    self.candidate_local_addrs = None;
                }
                if let Some(ext) = ready_ext {
                    self.confirmed_external_ips = ext;
                    self.candidate_external_ips = None;
                }
                self.record_or_emit(reading, reason, ip_changed)
            }
            None => self.flush_pending(reading),
        }
    }

    fn observe_polled_local_addrs(
        &mut self,
        local_addrs: BTreeSet<IpAddr>,
    ) -> Option<BTreeSet<IpAddr>> {
        let canonical = canonical_local_addrs(local_addrs);
        if canonical.is_empty() {
            if self
                .candidate_local_addrs
                .as_ref()
                .is_none_or(|(_, count)| *count < self.local_addr_stable_polls)
            {
                self.candidate_local_addrs = None;
            }
            return None;
        }
        if self.last_local_addrs.is_empty() {
            self.last_local_addrs = canonical;
            self.candidate_local_addrs = None;
            return None;
        }
        if canonical == self.last_local_addrs {
            self.candidate_local_addrs = None;
            return None;
        }
        let streak = match &mut self.candidate_local_addrs {
            Some((prev_candidate, count)) if *prev_candidate == canonical => {
                *count = count.saturating_add(1);
                *count
            }
            slot => {
                *slot = Some((canonical.clone(), 1));
                1
            }
        };
        (streak >= self.local_addr_stable_polls).then_some(canonical)
    }

    fn observe_polled_external_ips(
        &mut self,
        external_ips: BTreeSet<IpAddr>,
    ) -> Option<BTreeSet<IpAddr>> {
        let canonical = canonical_routable_external_ips(external_ips);
        if canonical.is_empty() {
            if self
                .candidate_external_ips
                .as_ref()
                .is_none_or(|(_, count)| *count < self.external_addr_stable_polls)
            {
                self.candidate_external_ips = None;
            }
            return None;
        }
        if self.confirmed_external_ips.is_empty() {
            self.confirmed_external_ips = canonical;
            self.candidate_external_ips = None;
            return None;
        }
        if canonical == self.confirmed_external_ips
            || canonical.is_subset(&self.confirmed_external_ips)
        {
            self.candidate_external_ips = None;
            return None;
        }
        if canonical.is_superset(&self.confirmed_external_ips) {
            let has_v4 = self.confirmed_external_ips.iter().any(IpAddr::is_ipv4);
            let has_v6 = self.confirmed_external_ips.iter().any(IpAddr::is_ipv6);
            let new_family_ips: Vec<IpAddr> = canonical
                .difference(&self.confirmed_external_ips)
                .copied()
                .filter(|ip| (ip.is_ipv4() && !has_v4) || (ip.is_ipv6() && !has_v6))
                .collect();
            if new_family_ips.is_empty() {
                self.candidate_external_ips = None;
                return None;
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
                for ip in new_family_ips {
                    if self.confirmed_external_ips.len() >= MAX_CONFIRMED_EXTERNAL_IPS {
                        break;
                    }
                    self.confirmed_external_ips.insert(ip);
                }
                self.candidate_external_ips = None;
            }
            return None;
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
        (streak >= self.external_addr_stable_polls).then_some(canonical)
    }

    /// Observe an external address reported by `NetworkEvent::ExternalAddressDiscovered`.
    pub fn note_external_addr(
        &mut self,
        reading: ResumeClockReading,
        address: SocketAddr,
    ) -> Option<NetworkResumeTrigger> {
        let ip = canonical_ip(address.ip());
        if !crate::is_globally_routable(ip) {
            return self.flush_pending(reading);
        }
        if self.confirmed_external_ips.is_empty() {
            self.confirmed_external_ips.insert(ip);
            self.candidate_external_ips = None;
            return self.flush_pending(reading);
        }
        if self.confirmed_external_ips.contains(&ip) {
            self.candidate_external_ips = None;
            return self.flush_pending(reading);
        }
        let candidate = BTreeSet::from([ip]);
        let streak = match &mut self.candidate_external_ips {
            Some((prev_candidate, count)) if *prev_candidate == candidate => {
                *count = count.saturating_add(1);
                *count
            }
            slot => {
                *slot = Some((candidate.clone(), 1));
                1
            }
        };
        if streak < self.external_addr_stable_polls {
            return self.flush_pending(reading);
        }
        if !self.non_sleep_cooldown_ready(reading.mono) {
            return self.flush_pending(reading);
        }
        self.confirmed_external_ips = candidate;
        self.candidate_external_ips = None;
        self.record_or_emit(reading, NetworkResumeReason::ExternalAddrChange, true)
    }

    /// Flush a coalesced pending trigger if the debounce window has elapsed.
    pub fn flush_pending(&mut self, reading: ResumeClockReading) -> Option<NetworkResumeTrigger> {
        if self.pending.is_some() {
            if self.debounce_ready(reading.mono) {
                let (reason, ip_changed) = self.pending.take()?;
                self.last_trigger_mono = Some(reading.mono);
                if !matches!(reason, NetworkResumeReason::SleepWake { .. }) {
                    self.last_non_sleep_sweep_mono = Some(reading.mono);
                }
                return Some(NetworkResumeTrigger {
                    event: NetworkResumeEvent {
                        reason,
                        at_unix: reading.unix_secs,
                    },
                    ip_changed,
                });
            }
            return None;
        }
        let local_ready = self.has_cooldown_pending_local();
        let ext_ready = self.has_cooldown_pending_external();
        if (local_ready || ext_ready)
            && self.non_sleep_cooldown_ready(reading.mono)
            && self.debounce_ready(reading.mono)
        {
            if local_ready {
                if let Some((cand, _)) = self.candidate_local_addrs.take() {
                    self.last_local_addrs = cand;
                }
            }
            if ext_ready {
                if let Some((cand, _)) = self.candidate_external_ips.take() {
                    self.confirmed_external_ips = cand;
                }
            }
            self.last_trigger_mono = Some(reading.mono);
            self.last_non_sleep_sweep_mono = Some(reading.mono);
            let reason = if local_ready {
                NetworkResumeReason::InterfaceChange
            } else {
                NetworkResumeReason::ExternalAddrChange
            };
            return Some(NetworkResumeTrigger {
                event: NetworkResumeEvent {
                    reason,
                    at_unix: reading.unix_secs,
                },
                ip_changed: true,
            });
        }
        None
    }

    /// Remaining duration until a pending debounced or cooldown-deferred trigger becomes ready to flush.
    #[must_use]
    pub fn next_pending_delay(&self, now_mono: Duration) -> Option<Duration> {
        if self.pending.is_some() {
            return match self.last_trigger_mono {
                Some(last) => {
                    let target = last.saturating_add(self.config.debounce);
                    Some(target.saturating_sub(now_mono))
                }
                None => Some(Duration::ZERO),
            };
        }
        if self.has_cooldown_pending_local() || self.has_cooldown_pending_external() {
            let debounce_target = self.last_trigger_mono.map_or(Duration::ZERO, |last| {
                last.saturating_add(self.config.debounce)
            });
            let cooldown_target = if self.config.resume_sweep_cooldown_secs == 0 {
                Duration::ZERO
            } else {
                self.last_non_sleep_sweep_mono
                    .map_or(Duration::ZERO, |last| {
                        last.saturating_add(Duration::from_secs(
                            self.config.resume_sweep_cooldown_secs,
                        ))
                    })
            };
            return Some(
                debounce_target
                    .max(cooldown_target)
                    .saturating_sub(now_mono),
            );
        }
        None
    }

    fn has_cooldown_pending_local(&self) -> bool {
        self.candidate_local_addrs
            .as_ref()
            .is_some_and(|(cand, count)| {
                *count >= self.local_addr_stable_polls && *cand != self.last_local_addrs
            })
    }

    fn has_cooldown_pending_external(&self) -> bool {
        self.candidate_external_ips
            .as_ref()
            .is_some_and(|(cand, count)| {
                *count >= self.external_addr_stable_polls
                    && *cand != self.confirmed_external_ips
                    && !cand.is_subset(&self.confirmed_external_ips)
                    && !cand.is_superset(&self.confirmed_external_ips)
            })
    }

    fn debounce_ready(&self, now_mono: Duration) -> bool {
        self.config.debounce.is_zero()
            || self
                .last_trigger_mono
                .is_none_or(|last| now_mono.saturating_sub(last) >= self.config.debounce)
    }

    fn non_sleep_cooldown_ready(&self, now_mono: Duration) -> bool {
        self.config.resume_sweep_cooldown_secs == 0
            || self.last_non_sleep_sweep_mono.is_none_or(|last| {
                now_mono.saturating_sub(last)
                    >= Duration::from_secs(self.config.resume_sweep_cooldown_secs)
            })
    }

    fn record_or_emit(
        &mut self,
        reading: ResumeClockReading,
        reason: NetworkResumeReason,
        ip_changed: bool,
    ) -> Option<NetworkResumeTrigger> {
        if !matches!(reason, NetworkResumeReason::SleepWake { .. })
            && !self.non_sleep_cooldown_ready(reading.mono)
        {
            return self.flush_pending(reading);
        }
        if self.debounce_ready(reading.mono) {
            let (merged_reason, merged_ip) = match self.pending.take() {
                Some((prev_reason, prev_ip)) => (prev_reason.merge(reason), prev_ip || ip_changed),
                None => (reason, ip_changed),
            };
            self.last_trigger_mono = Some(reading.mono);
            if !matches!(merged_reason, NetworkResumeReason::SleepWake { .. }) {
                self.last_non_sleep_sweep_mono = Some(reading.mono);
            }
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
                resume_sweep_cooldown_secs: 60,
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
            .note_external_addr(reading(1001, 1), sa("198.52.100.1", 5483))
            .is_none());

        // Identical external address is a no-op.
        assert!(det
            .note_external_addr(reading(1002, 2), sa("198.52.100.1", 5483))
            .is_none());

        // Changed external address requires DEFAULT_EXTERNAL_ADDR_STABLE_POLLS (3).
        assert!(det
            .note_external_addr(reading(1003, 3), sa("203.0.114.9", 5483))
            .is_none());
        assert!(det
            .note_external_addr(reading(1004, 4), sa("203.0.114.9", 5483))
            .is_none());
        let ext_trig = det
            .note_external_addr(reading(1005, 5), sa("203.0.114.9", 5483))
            .expect("3rd matching external addr observation triggers");
        assert_eq!(
            ext_trig.event.reason,
            NetworkResumeReason::ExternalAddrChange
        );
        assert!(ext_trig.ip_changed);

        // Interface change past the 60s cooldown requires 2 consecutive stable polls.
        assert!(det
            .poll(
                reading(1065, 65),
                addrs(&["192.168.1.10", "10.0.0.5"]),
                addrs(&["203.0.114.9"]),
            )
            .is_none());
        let iface_trig = det
            .poll(
                reading(1070, 70),
                addrs(&["192.168.1.10", "10.0.0.5"]),
                addrs(&["203.0.114.9"]),
            )
            .expect("2nd consecutive matching interface poll triggers");
        assert_eq!(
            iface_trig.event.reason,
            NetworkResumeReason::InterfaceChange
        );
        assert!(iface_trig.ip_changed);
    }

    #[test]
    fn network_resume_detector_debounces_and_merges_pending_reasons() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig {
                resume_sweep_cooldown_secs: 0,
                ..NetworkResumeConfig::default()
            },
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        )
        .with_external_addr_stable_polls(1)
        .with_local_addr_stable_polls(1);

        // Leading-edge external addr change fires at t=1.
        let first = det
            .note_external_addr(reading(1001, 1), sa("198.52.100.2", 5483))
            .expect("leading edge fires");
        assert_eq!(first.event.reason, NetworkResumeReason::ExternalAddrChange);

        // Burst within 2s debounce queues instead of firing immediately.
        assert!(det
            .note_external_addr(reading(1001, 1), sa("198.52.100.3", 5483))
            .is_none());
        assert!(det
            .poll(
                reading(1022, 2),
                addrs(&["10.0.0.2"]),
                addrs(&["198.52.100.3"]),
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
            addrs(&["198.52.100.1"]),
        );

        // Event reports stable B (3 observations): inserts B alongside A and fires once.
        assert!(det
            .note_external_addr(reading(1001, 1), sa("203.0.114.9", 5483))
            .is_none());
        assert!(det
            .note_external_addr(reading(1002, 2), sa("203.0.114.9", 5483))
            .is_none());
        let trig = det
            .note_external_addr(reading(1003, 3), sa("203.0.114.9", 5483))
            .expect("event fires once after stability");
        assert_eq!(trig.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert!(trig.ip_changed);

        // Subsequent polls seeing A or B (alone or together) do not flip back or double-fire.
        for (idx, polled) in [
            addrs(&["198.52.100.1"]),
            addrs(&["198.52.100.1"]),
            addrs(&["198.52.100.1"]),
            addrs(&["203.0.114.9"]),
            addrs(&["198.52.100.1", "203.0.114.9"]),
        ]
        .into_iter()
        .enumerate()
        {
            let t = 8 + (idx as u64) * 5;
            assert!(
                det.poll(reading(1000 + t, t), addrs(&["192.168.1.10"]), polled)
                    .is_none(),
                "poll step {idx} must not ping-pong"
            );
        }
    }

    #[test]
    fn network_resume_detector_poll_ignores_alternating_external_addrs_and_port_churn() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1", "2001:db8::1"]),
        );

        // Port changes on an already-known external IP do not trigger.
        assert!(det
            .note_external_addr(reading(1001, 1), sa("198.52.100.1", 40001))
            .is_none());
        assert!(det
            .note_external_addr(reading(1002, 2), sa("198.52.100.1", 40002))
            .is_none());

        // Transient single-poll drop on dual-stack set emits nothing.
        assert!(det
            .poll(
                reading(1007, 7),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(1012, 12),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "2001:db8::1"]),
            )
            .is_none());

        // Alternating A / B / A / B / A / B across polls emits zero triggers.
        let mut unix = 1017u64;
        let mut mono = 17u64;
        for step in 0..6 {
            let ext = if step % 2 == 0 {
                addrs(&["203.0.114.1"])
            } else {
                addrs(&["198.52.100.2"])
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
                addrs(&["203.0.114.99"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(unix + 5, mono + 5),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.114.99"]),
            )
            .is_none());
        let trig = det
            .poll(
                reading(unix + 10, mono + 10),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.114.99"]),
            )
            .expect("3rd consecutive matching poll fires ExternalAddrChange");
        assert_eq!(trig.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert!(trig.ip_changed);

        // Subsequent polls with the same confirmed IP set do not re-fire.
        assert!(det
            .poll(
                reading(unix + 15, mono + 15),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.114.99"]),
            )
            .is_none());
    }

    #[test]
    fn network_resume_detector_slow_flapping_fires_at_most_once_per_cooldown() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        // 12 polls flapping every 3 polls (period = 3 polls = 15s) across 60s.
        let sequence = [
            "203.0.114.1",
            "203.0.114.1",
            "203.0.114.1",
            "198.52.100.1",
            "198.52.100.1",
            "198.52.100.1",
            "203.0.114.2",
            "203.0.114.2",
            "203.0.114.2",
            "203.0.114.3",
            "203.0.114.3",
            "203.0.114.3",
        ];
        let mut fired_at = Vec::new();
        for (idx, ip) in sequence.iter().enumerate() {
            let t = ((idx as u64) + 1) * 5;
            if let Some(trig) =
                det.poll(reading(1000 + t, t), addrs(&["192.168.1.10"]), addrs(&[ip]))
            {
                assert_eq!(trig.event.reason, NetworkResumeReason::ExternalAddrChange);
                fired_at.push(t);
            }
        }
        assert_eq!(fired_at, vec![15]);

        // Once 60s have elapsed since t=15, the next stable disjoint change fires once.
        for t in [65u64, 70] {
            assert!(det
                .poll(
                    reading(1000 + t, t),
                    addrs(&["192.168.1.10"]),
                    addrs(&["203.0.114.4"]),
                )
                .is_none());
        }
        let next_trig = det
            .poll(
                reading(1075, 75),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.114.4"]),
            )
            .expect("cooldown elapsed at t=75");
        assert_eq!(
            next_trig.event.reason,
            NetworkResumeReason::ExternalAddrChange
        );
    }

    #[test]
    fn network_resume_detector_superset_and_subset_external_ips_do_not_fire() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        let mut t = 5u64;
        // {A} -> {A, X}: superset silently updates confirmed set without firing.
        for _ in 0..5 {
            assert!(det
                .poll(
                    reading(1000 + t, t),
                    addrs(&["192.168.1.10"]),
                    addrs(&["198.52.100.1", "2001:db8::1"]),
                )
                .is_none());
            t += 5;
        }

        // {A, X} -> {A}: subset while A remains confirmed must not fire.
        for _ in 0..5 {
            assert!(det
                .poll(
                    reading(1000 + t, t),
                    addrs(&["192.168.1.10"]),
                    addrs(&["198.52.100.1"]),
                )
                .is_none());
            t += 5;
        }

        // {A, X} -> {X}: subset while X remains confirmed must not fire either.
        for _ in 0..5 {
            assert!(det
                .poll(
                    reading(1000 + t, t),
                    addrs(&["192.168.1.10"]),
                    addrs(&["2001:db8::1"]),
                )
                .is_none());
            t += 5;
        }
    }

    #[test]
    fn network_resume_detector_single_peer_spoofed_rotating_external_ips_never_fires() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        let mut t = 5u64;
        for spoof in [
            "203.0.114.10",
            "203.0.114.11",
            "203.0.114.12",
            "203.0.114.13",
        ] {
            for _ in 0..4 {
                assert!(
                    det.poll(
                        reading(1000 + t, t),
                        addrs(&["192.168.1.10"]),
                        addrs(&["198.52.100.1", spoof]),
                    )
                    .is_none(),
                    "spoofed rotating peer IP {spoof} alongside confirmed IP must never fire"
                );
                t += 5;
            }
        }
    }

    #[test]
    fn network_resume_detector_ignores_non_globally_routable_external_ips() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        let non_routable = [
            "10.0.0.5",
            "172.16.0.5",
            "192.168.1.50",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "::1",
            "::",
            "::ffff:192.168.1.1",
            "::ffff:100.64.1.1",
        ];

        let mut t = 1u64;
        for bad_ip in non_routable {
            let parsed: IpAddr = bad_ip.parse().unwrap();
            for _ in 0..3 {
                assert!(det
                    .note_external_addr(reading(1000 + t, t), SocketAddr::new(parsed, 5483))
                    .is_none());
                t += 1;
            }
        }

        for bad_ip in [
            "10.0.0.5",
            "100.64.0.1",
            "fd00::1",
            "169.254.1.1",
            "0.0.0.0",
        ] {
            for _ in 0..4 {
                assert!(det
                    .poll(
                        reading(1000 + t, t),
                        addrs(&["192.168.1.10"]),
                        addrs(&[bad_ip]),
                    )
                    .is_none());
                t += 5;
            }
        }
        assert_eq!(det.confirmed_external_ips, addrs(&["198.52.100.1"]));
    }

    #[test]
    fn network_resume_detector_disjoint_stable_external_ip_change_fires_once() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        assert!(det
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.114.9"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.114.9"]),
            )
            .is_none());
        let trig = det
            .poll(
                reading(1015, 15),
                addrs(&["192.168.1.10"]),
                addrs(&["203.0.114.9"]),
            )
            .expect("disjoint stable change fires on 3rd poll");
        assert_eq!(trig.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert!(trig.ip_changed);

        for t in [20u64, 25, 30] {
            assert!(det
                .poll(
                    reading(1000 + t, t),
                    addrs(&["192.168.1.10"]),
                    addrs(&["203.0.114.9"]),
                )
                .is_none());
        }
    }

    #[test]
    fn network_resume_detector_ignores_empty_interface_set_and_requires_two_stable_polls() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            BTreeSet::new(),
        );

        // Transient empty interface samples never overwrite last_local_addrs.
        for t in [5u64, 10, 15] {
            assert!(det
                .poll(reading(1000 + t, t), BTreeSet::new(), BTreeSet::new())
                .is_none());
        }
        assert!(det
            .poll(reading(1020, 20), addrs(&["192.168.1.10"]), BTreeSet::new())
            .is_none());

        // Single-poll transient change does not fire.
        assert!(det
            .poll(reading(1025, 25), addrs(&["10.0.0.2"]), BTreeSet::new())
            .is_none());
        assert!(det
            .poll(reading(1030, 30), addrs(&["192.168.1.10"]), BTreeSet::new())
            .is_none());

        // Two consecutive polls with the new interface set fire once.
        assert!(det
            .poll(
                reading(1035, 35),
                addrs(&["192.168.1.10", "10.0.0.2"]),
                BTreeSet::new(),
            )
            .is_none());
        let trig = det
            .poll(
                reading(1040, 40),
                addrs(&["192.168.1.10", "10.0.0.2"]),
                BTreeSet::new(),
            )
            .expect("2nd stable poll fires InterfaceChange");
        assert_eq!(trig.event.reason, NetworkResumeReason::InterfaceChange);
        assert!(trig.ip_changed);
        assert!(det
            .poll(
                reading(1045, 45),
                addrs(&["192.168.1.10", "10.0.0.2"]),
                BTreeSet::new(),
            )
            .is_none());
    }

    #[test]
    fn network_resume_interface_filter_drops_virtual_bridges_and_temporary_ipv6() {
        assert!(is_virtual_or_tunnel_interface("docker0"));
        assert!(is_virtual_or_tunnel_interface("br-1234abcd"));
        assert!(is_virtual_or_tunnel_interface("veth9f8e7d"));
        assert!(is_virtual_or_tunnel_interface("utun4"));
        assert!(is_virtual_or_tunnel_interface("tailscale0"));
        assert!(is_virtual_or_tunnel_interface("wg0"));
        assert!(!is_virtual_or_tunnel_interface("en0"));
        assert!(!is_virtual_or_tunnel_interface("eth0"));

        let base = filter_resume_local_interface_ips([
            ("en0", "192.168.1.10".parse().unwrap(), false),
            ("en0", "2001:db8::1".parse().unwrap(), false),
            ("en0", "2001:db8::beef".parse().unwrap(), true),
            ("en0", "fe80::1".parse().unwrap(), false),
            ("en0", "169.254.10.1".parse().unwrap(), false),
            ("lo0", "127.0.0.1".parse().unwrap(), false),
            ("docker0", "172.17.0.1".parse().unwrap(), false),
            ("br-abc123", "172.18.0.1".parse().unwrap(), false),
            ("veth112233", "172.19.0.2".parse().unwrap(), false),
            ("utun4", "100.64.0.1".parse().unwrap(), false),
            ("tailscale0", "100.100.100.100".parse().unwrap(), false),
            ("wg0", "10.99.0.1".parse().unwrap(), false),
        ]);
        assert_eq!(base, addrs(&["192.168.1.10", "2001:db8::1"]));

        // Container / tunnel churn does not change the filtered interface set.
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            base.clone(),
            BTreeSet::new(),
        );
        for (idx, churn_ip) in ["172.17.0.99", "172.20.0.2", "100.64.1.2"]
            .into_iter()
            .enumerate()
        {
            let filtered = filter_resume_local_interface_ips([
                ("en0", "192.168.1.10".parse().unwrap(), false),
                ("en0", "2001:db8::1".parse().unwrap(), false),
                ("en0", "2001:db8::cafe".parse().unwrap(), true),
                ("docker0", churn_ip.parse().unwrap(), false),
                ("br-deadbeef", "172.21.0.1".parse().unwrap(), false),
                ("vethcafe", "172.21.0.2".parse().unwrap(), false),
                ("utun5", "10.88.0.1".parse().unwrap(), false),
            ]);
            let t = ((idx as u64) + 1) * 5;
            assert!(det
                .poll(reading(1000 + t, t), filtered, BTreeSet::new())
                .is_none());
        }

        // Verify Linux /proc/net/if_inet6 temporary/deprecated/tentative parser.
        let if_inet6 = "\
20010db8000000000000000000000001 02 40 00 80 eth0
20010db8000000000000000000000002 02 40 00 01 eth0
20010db8000000000000000000000003 02 40 00 20 eth0
20010db8000000000000000000000004 02 40 00 40 eth0
";
        let unstable = parse_linux_if_inet6_temporary_addrs(if_inet6);
        assert!(!unstable.contains(&"2001:db8::1".parse::<Ipv6Addr>().unwrap()));
        assert!(unstable.contains(&"2001:db8::2".parse::<Ipv6Addr>().unwrap()));
        assert!(unstable.contains(&"2001:db8::3".parse::<Ipv6Addr>().unwrap()));
        assert!(unstable.contains(&"2001:db8::4".parse::<Ipv6Addr>().unwrap()));
    }

    #[test]
    fn network_resume_detector_cooldown_suppresses_non_sleep_but_allows_sleep_wake() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        // First InterfaceChange fires at t=10.
        assert!(det
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        let first = det
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .expect("first sweep fires at t=10");
        assert_eq!(first.event.reason, NetworkResumeReason::InterfaceChange);

        // Second InterfaceChange inside 60s cooldown is suppressed.
        assert!(det
            .poll(
                reading(1020, 20),
                addrs(&["192.168.1.12"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(1025, 25),
                addrs(&["192.168.1.12"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());

        // ExternalAddrChange inside 60s cooldown is also suppressed.
        for t in [30u64, 35, 40] {
            assert!(det
                .poll(
                    reading(1000 + t, t),
                    addrs(&["192.168.1.12"]),
                    addrs(&["203.0.114.9"]),
                )
                .is_none());
        }

        // SleepWake inside 60s cooldown is NOT suppressed.
        let sleep = det
            .poll(
                reading(1075, 45),
                addrs(&["192.168.1.12"]),
                addrs(&["203.0.114.9"]),
            )
            .expect("sleep_wake is exempt from non-sleep cooldown");
        assert_eq!(
            sleep.event.reason,
            NetworkResumeReason::SleepWake { jump_secs: 30 }
        );

        // Still inside 60s from t=10 at t=55: non-sleep InterfaceChange remains suppressed.
        assert!(det
            .poll(
                reading(1080, 50),
                addrs(&["192.168.1.13"]),
                addrs(&["203.0.114.9"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(1085, 55),
                addrs(&["192.168.1.13"]),
                addrs(&["203.0.114.9"]),
            )
            .is_none());

        // Past 60s cooldown (t=70 >= 10 + 60): InterfaceChange fires again.
        assert!(det
            .poll(
                reading(1095, 65),
                addrs(&["192.168.1.14"]),
                addrs(&["203.0.114.9"]),
            )
            .is_none());
        let after_cooldown = det
            .poll(
                reading(1100, 70),
                addrs(&["192.168.1.14"]),
                addrs(&["203.0.114.9"]),
            )
            .expect("sweep fires again once cooldown elapsed");
        assert_eq!(
            after_cooldown.event.reason,
            NetworkResumeReason::InterfaceChange
        );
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

    #[test]
    fn resume_fix1_cooldown_suppressed_interface_change_fires_after_cooldown() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        assert!(det
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        let first = det
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .expect("initial interface change fires at t=10");
        assert_eq!(first.event.reason, NetworkResumeReason::InterfaceChange);

        let mut fired_at = Vec::new();
        let mut t = 20u64;
        while t <= 200 {
            if let Some(trig) = det.poll(
                reading(1000 + t, t),
                addrs(&["192.168.1.12"]),
                addrs(&["198.52.100.1"]),
            ) {
                assert_eq!(trig.event.reason, NetworkResumeReason::InterfaceChange);
                assert!(trig.ip_changed);
                fired_at.push(t);
            }
            t += 5;
        }
        assert_eq!(
            fired_at,
            vec![70],
            "cooldown-suppressed interface change must fire once cooldown ends at t=70"
        );

        let mut det_flush = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );
        assert!(det_flush
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det_flush
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_some());
        assert!(det_flush
            .poll(
                reading(1020, 20),
                addrs(&["192.168.1.12"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det_flush
            .poll(
                reading(1025, 25),
                addrs(&["192.168.1.12"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert_eq!(
            det_flush.next_pending_delay(Duration::from_secs(25)),
            Some(Duration::from_secs(45))
        );
        assert!(det_flush.flush_pending(reading(1069, 69)).is_none());
        let flushed = det_flush
            .flush_pending(reading(1070, 70))
            .expect("cooldown-deferred interface change flushes at t=70");
        assert_eq!(flushed.event.reason, NetworkResumeReason::InterfaceChange);
        assert!(flushed.ip_changed);

        let mut det_revert = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );
        assert!(det_revert
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det_revert
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_some());
        assert!(det_revert
            .poll(
                reading(1020, 20),
                addrs(&["192.168.1.12"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det_revert
            .poll(
                reading(1025, 25),
                addrs(&["192.168.1.12"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det_revert
            .poll(
                reading(1030, 30),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert_eq!(det_revert.next_pending_delay(Duration::from_secs(30)), None);
        assert!(det_revert.flush_pending(reading(1070, 70)).is_none());
    }

    #[test]
    fn resume_fix2_note_external_addr_replaces_and_cooldown_does_not_swallow_polls() {
        let mut det = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );

        assert!(det
            .note_external_addr(reading(1001, 1), sa("203.0.114.9", 5483))
            .is_none());
        assert!(det
            .note_external_addr(reading(1002, 2), sa("203.0.114.9", 5483))
            .is_none());
        let first = det
            .note_external_addr(reading(1003, 3), sa("203.0.114.9", 5483))
            .expect("3rd observation of B replaces A and fires");
        assert_eq!(first.event.reason, NetworkResumeReason::ExternalAddrChange);
        assert_eq!(det.confirmed_external_ips, addrs(&["203.0.114.9"]));

        assert!(det
            .poll(
                reading(1065, 65),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det
            .poll(
                reading(1070, 70),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        let back_to_a = det
            .poll(
                reading(1075, 75),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1"]),
            )
            .expect("moving back to A must fire after baseline replacement");
        assert_eq!(
            back_to_a.event.reason,
            NetworkResumeReason::ExternalAddrChange
        );
        assert!(back_to_a.ip_changed);

        let mut det_cd = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1"]),
        );
        assert!(det_cd
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_none());
        assert!(det_cd
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.11"]),
                addrs(&["198.52.100.1"]),
            )
            .is_some());

        for t in [15u64, 16, 17] {
            assert!(det_cd
                .note_external_addr(reading(1000 + t, t), sa("203.0.114.9", 5483))
                .is_none());
        }
        assert_eq!(
            det_cd.confirmed_external_ips,
            addrs(&["198.52.100.1"]),
            "cooldown-suppressed event must not advance confirmed_external_ips"
        );

        let after_cd = det_cd
            .poll(
                reading(1070, 70),
                addrs(&["192.168.1.11"]),
                addrs(&["203.0.114.9"]),
            )
            .expect("later poll past cooldown must fire deferred external IP change");
        assert_eq!(
            after_cd.event.reason,
            NetworkResumeReason::ExternalAddrChange
        );
        assert!(after_cd.ip_changed);
        assert_eq!(det_cd.confirmed_external_ips, addrs(&["203.0.114.9"]));
    }

    #[test]
    fn resume_fix3_partial_external_ip_change_fires_while_preserving_storm_guards() {
        let mut dual = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1", "2001:db8::1"]),
        );

        assert!(dual
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "2001:db8::2"]),
            )
            .is_none());
        assert!(dual
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "2001:db8::2"]),
            )
            .is_none());
        let trig_dual = dual
            .poll(
                reading(1015, 15),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "2001:db8::2"]),
            )
            .expect("partial dual-stack external IP replacement fires on 3rd poll");
        assert_eq!(
            trig_dual.event.reason,
            NetworkResumeReason::ExternalAddrChange
        );
        assert!(trig_dual.ip_changed);
        assert!(dual
            .poll(
                reading(1020, 20),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "2001:db8::2"]),
            )
            .is_none());

        let mut same_family = NetworkResumeDetector::new(
            NetworkResumeConfig::default(),
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1", "203.0.114.1"]),
        );
        assert!(same_family
            .poll(
                reading(1005, 5),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "203.0.114.2"]),
            )
            .is_none());
        assert!(same_family
            .poll(
                reading(1010, 10),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "203.0.114.2"]),
            )
            .is_none());
        let trig_same = same_family
            .poll(
                reading(1015, 15),
                addrs(&["192.168.1.10"]),
                addrs(&["198.52.100.1", "203.0.114.2"]),
            )
            .expect("partial same-family external IP replacement fires on 3rd poll");
        assert_eq!(
            trig_same.event.reason,
            NetworkResumeReason::ExternalAddrChange
        );

        let mut flapping = NetworkResumeDetector::new(
            NetworkResumeConfig {
                resume_sweep_cooldown_secs: 0,
                ..NetworkResumeConfig::default()
            },
            reading(1000, 0),
            addrs(&["192.168.1.10"]),
            addrs(&["198.52.100.1", "203.0.114.1"]),
        );
        for step in 0..12u64 {
            let ext = if step % 2 == 0 {
                addrs(&["198.52.100.1", "203.0.114.2"])
            } else {
                addrs(&["198.52.100.1", "203.0.114.3"])
            };
            let t = (step + 1) * 5;
            assert!(
                flapping
                    .poll(reading(1000 + t, t), addrs(&["192.168.1.10"]), ext)
                    .is_none(),
                "alternating partial external IP poll {step} must not fire"
            );
        }
    }
}
