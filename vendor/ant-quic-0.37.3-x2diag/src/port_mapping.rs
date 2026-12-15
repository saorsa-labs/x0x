//! Best-effort router port mapping.
//!
//! IPv4 cascades PCP (RFC 6887) → NAT-PMP (RFC 6886) → UPnP IGD; IPv6 asks
//! the default router for a PCP `MAP` firewall pinhole.

mod gateway;
mod natpmp;
mod pcp;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use igd_next::aio::Gateway as IgdGatewayHandle;
use igd_next::aio::tokio::{Tokio as IgdTokio, search_gateway};
use igd_next::{PortMappingProtocol, SearchOptions};
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use self::gateway::{DefaultGateways, determine_global_ipv6, discover_default_gateways};
use self::natpmp::{
    NatPmpMapResult, decode_natpmp_map_response, decode_natpmp_public_addr_response,
    encode_natpmp_map_request, encode_natpmp_public_addr_request,
};
use self::pcp::{
    PCP_MAX_MESSAGE_LEN, PCP_SERVER_PORT, PcpMapResult, decode_pcp_map_response,
    encode_pcp_map_request,
};
use crate::unified_config::PortMappingConfig;

const DISCOVERY_RETRY_DELAY_INITIAL: Duration = Duration::from_secs(2);
/// Reviewer P2 #1: cap the exponential backoff at 5 minutes so we still
/// retry occasionally on a long-running daemon (e.g. user moves to a
/// network that does have IGD) without continuously hammering the network
/// when no gateway is present.
const DISCOVERY_RETRY_DELAY_MAX: Duration = Duration::from_secs(300);
/// After this many consecutive no-gateway failures, cap the retry interval
/// at `DISCOVERY_RETRY_DELAY_MAX` rather than continuing to double.
const DISCOVERY_RETRY_BACKOFF_DOUBLINGS: u32 = 7; // 2 → 4 → 8 → 16 → 32 → 64 → 128 → 256 → cap
const ZERO_LEASE_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const PORT_MAPPING_DESCRIPTION: &str = "ant-quic";
/// PCP/NAT-PMP treat a zero lifetime as delete, so the UPnP "permanent"
/// setting needs a concrete lease for them.
const PROTOCOL_DEFAULT_LIFETIME_SECS: u32 = 7200;

/// Reviewer P1 #2: filter UPnP-reported external addresses to those that
/// can plausibly serve as a globally-routable relay/candidate address.
/// Rejects:
/// - IPv4 private ranges (RFC 1918): 10/8, 172.16/12, 192.168/16
/// - IPv4 CGNAT (RFC 6598): 100.64.0.0/10 — common on cellular and
///   double-NAT residential setups; not globally routable
/// - IPv4 loopback (127/8), link-local (169.254/16), broadcast,
///   multicast (224/4), and reserved (240/4)
/// - IPv4 documentation/test ranges
/// - IPv6 anything non-global (loopback, link-local, ULA, multicast,
///   unspecified, IPv4-mapped)
///
/// On a CGNAT/double-NAT network the gateway's `get_external_ip()` returns
/// the inner-NAT's WAN address (e.g. 100.64.x.x or 192.168.x.x), not the
/// real internet address. Publishing such an address weakens MASQUE
/// fallback because peers will try to dial an address that doesn't route
/// from the public internet.
pub(crate) fn is_globally_routable_advertise_address(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => {
            // RFC 1918 private ranges
            if v4.is_private() {
                return false;
            }
            // RFC 6598 CGNAT — 100.64.0.0/10. `Ipv4Addr::is_shared` is
            // unstable on stable Rust as of 1.95, so test the range manually.
            let octets = v4.octets();
            if octets[0] == 100 && (octets[1] & 0xC0) == 0x40 {
                return false;
            }
            // Loopback / link-local / broadcast / multicast / unspecified /
            // documentation. `is_documentation` is unstable; covers 192.0.2/24,
            // 198.51.100/24, 203.0.113/24 — test manually.
            if v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
            {
                return false;
            }
            let is_documentation = matches!(
                (octets[0], octets[1], octets[2]),
                (192, 0, 2) | (198, 51, 100) | (203, 0, 113)
            );
            if is_documentation {
                return false;
            }
            // 240.0.0.0/4 reserved for future use
            if octets[0] >= 240 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            // UPnP IGD is IPv4-only, but the trait surface allows v6.
            // Be conservative: only accept truly-global v6.
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            // ULA fc00::/7
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 {
                return false;
            }
            // Link-local fe80::/10
            if (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            // IPv4-mapped ::ffff:0:0/96 — reject; would be smuggling a v4
            // address through a v6 surface, route via v4 checks instead.
            if matches!(v6.segments(), [0, 0, 0, 0, 0, 0xffff, _, _]) {
                return false;
            }
            true
        }
    }
}

/// Router protocol holding a port mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortMappingProtocolKind {
    /// Port Control Protocol (RFC 6887).
    Pcp,
    /// NAT Port Mapping Protocol (RFC 6886).
    NatPmp,
    /// UPnP Internet Gateway Device.
    UpnpIgd,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PortMappingSnapshot {
    /// An IPv4 mapping is live. A pinhole alone does not set this: it says
    /// nothing about IPv4 NAT behaviour.
    pub active: bool,
    pub external_addr: Option<SocketAddr>,
    /// Global IPv6 address opened by a PCP firewall pinhole.
    pub ipv6_pinhole_addr: Option<SocketAddr>,
    /// Protocol of the IPv4 mapping, else `Pcp` when only a pinhole is live.
    pub protocol: Option<PortMappingProtocolKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PortMappingEvent {
    Established {
        snapshot: PortMappingSnapshot,
    },
    Renewed {
        snapshot: PortMappingSnapshot,
    },
    Failed {
        error: String,
    },
    Removed {
        external_addr: Option<SocketAddr>,
    },
    /// IPv6 pinhole state changed; the IPv4 fields are unchanged.
    PinholeChanged {
        snapshot: PortMappingSnapshot,
    },
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PortMappingError {
    #[error("gateway discovery failed: {0}")]
    Discovery(String),
    #[error("gateway external IP lookup failed: {0}")]
    ExternalIp(String),
    #[error("router port-mapping request failed: {0}")]
    AddPort(String),
    #[error("router random-port-mapping request failed: {0}")]
    AddAnyPort(String),
    #[error("router mapping cleanup failed: {0}")]
    RemovePort(String),
    #[error("gateway address {0} is not IPv4")]
    UnsupportedGatewayAddress(SocketAddr),
    #[error("failed to determine LAN IPv4 via gateway {gateway}: {reason}")]
    DetermineLanIpv4 { gateway: SocketAddr, reason: String },
    #[error("malformed gateway response: {0}")]
    Malformed(String),
    #[error("gateway does not support this protocol version")]
    UnsupportedVersion,
    #[error("PCP response nonce mismatch")]
    NonceMismatch,
    #[error("PCP result code {0}")]
    PcpResult(u8),
    #[error("NAT-PMP result code {0}")]
    NatPmpResult(u16),
    #[error("no response from gateway {0}")]
    Timeout(SocketAddr),
    #[error("gateway {server} I/O error: {reason}")]
    Io { server: SocketAddr, reason: String },
    #[error("gateway assigned non-global external address {0}")]
    NonGlobalExternal(SocketAddr),
    #[error("gateway assigned external port {assigned} instead of {requested}")]
    PortChanged { requested: u16, assigned: u16 },
    #[error("{0}")]
    Cascade(String),
}

struct ActivePortMapping {
    gateway: Box<dyn GatewayControl>,
    local_addr: SocketAddr,
    external_addr: SocketAddr,
}

// `async_trait` marks the boxed futures `#[must_use]`; clippy 1.99 reports that
// as `double_must_use` on every method.
#[allow(clippy::double_must_use)]
#[async_trait]
trait GatewayControl: Send + Sync {
    fn gateway_addr(&self) -> SocketAddr;

    async fn get_external_ip(&self) -> Result<IpAddr, PortMappingError>;

    async fn add_port(
        &self,
        external_port: u16,
        local_addr: SocketAddr,
        lease_duration_secs: u32,
        description: &str,
    ) -> Result<(), PortMappingError>;

    async fn add_any_port(
        &self,
        local_addr: SocketAddr,
        lease_duration_secs: u32,
        description: &str,
    ) -> Result<u16, PortMappingError>;

    async fn remove_port(&self, external_port: u16) -> Result<(), PortMappingError>;
}

// `async_trait` marks the boxed futures `#[must_use]`; clippy 1.99 reports that
// as `double_must_use` on every method.
#[allow(clippy::double_must_use)]
#[async_trait]
trait GatewayDiscoverer: Send + Sync {
    async fn discover(&self) -> Result<Box<dyn GatewayControl>, PortMappingError>;
}

#[derive(Debug, Default)]
struct IgdGatewayDiscoverer;

#[derive(Clone)]
struct IgdGatewayClient {
    gateway: IgdGatewayHandle<IgdTokio>,
}

#[async_trait]
impl GatewayDiscoverer for IgdGatewayDiscoverer {
    async fn discover(&self) -> Result<Box<dyn GatewayControl>, PortMappingError> {
        let gateway = search_gateway(SearchOptions {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            timeout: Some(Duration::from_secs(3)),
            single_search_timeout: Some(Duration::from_secs(1)),
            ..SearchOptions::default()
        })
        .await
        .map_err(|error| PortMappingError::Discovery(error.to_string()))?;

        Ok(Box::new(IgdGatewayClient { gateway }))
    }
}

#[async_trait]
impl GatewayControl for IgdGatewayClient {
    fn gateway_addr(&self) -> SocketAddr {
        self.gateway.addr
    }

    async fn get_external_ip(&self) -> Result<IpAddr, PortMappingError> {
        self.gateway
            .get_external_ip()
            .await
            .map_err(|error| PortMappingError::ExternalIp(error.to_string()))
    }

    async fn add_port(
        &self,
        external_port: u16,
        local_addr: SocketAddr,
        lease_duration_secs: u32,
        description: &str,
    ) -> Result<(), PortMappingError> {
        self.gateway
            .add_port(
                PortMappingProtocol::UDP,
                external_port,
                local_addr,
                lease_duration_secs,
                description,
            )
            .await
            .map_err(|error| PortMappingError::AddPort(error.to_string()))
    }

    async fn add_any_port(
        &self,
        local_addr: SocketAddr,
        lease_duration_secs: u32,
        description: &str,
    ) -> Result<u16, PortMappingError> {
        self.gateway
            .add_any_port(
                PortMappingProtocol::UDP,
                local_addr,
                lease_duration_secs,
                description,
            )
            .await
            .map_err(|error| PortMappingError::AddAnyPort(error.to_string()))
    }

    async fn remove_port(&self, external_port: u16) -> Result<(), PortMappingError> {
        self.gateway
            .remove_port(PortMappingProtocol::UDP, external_port)
            .await
            .map_err(|error| PortMappingError::RemovePort(error.to_string()))
    }
}

/// Which mappings the endpoint's sockets can actually use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PortMappingScope {
    pub ipv4: bool,
    pub ipv6_pinhole: bool,
}

/// Request retransmission schedule (RFC 6886 §3.1 style doubling), kept
/// short because the cascade has further fallbacks.
#[derive(Debug, Clone, Copy)]
struct ProbeTimeouts {
    initial: Duration,
    attempts: u32,
}

impl Default for ProbeTimeouts {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(250),
            attempts: 3,
        }
    }
}

/// What to try for IPv4. `gateway` is the PCP/NAT-PMP server address;
/// UPnP IGD runs its own SSDP discovery.
struct Ipv4Plan<D> {
    gateway: Option<SocketAddr>,
    upnp: D,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ipv6PinholeTarget {
    server: SocketAddr,
    client_ip: Ipv6Addr,
}

struct MappingPlan<D> {
    ipv4: Option<Ipv4Plan<D>>,
    ipv6_pinhole: Option<Ipv6PinholeTarget>,
    timeouts: ProbeTimeouts,
}

/// Rebuilds the gateway / client-address plan, e.g. after an IPv6 prefix
/// rotation or a gateway change.
type PlanBuilder<D> =
    Box<dyn FnMut() -> futures_util::future::BoxFuture<'static, MappingPlan<D>> + Send>;

/// Consecutive establish or renewal failures on one family after which the
/// plan is rebuilt.
const PLAN_REBUILD_AFTER_FAILURES: u32 = 3;

/// Spawn the mapping task. It releases its leases before finishing once
/// `shutdown` is cancelled, so callers may await the handle for cleanup.
pub(crate) fn spawn_best_effort_port_mapping<F>(
    config: PortMappingConfig,
    internal_port: u16,
    scope: PortMappingScope,
    shutdown: CancellationToken,
    wake: Arc<tokio::sync::Notify>,
    on_update: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(PortMappingEvent) + Send + 'static,
{
    tokio::spawn(async move {
        let plan = tokio::select! {
            _ = shutdown.cancelled() => return,
            plan = build_live_plan(scope) => plan,
        };
        let rebuild: PlanBuilder<IgdGatewayDiscoverer> =
            Box::new(move || Box::pin(build_live_plan(scope)));
        run_mapping_plan(
            plan,
            Some(rebuild),
            config,
            internal_port,
            shutdown,
            Some(wake),
            on_update,
        )
        .await;
    })
}

async fn build_live_plan(scope: PortMappingScope) -> MappingPlan<IgdGatewayDiscoverer> {
    // Unit tests must never send PCP/NAT-PMP to a real router.
    let gateways = if cfg!(test) {
        DefaultGateways::default()
    } else {
        discover_default_gateways().await
    };
    debug!(?gateways, "Default gateways for PCP/NAT-PMP");

    let ipv4 = scope.ipv4.then(|| Ipv4Plan {
        gateway: gateways
            .ipv4
            .map(|gateway| SocketAddr::new(IpAddr::V4(gateway), PCP_SERVER_PORT)),
        upnp: IgdGatewayDiscoverer,
    });
    let ipv6_pinhole = match (scope.ipv6_pinhole, gateways.ipv6) {
        (true, Some(router)) => determine_global_ipv6()
            .await
            .map(|client_ip| Ipv6PinholeTarget {
                server: SocketAddr::V6(SocketAddrV6::new(
                    *router.ip(),
                    PCP_SERVER_PORT,
                    0,
                    router.scope_id(),
                )),
                client_ip,
            }),
        _ => None,
    };

    MappingPlan {
        ipv4,
        ipv6_pinhole,
        timeouts: ProbeTimeouts::default(),
    }
}

/// Reviewer P2 #1: exponential backoff with jitter for UPnP discovery
/// retries. Returns the delay before the next discovery attempt given a
/// count of consecutive failures so far. Doubles from
/// `DISCOVERY_RETRY_DELAY_INITIAL` (2 s) up to `DISCOVERY_RETRY_DELAY_MAX`
/// (5 min), with ±25% jitter to avoid synchronised retries across many
/// daemons on the same LAN.
fn discovery_retry_delay(consecutive_failures: u32) -> Duration {
    let base = DISCOVERY_RETRY_DELAY_INITIAL.as_secs();
    let exponent = consecutive_failures.min(DISCOVERY_RETRY_BACKOFF_DOUBLINGS);
    let doubled = base.saturating_mul(1u64 << exponent);
    let capped = doubled.min(DISCOVERY_RETRY_DELAY_MAX.as_secs());
    // ±25% jitter. We use a coarse pseudo-random source seeded from the
    // failure count + system time low bits — adequate for desync, no need
    // for crypto quality.
    let jitter_range = capped.max(1) / 4;
    let seed_bits = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        .wrapping_add(consecutive_failures);
    let jitter = (seed_bits as u64 % (2 * jitter_range + 1)) as i64 - jitter_range as i64;
    let delay_secs = (capped as i64 + jitter).max(1) as u64;
    Duration::from_secs(delay_secs)
}

/// UPnP-only lifecycle, as used before PCP/NAT-PMP existed.
#[cfg(test)]
async fn run_port_mapping_lifecycle<D, F>(
    discoverer: D,
    config: PortMappingConfig,
    internal_port: u16,
    shutdown: CancellationToken,
    on_update: F,
) where
    D: GatewayDiscoverer,
    F: FnMut(PortMappingEvent) + Send,
{
    let plan = MappingPlan {
        ipv4: Some(Ipv4Plan {
            gateway: None,
            upnp: discoverer,
        }),
        ipv6_pinhole: None,
        timeouts: ProbeTimeouts::default(),
    };
    run_mapping_plan(plan, None, config, internal_port, shutdown, None, on_update).await;
}

async fn run_mapping_plan<D, F>(
    plan: MappingPlan<D>,
    rebuild: Option<PlanBuilder<D>>,
    config: PortMappingConfig,
    internal_port: u16,
    shutdown: CancellationToken,
    wake: Option<Arc<tokio::sync::Notify>>,
    on_update: F,
) where
    D: GatewayDiscoverer,
    F: FnMut(PortMappingEvent) + Send,
{
    let now = Instant::now();
    let mut lifecycle = MappingLifecycle {
        ipv4_due: plan.ipv4.as_ref().map(|_| now),
        pinhole_due: plan.ipv6_pinhole.map(|_| now),
        plan,
        rebuild,
        config,
        internal_port,
        on_update,
        ipv4: None,
        pinhole: None,
        ipv4_failures: 0,
        pinhole_failures: 0,
        last_failure: None,
    };

    loop {
        if shutdown.is_cancelled() {
            break;
        }
        let now = Instant::now();
        if lifecycle.ipv4_due.is_some_and(|due| due <= now) {
            let delay = lifecycle.step_ipv4().await;
            lifecycle.ipv4_due = Some(Instant::now() + delay);
            if rebuild_due(lifecycle.ipv4_failures) {
                lifecycle.rebuild_plan(&shutdown).await;
            }
            continue;
        }
        if lifecycle.pinhole_due.is_some_and(|due| due <= now) {
            let delay = lifecycle.step_pinhole().await;
            lifecycle.pinhole_due = Some(Instant::now() + delay);
            if rebuild_due(lifecycle.pinhole_failures) {
                lifecycle.rebuild_plan(&shutdown).await;
            }
            continue;
        }
        let next = [lifecycle.ipv4_due, lifecycle.pinhole_due]
            .into_iter()
            .flatten()
            .min();
        let woken = tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = sleep_until_opt(next) => false,
            _ = notified_opt(wake.as_deref()) => true,
        };
        if woken {
            lifecycle.refresh_now(&shutdown).await;
        }
    }

    lifecycle.release_all().await;
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn notified_opt(wake: Option<&tokio::sync::Notify>) {
    match wake {
        Some(wake) => wake.notified().await,
        None => std::future::pending().await,
    }
}

/// Bound on releasing a lease held on a previous gateway after a network
/// change; that router may already be unreachable.
const LEASE_RELEASE_ON_CHANGE_BUDGET: Duration = Duration::from_secs(1);

/// True once per `PLAN_REBUILD_AFTER_FAILURES` consecutive failures.
fn rebuild_due(consecutive_failures: u32) -> bool {
    consecutive_failures > 0 && consecutive_failures % PLAN_REBUILD_AFTER_FAILURES == 0
}

/// One IPv4 mapping, whichever protocol won the cascade.
enum Ipv4Lease {
    Pcp(PcpLease),
    NatPmp(NatPmpLease),
    Upnp(ActivePortMapping),
}

impl Ipv4Lease {
    fn protocol(&self) -> PortMappingProtocolKind {
        match self {
            Self::Pcp(_) => PortMappingProtocolKind::Pcp,
            Self::NatPmp(_) => PortMappingProtocolKind::NatPmp,
            Self::Upnp(_) => PortMappingProtocolKind::UpnpIgd,
        }
    }

    fn external_addr(&self) -> SocketAddr {
        match self {
            Self::Pcp(lease) => lease.external_addr,
            Self::NatPmp(lease) => lease.external_addr,
            Self::Upnp(mapping) => mapping.external_addr,
        }
    }

    /// PCP/NAT-PMP renew at half the lifetime the gateway granted, which
    /// may be shorter than requested.
    fn renewal_delay(&self, config: PortMappingConfig) -> Duration {
        match self {
            Self::Pcp(lease) => renewal_interval(lease.lifetime_secs),
            Self::NatPmp(lease) => renewal_interval(lease.lifetime_secs),
            Self::Upnp(_) => renewal_interval(config.lease_duration_secs),
        }
    }

    async fn renew(
        &mut self,
        config: PortMappingConfig,
        timeouts: ProbeTimeouts,
    ) -> Result<bool, PortMappingError> {
        match self {
            Self::Pcp(lease) => lease.renew(config, timeouts).await,
            Self::NatPmp(lease) => lease.renew(requested_lifetime(config), timeouts).await,
            Self::Upnp(mapping) => renew_mapping(mapping, config).await,
        }
    }

    async fn release(&self, timeouts: ProbeTimeouts) -> Result<(), PortMappingError> {
        match self {
            Self::Pcp(lease) => lease.release(timeouts).await,
            Self::NatPmp(lease) => lease.release(timeouts).await,
            Self::Upnp(mapping) => cleanup_mapping(mapping).await,
        }
    }
}

struct MappingLifecycle<D, F> {
    plan: MappingPlan<D>,
    rebuild: Option<PlanBuilder<D>>,
    config: PortMappingConfig,
    internal_port: u16,
    on_update: F,
    ipv4: Option<Ipv4Lease>,
    pinhole: Option<PcpLease>,
    ipv4_due: Option<Instant>,
    pinhole_due: Option<Instant>,
    // Reviewer P2 #1: consecutive establish/renewal failures drive
    // exponential backoff and plan rebuilds; a success resets them.
    ipv4_failures: u32,
    pinhole_failures: u32,
    last_failure: Option<String>,
}

impl<D, F> MappingLifecycle<D, F>
where
    D: GatewayDiscoverer,
    F: FnMut(PortMappingEvent) + Send,
{
    fn snapshot(&self) -> PortMappingSnapshot {
        PortMappingSnapshot {
            active: self.ipv4.is_some(),
            external_addr: self.ipv4.as_ref().map(Ipv4Lease::external_addr),
            ipv6_pinhole_addr: self.pinhole.as_ref().map(|lease| lease.external_addr),
            protocol: self
                .ipv4
                .as_ref()
                .map(Ipv4Lease::protocol)
                .or_else(|| self.pinhole.as_ref().map(|_| PortMappingProtocolKind::Pcp)),
        }
    }

    /// Establishes or renews the IPv4 mapping; returns the delay until the
    /// next step.
    async fn step_ipv4(&mut self) -> Duration {
        let Some(ipv4_plan) = self.plan.ipv4.as_ref() else {
            return DISCOVERY_RETRY_DELAY_MAX;
        };
        let timeouts = self.plan.timeouts;

        let Some(lease) = self.ipv4.as_mut() else {
            return match establish_ipv4(ipv4_plan, self.config, self.internal_port, timeouts).await
            {
                Ok(lease) => {
                    self.last_failure = None;
                    self.ipv4_failures = 0;
                    info!(
                        protocol = ?lease.protocol(),
                        external_addr = %lease.external_addr(),
                        "Best-effort router port mapping is active"
                    );
                    let delay = lease.renewal_delay(self.config);
                    self.ipv4 = Some(lease);
                    let snapshot = self.snapshot();
                    (self.on_update)(PortMappingEvent::Established { snapshot });
                    delay
                }
                Err(error) => {
                    let error_message = error.to_string();
                    if self.last_failure.as_deref() != Some(error_message.as_str()) {
                        (self.on_update)(PortMappingEvent::Failed {
                            error: error_message.clone(),
                        });
                        self.last_failure = Some(error_message);
                    }
                    debug!(error = %error, "Best-effort router port mapping unavailable");
                    let delay = discovery_retry_delay(self.ipv4_failures);
                    self.ipv4_failures = self.ipv4_failures.saturating_add(1);
                    delay
                }
            };
        };

        match lease.renew(self.config, timeouts).await {
            Ok(changed) => {
                self.last_failure = None;
                if changed {
                    info!(
                        external_addr = %lease.external_addr(),
                        "Best-effort router port mapping external address refreshed"
                    );
                }
                let delay = lease.renewal_delay(self.config);
                let snapshot = self.snapshot();
                (self.on_update)(PortMappingEvent::Renewed { snapshot });
                delay
            }
            Err(error) => {
                (self.on_update)(PortMappingEvent::Failed {
                    error: error.to_string(),
                });
                warn!(
                    error = %error,
                    external_addr = %lease.external_addr(),
                    "Router port-mapping renewal failed; dropping mapping state and retrying"
                );
                self.ipv4_failures = self.ipv4_failures.saturating_add(1);
                if let Some(failed) = self.ipv4.take() {
                    let _ = failed.release(timeouts).await;
                    (self.on_update)(PortMappingEvent::Removed {
                        external_addr: Some(failed.external_addr()),
                    });
                }
                Duration::ZERO
            }
        }
    }

    /// Establishes or renews the IPv6 pinhole. Failures stay at debug: the
    /// pinhole is an optimisation and most routers lack PCP.
    async fn step_pinhole(&mut self) -> Duration {
        let Some(target) = self.plan.ipv6_pinhole else {
            return DISCOVERY_RETRY_DELAY_MAX;
        };
        let timeouts = self.plan.timeouts;

        let Some(lease) = self.pinhole.as_mut() else {
            return match establish_pcp(
                target.server,
                Some(IpAddr::V6(target.client_ip)),
                self.internal_port,
                SocketAddr::new(IpAddr::V6(target.client_ip), self.internal_port),
                self.config,
                timeouts,
            )
            .await
            {
                Ok(lease) => {
                    self.pinhole_failures = 0;
                    info!(pinhole = %lease.external_addr, "PCP IPv6 firewall pinhole is open");
                    let delay = renewal_interval(lease.lifetime_secs);
                    self.pinhole = Some(lease);
                    let snapshot = self.snapshot();
                    (self.on_update)(PortMappingEvent::PinholeChanged { snapshot });
                    delay
                }
                Err(error) => {
                    debug!(error = %error, server = %target.server, "PCP IPv6 pinhole unavailable");
                    let delay = discovery_retry_delay(self.pinhole_failures);
                    self.pinhole_failures = self.pinhole_failures.saturating_add(1);
                    delay
                }
            };
        };

        match lease.renew(self.config, timeouts).await {
            Ok(changed) => {
                let delay = renewal_interval(lease.lifetime_secs);
                if changed {
                    let snapshot = self.snapshot();
                    (self.on_update)(PortMappingEvent::PinholeChanged { snapshot });
                }
                delay
            }
            Err(error) => {
                debug!(error = %error, "PCP IPv6 pinhole renewal failed; re-requesting");
                self.pinhole_failures = self.pinhole_failures.saturating_add(1);
                if let Some(failed) = self.pinhole.take() {
                    let _ = failed.release(timeouts).await;
                }
                let snapshot = self.snapshot();
                (self.on_update)(PortMappingEvent::PinholeChanged { snapshot });
                Duration::ZERO
            }
        }
    }

    /// Re-derive gateways and the pinhole client address. A family whose
    /// target changed and holds no lease retries at once with a fresh
    /// backoff.
    async fn rebuild_plan(&mut self, shutdown: &CancellationToken) {
        let Some(rebuild) = self.rebuild.as_mut() else {
            return;
        };
        let plan = tokio::select! {
            _ = shutdown.cancelled() => return,
            plan = rebuild() => plan,
        };
        let gateway = |plan: &MappingPlan<D>| plan.ipv4.as_ref().map(|ipv4| ipv4.gateway);
        let ipv4_changed = gateway(&plan) != gateway(&self.plan);
        let pinhole_changed = plan.ipv6_pinhole != self.plan.ipv6_pinhole;
        debug!(
            ipv4_changed,
            pinhole_changed,
            pinhole = ?plan.ipv6_pinhole,
            "Rebuilt port-mapping plan after repeated failures"
        );
        self.plan = plan;
        let now = Instant::now();
        if self.ipv4.is_none() {
            if ipv4_changed {
                self.ipv4_failures = 0;
            }
            let keep = self.ipv4_due.filter(|_| !ipv4_changed);
            self.ipv4_due = self.plan.ipv4.as_ref().map(|_| keep.unwrap_or(now));
        }
        if self.pinhole.is_none() {
            if pinhole_changed {
                self.pinhole_failures = 0;
            }
            let keep = self.pinhole_due.filter(|_| !pinhole_changed);
            self.pinhole_due = self.plan.ipv6_pinhole.map(|_| keep.unwrap_or(now));
        }
    }

    /// Network change: rediscover the gateway and make both families due
    /// now, so a held lease is renewed and a missing one is retried. A lease
    /// held on a gateway that is no longer in the plan is released first
    /// (best effort, bounded), so the old router does not keep it.
    async fn refresh_now(&mut self, shutdown: &CancellationToken) {
        let gateway = |plan: &MappingPlan<D>| plan.ipv4.as_ref().map(|ipv4| ipv4.gateway);
        let old_gateway = gateway(&self.plan);
        let old_pinhole = self.plan.ipv6_pinhole;
        self.rebuild_plan(shutdown).await;
        if gateway(&self.plan) != old_gateway {
            self.release_ipv4(shutdown, "gateway changed").await;
        }
        if self.plan.ipv6_pinhole != old_pinhole {
            self.release_pinhole(shutdown, "pinhole gateway changed")
                .await;
        }
        let now = Instant::now();
        self.ipv4_failures = 0;
        self.pinhole_failures = 0;
        self.ipv4_due = self.plan.ipv4.as_ref().map(|_| now);
        self.pinhole_due = self.plan.ipv6_pinhole.map(|_| now);
    }

    /// Release the IPv4 lease within [`LEASE_RELEASE_ON_CHANGE_BUDGET`].
    async fn release_ipv4(&mut self, shutdown: &CancellationToken, reason: &'static str) {
        let Some(lease) = self.ipv4.take() else {
            return;
        };
        let timeouts = self.plan.timeouts;
        let released = tokio::select! {
            _ = shutdown.cancelled() => None,
            result = tokio::time::timeout(LEASE_RELEASE_ON_CHANGE_BUDGET, lease.release(timeouts)) => Some(result),
        };
        if !matches!(released, Some(Ok(Ok(())))) {
            debug!(
                reason,
                external_addr = %lease.external_addr(),
                "Best-effort release of the previous router lease did not complete"
            );
        }
        (self.on_update)(PortMappingEvent::Removed {
            external_addr: Some(lease.external_addr()),
        });
    }

    /// Release the IPv6 pinhole within [`LEASE_RELEASE_ON_CHANGE_BUDGET`].
    async fn release_pinhole(&mut self, shutdown: &CancellationToken, reason: &'static str) {
        let Some(lease) = self.pinhole.take() else {
            return;
        };
        let timeouts = self.plan.timeouts;
        let released = tokio::select! {
            _ = shutdown.cancelled() => None,
            result = tokio::time::timeout(LEASE_RELEASE_ON_CHANGE_BUDGET, lease.release(timeouts)) => Some(result),
        };
        if !matches!(released, Some(Ok(Ok(())))) {
            debug!(
                reason,
                "Best-effort release of the previous IPv6 pinhole did not complete"
            );
        }
        let snapshot = self.snapshot();
        (self.on_update)(PortMappingEvent::PinholeChanged { snapshot });
    }

    /// Graceful shutdown: lifetime-0 deletes for PCP/NAT-PMP,
    /// `DeletePortMapping` for UPnP.
    async fn release_all(&mut self) {
        let timeouts = self.plan.timeouts;
        if let Some(lease) = self.ipv4.take() {
            if let Err(error) = lease.release(timeouts).await {
                debug!(
                    error = %error,
                    external_addr = %lease.external_addr(),
                    "Best-effort router port-mapping cleanup failed during shutdown"
                );
            }
            (self.on_update)(PortMappingEvent::Removed {
                external_addr: Some(lease.external_addr()),
            });
        }
        if let Some(lease) = self.pinhole.take() {
            if let Err(error) = lease.release(timeouts).await {
                debug!(error = %error, "PCP IPv6 pinhole cleanup failed during shutdown");
            }
            let snapshot = self.snapshot();
            (self.on_update)(PortMappingEvent::PinholeChanged { snapshot });
        }
    }
}

fn requested_lifetime(config: PortMappingConfig) -> u32 {
    if config.lease_duration_secs == 0 {
        PROTOCOL_DEFAULT_LIFETIME_SECS
    } else {
        config.lease_duration_secs
    }
}

/// PCP → NAT-PMP → UPnP IGD. PCP/NAT-PMP results with a non-global external
/// address (CGNAT/double NAT) are deleted and the next protocol is tried.
async fn establish_ipv4<D>(
    plan: &Ipv4Plan<D>,
    config: PortMappingConfig,
    internal_port: u16,
    timeouts: ProbeTimeouts,
) -> Result<Ipv4Lease, PortMappingError>
where
    D: GatewayDiscoverer,
{
    let mut failures = Vec::new();
    if let Some(server) = plan.gateway {
        let suggested = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), internal_port);
        match establish_pcp(server, None, internal_port, suggested, config, timeouts).await {
            Ok(lease) => return Ok(Ipv4Lease::Pcp(lease)),
            // ICMP unreachable: nothing listens on 5351, so NAT-PMP is moot.
            Err(error @ PortMappingError::Io { .. }) => failures.push(format!("PCP: {error}")),
            Err(error) => {
                failures.push(format!("PCP: {error}"));
                match establish_natpmp(server, internal_port, config, timeouts).await {
                    Ok(lease) => return Ok(Ipv4Lease::NatPmp(lease)),
                    Err(error) => failures.push(format!("NAT-PMP: {error}")),
                }
            }
        }
        debug!(failures = ?failures, "PCP/NAT-PMP unavailable; trying UPnP IGD");
    }

    match establish_mapping(&plan.upnp, config, internal_port).await {
        Ok(mapping) => Ok(Ipv4Lease::Upnp(mapping)),
        Err(error) if failures.is_empty() => Err(error),
        Err(error) => {
            failures.push(format!("UPnP IGD: {error}"));
            Err(PortMappingError::Cascade(failures.join("; ")))
        }
    }
}

async fn connect_gateway_socket(
    server: SocketAddr,
    bind_ip: Option<IpAddr>,
) -> Result<(UdpSocket, IpAddr), PortMappingError> {
    let io_error = |error: std::io::Error| PortMappingError::Io {
        server,
        reason: error.to_string(),
    };
    let bind_ip = bind_ip.unwrap_or(match server {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });
    let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(io_error)?;
    socket.connect(server).await.map_err(io_error)?;
    let local_ip = socket.local_addr().map_err(io_error)?.ip();
    let local_ip = match local_ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    Ok((socket, local_ip))
}

/// Send `request` with retransmission until `decode` accepts a reply.
/// Malformed and nonce-mismatched datagrams are ignored as stray traffic.
async fn exchange<T>(
    socket: &UdpSocket,
    server: SocketAddr,
    request: &[u8],
    timeouts: ProbeTimeouts,
    decode: impl Fn(&[u8]) -> Result<T, PortMappingError>,
) -> Result<T, PortMappingError> {
    let io_error = |error: std::io::Error| PortMappingError::Io {
        server,
        reason: error.to_string(),
    };
    let mut wait = timeouts.initial;
    let mut buf = [0u8; PCP_MAX_MESSAGE_LEN];
    for _ in 0..timeouts.attempts.max(1) {
        socket.send(request).await.map_err(io_error)?;
        let deadline = Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Err(_) => break,
                Ok(Err(error)) => return Err(io_error(error)),
                Ok(Ok(len)) => match decode(&buf[..len]) {
                    Err(PortMappingError::Malformed(_) | PortMappingError::NonceMismatch) => {}
                    other => return other,
                },
            }
        }
        wait = wait.saturating_mul(2);
    }
    Err(PortMappingError::Timeout(server))
}

/// A PCP `MAP` mapping (IPv4) or firewall pinhole (IPv6).
struct PcpLease {
    server: SocketAddr,
    /// Pinholes must be requested from the address being opened, otherwise
    /// the server answers `ADDRESS_MISMATCH`.
    bind_ip: Option<IpAddr>,
    nonce: [u8; 12],
    internal_port: u16,
    external_addr: SocketAddr,
    lifetime_secs: u32,
}

async fn pcp_map(
    server: SocketAddr,
    bind_ip: Option<IpAddr>,
    nonce: [u8; 12],
    internal_port: u16,
    suggested: SocketAddr,
    lifetime_secs: u32,
    timeouts: ProbeTimeouts,
) -> Result<PcpMapResult, PortMappingError> {
    let (socket, client_ip) = connect_gateway_socket(server, bind_ip).await?;
    let request = encode_pcp_map_request(nonce, client_ip, internal_port, suggested, lifetime_secs);
    exchange(&socket, server, &request, timeouts, |buf| {
        let result = decode_pcp_map_response(buf, &nonce)?;
        if result.internal_port != internal_port {
            return Err(PortMappingError::Malformed(format!(
                "PCP response for internal port {}",
                result.internal_port
            )));
        }
        Ok(result)
    })
    .await
}

async fn establish_pcp(
    server: SocketAddr,
    bind_ip: Option<IpAddr>,
    internal_port: u16,
    suggested: SocketAddr,
    config: PortMappingConfig,
    timeouts: ProbeTimeouts,
) -> Result<PcpLease, PortMappingError> {
    let nonce: [u8; 12] = rand::random();
    let result = pcp_map(
        server,
        bind_ip,
        nonce,
        internal_port,
        suggested,
        requested_lifetime(config),
        timeouts,
    )
    .await?;
    let lease = PcpLease {
        server,
        bind_ip,
        nonce,
        internal_port,
        external_addr: result.external_addr,
        lifetime_secs: result.lifetime_secs,
    };

    if let Err(error) = validate_pcp_external(
        result.external_addr,
        suggested.is_ipv4(),
        internal_port,
        config,
    ) {
        if let Err(release_error) = lease.release(timeouts).await {
            debug!(error = %release_error, "Failed to delete rejected PCP mapping");
        }
        return Err(error);
    }
    Ok(lease)
}

/// Rules every PCP grant must meet, on establish and on renewal alike.
fn validate_pcp_external(
    external: SocketAddr,
    want_ipv4: bool,
    internal_port: u16,
    config: PortMappingConfig,
) -> Result<(), PortMappingError> {
    if external.is_ipv4() != want_ipv4 {
        Err(PortMappingError::Malformed(format!(
            "PCP assigned {external} for a {} request",
            if want_ipv4 { "IPv4" } else { "IPv6" }
        )))
    } else if !is_globally_routable_advertise_address(external) {
        Err(PortMappingError::NonGlobalExternal(external))
    } else if !config.allow_random_external_port && external.port() != internal_port {
        Err(PortMappingError::PortChanged {
            requested: internal_port,
            assigned: external.port(),
        })
    } else {
        Ok(())
    }
}

impl PcpLease {
    async fn renew(
        &mut self,
        config: PortMappingConfig,
        timeouts: ProbeTimeouts,
    ) -> Result<bool, PortMappingError> {
        let result = pcp_map(
            self.server,
            self.bind_ip,
            self.nonce,
            self.internal_port,
            self.external_addr,
            requested_lifetime(config),
            timeouts,
        )
        .await?;
        validate_pcp_external(
            result.external_addr,
            self.external_addr.is_ipv4(),
            self.internal_port,
            config,
        )?;
        let changed = result.external_addr != self.external_addr;
        self.external_addr = result.external_addr;
        self.lifetime_secs = result.lifetime_secs;
        Ok(changed)
    }

    /// RFC 6887 §15: same nonce and internal port, lifetime 0.
    async fn release(&self, timeouts: ProbeTimeouts) -> Result<(), PortMappingError> {
        let unspecified = match self.external_addr {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        pcp_map(
            self.server,
            self.bind_ip,
            self.nonce,
            self.internal_port,
            SocketAddr::new(unspecified, 0),
            0,
            timeouts,
        )
        .await
        .map(|_| ())
    }
}

struct NatPmpLease {
    server: SocketAddr,
    internal_port: u16,
    external_addr: SocketAddr,
    lifetime_secs: u32,
}

async fn natpmp_public_ip(
    socket: &UdpSocket,
    server: SocketAddr,
    timeouts: ProbeTimeouts,
) -> Result<Ipv4Addr, PortMappingError> {
    exchange(
        socket,
        server,
        &encode_natpmp_public_addr_request(),
        timeouts,
        decode_natpmp_public_addr_response,
    )
    .await
}

async fn natpmp_request_map(
    socket: &UdpSocket,
    server: SocketAddr,
    internal_port: u16,
    suggested_port: u16,
    lifetime_secs: u32,
    timeouts: ProbeTimeouts,
) -> Result<NatPmpMapResult, PortMappingError> {
    let request = encode_natpmp_map_request(internal_port, suggested_port, lifetime_secs);
    exchange(socket, server, &request, timeouts, |buf| {
        let result = decode_natpmp_map_response(buf)?;
        if result.internal_port != internal_port {
            return Err(PortMappingError::Malformed(format!(
                "NAT-PMP response for internal port {}",
                result.internal_port
            )));
        }
        Ok(result)
    })
    .await
}

async fn establish_natpmp(
    server: SocketAddr,
    internal_port: u16,
    config: PortMappingConfig,
    timeouts: ProbeTimeouts,
) -> Result<NatPmpLease, PortMappingError> {
    let (socket, _) = connect_gateway_socket(server, None).await?;
    // Checked before mapping so a CGNAT inner address never costs a
    // mapping on the gateway.
    let public_ip = natpmp_public_ip(&socket, server, timeouts).await?;
    let public = SocketAddr::new(IpAddr::V4(public_ip), internal_port);
    if !is_globally_routable_advertise_address(public) {
        return Err(PortMappingError::NonGlobalExternal(public));
    }

    let result = natpmp_request_map(
        &socket,
        server,
        internal_port,
        internal_port,
        requested_lifetime(config),
        timeouts,
    )
    .await?;
    let lease = NatPmpLease {
        server,
        internal_port,
        external_addr: SocketAddr::new(IpAddr::V4(public_ip), result.external_port),
        lifetime_secs: result.lifetime_secs,
    };
    if !config.allow_random_external_port && result.external_port != internal_port {
        if let Err(release_error) = lease.release(timeouts).await {
            debug!(error = %release_error, "Failed to delete rejected NAT-PMP mapping");
        }
        return Err(PortMappingError::PortChanged {
            requested: internal_port,
            assigned: result.external_port,
        });
    }
    Ok(lease)
}

impl NatPmpLease {
    async fn renew(
        &mut self,
        lifetime_secs: u32,
        timeouts: ProbeTimeouts,
    ) -> Result<bool, PortMappingError> {
        let (socket, _) = connect_gateway_socket(self.server, None).await?;
        let public_ip = natpmp_public_ip(&socket, self.server, timeouts).await?;
        let result = natpmp_request_map(
            &socket,
            self.server,
            self.internal_port,
            self.external_addr.port(),
            lifetime_secs,
            timeouts,
        )
        .await?;
        let refreshed = SocketAddr::new(IpAddr::V4(public_ip), result.external_port);
        if !is_globally_routable_advertise_address(refreshed) {
            return Err(PortMappingError::NonGlobalExternal(refreshed));
        }
        let changed = refreshed != self.external_addr;
        self.external_addr = refreshed;
        self.lifetime_secs = result.lifetime_secs;
        Ok(changed)
    }

    /// RFC 6886 §3.4: lifetime 0 and external port 0 delete the mapping.
    async fn release(&self, timeouts: ProbeTimeouts) -> Result<(), PortMappingError> {
        let (socket, _) = connect_gateway_socket(self.server, None).await?;
        natpmp_request_map(&socket, self.server, self.internal_port, 0, 0, timeouts)
            .await
            .map(|_| ())
    }
}

async fn establish_mapping<D>(
    discoverer: &D,
    config: PortMappingConfig,
    internal_port: u16,
) -> Result<ActivePortMapping, PortMappingError>
where
    D: GatewayDiscoverer,
{
    let gateway = discoverer.discover().await?;
    let local_addr = determine_lan_ipv4(gateway.gateway_addr(), internal_port).await?;
    let external_ip = gateway.get_external_ip().await?;

    let external_port = match gateway
        .add_port(
            internal_port,
            local_addr,
            config.lease_duration_secs,
            PORT_MAPPING_DESCRIPTION,
        )
        .await
    {
        Ok(()) => internal_port,
        Err(error) if config.allow_random_external_port => {
            warn!(
                error = %error,
                internal_addr = %local_addr,
                "Same-port mapping failed; falling back to a random external port"
            );
            gateway
                .add_any_port(
                    local_addr,
                    config.lease_duration_secs,
                    PORT_MAPPING_DESCRIPTION,
                )
                .await?
        }
        Err(error) => return Err(error),
    };

    Ok(ActivePortMapping {
        gateway,
        local_addr,
        external_addr: SocketAddr::new(external_ip, external_port),
    })
}

async fn renew_mapping(
    mapping: &mut ActivePortMapping,
    config: PortMappingConfig,
) -> Result<bool, PortMappingError> {
    mapping
        .gateway
        .add_port(
            mapping.external_addr.port(),
            mapping.local_addr,
            config.lease_duration_secs,
            PORT_MAPPING_DESCRIPTION,
        )
        .await?;

    let refreshed_addr = SocketAddr::new(
        mapping.gateway.get_external_ip().await?,
        mapping.external_addr.port(),
    );
    let changed = mapping.external_addr != refreshed_addr;
    mapping.external_addr = refreshed_addr;

    Ok(changed)
}

async fn cleanup_mapping(mapping: &ActivePortMapping) -> Result<(), PortMappingError> {
    mapping
        .gateway
        .remove_port(mapping.external_addr.port())
        .await
}

async fn determine_lan_ipv4(
    gateway_addr: SocketAddr,
    internal_port: u16,
) -> Result<SocketAddr, PortMappingError> {
    let gateway_ip = match gateway_addr.ip() {
        IpAddr::V4(ipv4) => ipv4,
        _ => return Err(PortMappingError::UnsupportedGatewayAddress(gateway_addr)),
    };

    let probe_socket =
        tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            .await
            .map_err(|error| PortMappingError::DetermineLanIpv4 {
                gateway: gateway_addr,
                reason: error.to_string(),
            })?;

    probe_socket
        .connect(SocketAddr::new(IpAddr::V4(gateway_ip), gateway_addr.port()))
        .await
        .map_err(|error| PortMappingError::DetermineLanIpv4 {
            gateway: gateway_addr,
            reason: error.to_string(),
        })?;

    let local_addr =
        probe_socket
            .local_addr()
            .map_err(|error| PortMappingError::DetermineLanIpv4 {
                gateway: gateway_addr,
                reason: error.to_string(),
            })?;

    match local_addr.ip() {
        IpAddr::V4(ipv4) => Ok(SocketAddr::new(IpAddr::V4(ipv4), internal_port)),
        _ => Err(PortMappingError::DetermineLanIpv4 {
            gateway: gateway_addr,
            reason: format!("temporary local address {} was not IPv4", local_addr),
        }),
    }
}

fn renewal_interval(lease_duration_secs: u32) -> Duration {
    if lease_duration_secs == 0 {
        ZERO_LEASE_REFRESH_INTERVAL
    } else {
        Duration::from_secs(u64::from((lease_duration_secs / 2).max(1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::{HashMap, VecDeque};
    use std::net::Ipv6Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use mock_igd::{Action, MockIgdServer, Protocol, Responder};

    fn s4(octets: [u8; 4]) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 5483)
    }

    fn s6(seg: [u16; 8]) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(
                seg[0], seg[1], seg[2], seg[3], seg[4], seg[5], seg[6], seg[7],
            )),
            5483,
        )
    }

    /// Reviewer P1 #2: UPnP-reported external addresses that look private
    /// or non-routable must NOT be advertised as relay/NAT candidates. The
    /// soak failure modes the reviewer cited (CGNAT publishing 100.64/10,
    /// double-NAT publishing 192.168/x) would weaken MASQUE fallback because
    /// peers dial addresses that don't route from the public internet.
    #[test]
    fn is_globally_routable_advertise_address_rejects_non_global_v4() {
        // RFC 1918 private
        assert!(!is_globally_routable_advertise_address(s4([10, 0, 0, 1])));
        assert!(!is_globally_routable_advertise_address(s4([172, 16, 0, 1])));
        assert!(!is_globally_routable_advertise_address(s4([
            172, 31, 255, 254
        ])));
        assert!(!is_globally_routable_advertise_address(s4([
            192, 168, 1, 1
        ])));

        // RFC 6598 CGNAT 100.64.0.0/10
        assert!(!is_globally_routable_advertise_address(s4([100, 64, 0, 1])));
        assert!(!is_globally_routable_advertise_address(s4([
            100, 127, 255, 254
        ])));
        // 100.63.x and 100.128.x are NOT in the CGNAT range — should be accepted
        assert!(is_globally_routable_advertise_address(s4([100, 63, 0, 1])));
        assert!(is_globally_routable_advertise_address(s4([100, 128, 0, 1])));

        // Loopback / link-local / broadcast / multicast / reserved
        assert!(!is_globally_routable_advertise_address(s4([127, 0, 0, 1])));
        assert!(!is_globally_routable_advertise_address(s4([
            169, 254, 1, 1
        ])));
        assert!(!is_globally_routable_advertise_address(s4([
            255, 255, 255, 255
        ])));
        assert!(!is_globally_routable_advertise_address(s4([224, 0, 0, 1])));
        assert!(!is_globally_routable_advertise_address(s4([240, 0, 0, 1])));
        assert!(!is_globally_routable_advertise_address(s4([0, 0, 0, 0])));

        // Documentation ranges
        assert!(!is_globally_routable_advertise_address(s4([192, 0, 2, 1])));
        assert!(!is_globally_routable_advertise_address(s4([
            198, 51, 100, 1
        ])));
        assert!(!is_globally_routable_advertise_address(s4([
            203, 0, 113, 1
        ])));
    }

    #[test]
    fn is_globally_routable_advertise_address_accepts_global_v4() {
        // Examples of globally-routable IPv4 addresses
        assert!(is_globally_routable_advertise_address(s4([8, 8, 8, 8]))); // Google DNS
        assert!(is_globally_routable_advertise_address(s4([1, 1, 1, 1]))); // Cloudflare
        assert!(is_globally_routable_advertise_address(s4([
            142, 93, 199, 50
        ]))); // nyc VPS
        assert!(is_globally_routable_advertise_address(s4([
            170, 64, 176, 102
        ]))); // sydney VPS
    }

    #[test]
    fn is_globally_routable_advertise_address_rejects_non_global_v6() {
        assert!(!is_globally_routable_advertise_address(s6([0; 8]))); // unspecified
        assert!(!is_globally_routable_advertise_address(s6([
            0, 0, 0, 0, 0, 0, 0, 1
        ]))); // loopback
        assert!(!is_globally_routable_advertise_address(s6([
            0xff00, 0, 0, 0, 0, 0, 0, 1
        ]))); // multicast
        assert!(!is_globally_routable_advertise_address(s6([
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        ]))); // link-local
        assert!(!is_globally_routable_advertise_address(s6([
            0xfc00, 0, 0, 0, 0, 0, 0, 1
        ]))); // ULA
        assert!(!is_globally_routable_advertise_address(s6([
            0xfd00, 0, 0, 0, 0, 0, 0, 1
        ]))); // ULA
        // IPv4-mapped — should be rejected; route via v4 check
        assert!(!is_globally_routable_advertise_address(s6([
            0, 0, 0, 0, 0, 0xffff, 0x0808, 0x0808
        ])));
    }

    /// Reviewer P2 #1: UPnP discovery retry must back off exponentially
    /// rather than hammering every 2 s forever. Networks without IGD
    /// support should reach the 5 min cap within ~8 failures.
    #[test]
    fn discovery_retry_delay_exponential_backoff() {
        // First failure → ~2s (with ±25% jitter, so 1s-3s)
        let d0 = discovery_retry_delay(0).as_secs();
        assert!(
            (1..=3).contains(&d0),
            "first retry should be ~2s, got {}s",
            d0
        );

        // After 7 doublings: 2 → 4 → 8 → 16 → 32 → 64 → 128 → 256 → capped
        // at 300s. With jitter, 225s-375s but capped at the 25% jitter
        // *of the cap*, so 225-375. Just verify it's substantially larger
        // than the initial delay.
        let d_many = discovery_retry_delay(20).as_secs();
        assert!(
            d_many >= 100,
            "after many failures, retry delay should be substantially larger than initial; got {}s",
            d_many
        );
        // And capped — never above max + max/4 jitter (375s)
        assert!(
            d_many <= 400,
            "retry delay must be capped near DISCOVERY_RETRY_DELAY_MAX; got {}s",
            d_many
        );
    }

    struct TestGateway {
        gateway_addr: SocketAddr,
        external_ip: Mutex<IpAddr>,
        add_port_results: Mutex<VecDeque<Result<(), String>>>,
        add_any_port_results: Mutex<VecDeque<Result<u16, String>>>,
        add_port_calls: Mutex<Vec<u16>>,
        add_any_port_calls: Mutex<usize>,
        remove_port_calls: Mutex<Vec<u16>>,
    }

    impl TestGateway {
        fn new(gateway_addr: SocketAddr, external_ip: IpAddr) -> Self {
            Self {
                gateway_addr,
                external_ip: Mutex::new(external_ip),
                add_port_results: Mutex::new(VecDeque::new()),
                add_any_port_results: Mutex::new(VecDeque::new()),
                add_port_calls: Mutex::new(Vec::new()),
                add_any_port_calls: Mutex::new(0),
                remove_port_calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[derive(Clone)]
    struct TestGatewayHandle {
        inner: Arc<TestGateway>,
    }

    #[async_trait]
    impl GatewayControl for TestGatewayHandle {
        fn gateway_addr(&self) -> SocketAddr {
            self.inner.gateway_addr
        }

        async fn get_external_ip(&self) -> Result<IpAddr, PortMappingError> {
            Ok(*self.inner.external_ip.lock().expect("lock external_ip"))
        }

        async fn add_port(
            &self,
            external_port: u16,
            _local_addr: SocketAddr,
            _lease_duration_secs: u32,
            _description: &str,
        ) -> Result<(), PortMappingError> {
            self.inner
                .add_port_calls
                .lock()
                .expect("lock add_port_calls")
                .push(external_port);
            self.inner
                .add_port_results
                .lock()
                .expect("lock add_port_results")
                .pop_front()
                .unwrap_or(Ok(()))
                .map_err(PortMappingError::AddPort)
        }

        async fn add_any_port(
            &self,
            _local_addr: SocketAddr,
            _lease_duration_secs: u32,
            _description: &str,
        ) -> Result<u16, PortMappingError> {
            *self
                .inner
                .add_any_port_calls
                .lock()
                .expect("lock add_any_port_calls") += 1;
            self.inner
                .add_any_port_results
                .lock()
                .expect("lock add_any_port_results")
                .pop_front()
                .unwrap_or(Err("missing add_any_port result".to_string()))
                .map_err(PortMappingError::AddAnyPort)
        }

        async fn remove_port(&self, external_port: u16) -> Result<(), PortMappingError> {
            self.inner
                .remove_port_calls
                .lock()
                .expect("lock remove_port_calls")
                .push(external_port);
            Ok(())
        }
    }

    struct TestDiscoverer {
        gateway: Arc<TestGateway>,
        failures_before_success: AtomicUsize,
    }

    #[async_trait]
    impl GatewayDiscoverer for TestDiscoverer {
        async fn discover(&self) -> Result<Box<dyn GatewayControl>, PortMappingError> {
            let remaining = self.failures_before_success.load(Ordering::SeqCst);
            if remaining > 0 {
                self.failures_before_success.fetch_sub(1, Ordering::SeqCst);
                return Err(PortMappingError::Discovery(
                    "scripted discovery failure".to_string(),
                ));
            }

            Ok(Box::new(TestGatewayHandle {
                inner: Arc::clone(&self.gateway),
            }))
        }
    }

    fn collect_events() -> (
        Arc<Mutex<Vec<PortMappingEvent>>>,
        impl FnMut(PortMappingEvent) + Send + 'static,
    ) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);
        let on_update = move |event: PortMappingEvent| {
            events_clone
                .lock()
                .expect("lock port-mapping events")
                .push(event);
        };
        (events, on_update)
    }

    async fn wait_for_events(
        events: &Arc<Mutex<Vec<PortMappingEvent>>>,
        min_len: usize,
    ) -> Vec<PortMappingEvent> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let current = events.lock().expect("lock events").clone();
            if current.len() >= min_len {
                return current;
            }

            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {} port-mapping events; got {:?}",
                min_len,
                current
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn mock_gateway(server: &MockIgdServer) -> IgdGatewayClient {
        let mut control_schema = HashMap::new();
        control_schema.insert("GetExternalIPAddress".to_string(), Vec::new());
        control_schema.insert(
            "AddPortMapping".to_string(),
            vec![
                "NewRemoteHost".to_string(),
                "NewExternalPort".to_string(),
                "NewProtocol".to_string(),
                "NewInternalPort".to_string(),
                "NewInternalClient".to_string(),
                "NewEnabled".to_string(),
                "NewPortMappingDescription".to_string(),
                "NewLeaseDuration".to_string(),
            ],
        );
        control_schema.insert(
            "DeletePortMapping".to_string(),
            vec![
                "NewRemoteHost".to_string(),
                "NewExternalPort".to_string(),
                "NewProtocol".to_string(),
            ],
        );

        IgdGatewayClient {
            gateway: IgdGatewayHandle {
                addr: server.http_addr(),
                root_url: "/rootDesc.xml".to_string(),
                control_url: "/ctl/IPConn".to_string(),
                control_schema_url: "/WANIPCn.xml".to_string(),
                control_schema,
                provider: IgdTokio,
            },
        }
    }

    #[tokio::test]
    async fn test_mapping_success_updates_snapshot_and_cleans_up() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.10".parse().expect("valid external IP"),
        ));
        let discoverer = TestDiscoverer {
            gateway: Arc::clone(&gateway),
            failures_before_success: AtomicUsize::new(0),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig::default(),
            31000,
            shutdown.clone(),
            on_update,
        ));

        let events = wait_for_events(&events, 1).await;
        assert_eq!(
            events[0],
            PortMappingEvent::Established {
                snapshot: PortMappingSnapshot {
                    active: true,
                    external_addr: Some("203.0.113.10:31000".parse().expect("valid mapped addr")),
                    ipv6_pinhole_addr: None,
                    protocol: Some(PortMappingProtocolKind::UpnpIgd),
                },
            }
        );

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");

        let removed_ports = gateway
            .remove_port_calls
            .lock()
            .expect("lock remove_port_calls")
            .clone();
        assert_eq!(removed_ports, vec![31000]);
    }

    #[tokio::test]
    async fn test_same_port_conflict_falls_back_to_random_port() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.20".parse().expect("valid external IP"),
        ));
        gateway
            .add_port_results
            .lock()
            .expect("lock add_port_results")
            .push_back(Err("conflict".to_string()));
        gateway
            .add_any_port_results
            .lock()
            .expect("lock add_any_port_results")
            .push_back(Ok(41000));

        let discoverer = TestDiscoverer {
            gateway: Arc::clone(&gateway),
            failures_before_success: AtomicUsize::new(0),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig::default(),
            31001,
            shutdown.clone(),
            on_update,
        ));

        let events = wait_for_events(&events, 1).await;
        assert!(events.iter().any(|event| matches!(
            event,
            PortMappingEvent::Established { snapshot }
                if snapshot.external_addr == Some("203.0.113.20:41000".parse().expect("valid mapped addr"))
        )));
        assert_eq!(
            *gateway
                .add_any_port_calls
                .lock()
                .expect("lock add_any_port_calls"),
            1
        );

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");
    }

    #[tokio::test]
    async fn test_same_port_conflict_without_random_fallback_reports_failure() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.21".parse().expect("valid external IP"),
        ));
        gateway
            .add_port_results
            .lock()
            .expect("lock add_port_results")
            .push_back(Err("conflict".to_string()));

        let discoverer = TestDiscoverer {
            gateway: Arc::clone(&gateway),
            failures_before_success: AtomicUsize::new(0),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig {
                allow_random_external_port: false,
                ..PortMappingConfig::default()
            },
            31011,
            shutdown.clone(),
            on_update,
        ));

        let events = wait_for_events(&events, 1).await;
        assert!(
            matches!(events.as_slice(), [PortMappingEvent::Failed { error }] if error.contains("conflict"))
        );
        assert_eq!(
            *gateway
                .add_any_port_calls
                .lock()
                .expect("lock add_any_port_calls"),
            0,
            "random external port fallback must not run when disabled"
        );

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");
    }

    #[tokio::test]
    async fn test_renewal_reuses_existing_external_port() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.30".parse().expect("valid external IP"),
        ));
        gateway
            .add_port_results
            .lock()
            .expect("lock add_port_results")
            .extend([Ok(()), Ok(())]);

        let discoverer = TestDiscoverer {
            gateway: Arc::clone(&gateway),
            failures_before_success: AtomicUsize::new(0),
        };
        let shutdown = CancellationToken::new();
        let (_events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig {
                lease_duration_secs: 2,
                ..PortMappingConfig::default()
            },
            31002,
            shutdown.clone(),
            on_update,
        ));

        tokio::time::sleep(Duration::from_millis(1200)).await;
        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");

        let add_port_calls = gateway
            .add_port_calls
            .lock()
            .expect("lock add_port_calls")
            .clone();
        assert!(
            add_port_calls.len() >= 2,
            "expected at least initial map and one renewal, got {:?}",
            add_port_calls
        );
        assert_eq!(add_port_calls[0], 31002);
        assert_eq!(add_port_calls[1], 31002);
    }

    #[tokio::test]
    async fn test_renewal_refreshes_external_ip() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.31".parse().expect("valid external IP"),
        ));
        gateway
            .add_port_results
            .lock()
            .expect("lock add_port_results")
            .extend([Ok(()), Ok(())]);

        let discoverer = TestDiscoverer {
            gateway: Arc::clone(&gateway),
            failures_before_success: AtomicUsize::new(0),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig {
                lease_duration_secs: 2,
                ..PortMappingConfig::default()
            },
            31012,
            shutdown.clone(),
            on_update,
        ));

        let initial = wait_for_events(&events, 1).await;
        assert!(initial.iter().any(|event| matches!(
            event,
            PortMappingEvent::Established { snapshot }
                if snapshot.external_addr == Some("203.0.113.31:31012".parse().expect("valid mapped addr"))
        )));

        *gateway.external_ip.lock().expect("lock external_ip") =
            "203.0.113.99".parse().expect("valid external IP");

        let refreshed = wait_for_events(&events, 2).await;
        assert!(refreshed.iter().any(|event| matches!(
            event,
            PortMappingEvent::Renewed { snapshot }
                if snapshot.external_addr == Some("203.0.113.99:31012".parse().expect("valid refreshed addr"))
        )));

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");
    }

    #[tokio::test]
    async fn test_discovery_failures_are_non_fatal_until_shutdown() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.40".parse().expect("valid external IP"),
        ));
        let discoverer = TestDiscoverer {
            gateway,
            failures_before_success: AtomicUsize::new(10),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig::default(),
            31003,
            shutdown.clone(),
            on_update,
        ));

        tokio::time::sleep(Duration::from_millis(150)).await;
        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");

        let snapshots = events.lock().expect("lock events").clone();
        assert!(
            snapshots
                .iter()
                .all(|event| matches!(event, PortMappingEvent::Failed { .. })),
            "discovery failure should remain non-fatal and only publish failure events"
        );
    }

    fn failing_upnp_plan(failures: usize, external_ip: &str) -> MappingPlan<TestDiscoverer> {
        MappingPlan {
            ipv4: Some(Ipv4Plan {
                gateway: None,
                upnp: TestDiscoverer {
                    gateway: Arc::new(TestGateway::new(
                        "127.0.0.1:1900".parse().expect("valid gateway"),
                        external_ip.parse().expect("valid external IP"),
                    )),
                    failures_before_success: AtomicUsize::new(failures),
                },
            }),
            ipv6_pinhole: None,
            timeouts: ProbeTimeouts::default(),
        }
    }

    /// After `PLAN_REBUILD_AFTER_FAILURES` consecutive failures the plan is
    /// rebuilt, so a gateway that changed under us is picked up.
    #[tokio::test(start_paused = true)]
    async fn test_plan_rebuilds_after_consecutive_failures() {
        let rebuilds = Arc::new(AtomicUsize::new(0));
        let rebuild_count = Arc::clone(&rebuilds);
        let rebuild: PlanBuilder<TestDiscoverer> = Box::new(move || {
            rebuild_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { failing_upnp_plan(0, "203.0.113.77") })
        });
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();
        let task = tokio::spawn(run_mapping_plan(
            failing_upnp_plan(usize::MAX, "203.0.113.1"),
            Some(rebuild),
            PortMappingConfig::default(),
            31010,
            shutdown.clone(),
            None,
            on_update,
        ));

        // Three backoffs (~2 s + 4 s + 8 s, ±25%) of virtual time.
        let deadline = Instant::now() + Duration::from_secs(30);
        let established = loop {
            assert!(Instant::now() < deadline, "plan was never rebuilt");
            let snapshot = events.lock().expect("lock events").clone();
            if let Some(PortMappingEvent::Established { snapshot }) = snapshot
                .iter()
                .find(|event| matches!(event, PortMappingEvent::Established { .. }))
            {
                break *snapshot;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        };
        assert_eq!(rebuilds.load(Ordering::SeqCst), 1);
        assert_eq!(
            established.external_addr,
            Some("203.0.113.77:31010".parse().expect("valid mapped addr")),
            "the rebuilt plan's gateway produced the mapping"
        );
        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");
    }

    /// ADR-025: a network-change wake rebuilds the plan and retries now
    /// instead of waiting out the failure backoff.
    #[tokio::test(start_paused = true)]
    async fn test_wake_rebuilds_plan_and_retries_immediately() {
        let rebuilds = Arc::new(AtomicUsize::new(0));
        let rebuild_count = Arc::clone(&rebuilds);
        let rebuild: PlanBuilder<TestDiscoverer> = Box::new(move || {
            rebuild_count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { failing_upnp_plan(0, "203.0.113.78") })
        });
        let shutdown = CancellationToken::new();
        let wake = Arc::new(tokio::sync::Notify::new());
        let (events, on_update) = collect_events();
        let task = tokio::spawn(run_mapping_plan(
            failing_upnp_plan(usize::MAX, "203.0.113.1"),
            Some(rebuild),
            PortMappingConfig::default(),
            31011,
            shutdown.clone(),
            Some(Arc::clone(&wake)),
            on_update,
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(rebuilds.load(Ordering::SeqCst), 0);
        wake.notify_one();

        let deadline = Instant::now() + Duration::from_millis(800);
        let established = loop {
            assert!(Instant::now() < deadline, "wake did not retry promptly");
            let snapshot = events.lock().expect("lock events").clone();
            if let Some(PortMappingEvent::Established { snapshot }) = snapshot
                .iter()
                .find(|event| matches!(event, PortMappingEvent::Established { .. }))
            {
                break *snapshot;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(rebuilds.load(Ordering::SeqCst), 1);
        assert_eq!(
            established.external_addr,
            Some("203.0.113.78:31011".parse().expect("valid mapped addr"))
        );
        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");
    }

    /// Low #9: when a network change moves us to a new gateway, the lease
    /// held on the old one is released before the new plan is used.
    #[tokio::test(start_paused = true)]
    async fn test_wake_releases_lease_held_on_previous_gateway() {
        let rebuild: PlanBuilder<TestDiscoverer> = Box::new(move || {
            Box::pin(async {
                let mut plan = failing_upnp_plan(0, "203.0.113.79");
                if let Some(ipv4) = plan.ipv4.as_mut() {
                    ipv4.gateway = Some("127.0.0.1:9".parse().expect("gateway"));
                }
                plan
            })
        });
        let shutdown = CancellationToken::new();
        let wake = Arc::new(tokio::sync::Notify::new());
        let (events, on_update) = collect_events();
        let task = tokio::spawn(run_mapping_plan(
            failing_upnp_plan(0, "203.0.113.2"),
            Some(rebuild),
            PortMappingConfig::default(),
            31012,
            shutdown.clone(),
            Some(Arc::clone(&wake)),
            on_update,
        ));
        let old: SocketAddr = "203.0.113.2:31012".parse().expect("old mapping");
        let established = |events: &[PortMappingEvent], addr: SocketAddr| {
            events.iter().any(|event| {
                matches!(event, PortMappingEvent::Established { snapshot }
                    if snapshot.external_addr == Some(addr))
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !established(&events.lock().expect("lock events"), old) {
            assert!(Instant::now() < deadline, "first lease not established");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        wake.notify_one();

        let deadline = Instant::now() + Duration::from_secs(30);
        let released = loop {
            assert!(Instant::now() < deadline, "old lease never released");
            let snapshot = events.lock().expect("lock events").clone();
            if let Some(index) = snapshot.iter().position(|event| {
                matches!(event, PortMappingEvent::Removed { external_addr } if *external_addr == Some(old))
            }) {
                break index;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let snapshot = events.lock().expect("lock events").clone();
        let new: SocketAddr = "203.0.113.79:31012".parse().expect("new mapping");
        assert!(
            !established(&snapshot[..released], new),
            "the old lease is released before the new one is used"
        );
        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");
    }

    #[test]
    fn test_rebuild_due_every_threshold() {
        assert!(!rebuild_due(0));
        assert!(!rebuild_due(PLAN_REBUILD_AFTER_FAILURES - 1));
        assert!(rebuild_due(PLAN_REBUILD_AFTER_FAILURES));
        assert!(!rebuild_due(PLAN_REBUILD_AFTER_FAILURES + 1));
        assert!(rebuild_due(PLAN_REBUILD_AFTER_FAILURES * 2));
    }

    /// Minimal PCP server answering every MAP with `external` (shared so a
    /// test can change the grant between requests).
    async fn spawn_mock_pcp_server(
        external: Arc<Mutex<SocketAddr>>,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind mock PCP");
        let addr = socket.local_addr().expect("mock PCP addr");
        let task = tokio::spawn(async move {
            let mut buf = [0u8; PCP_MAX_MESSAGE_LEN];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let Some(request) = pcp::test_support::parse_map_request(&buf[..len]) else {
                    continue;
                };
                let granted = *external.lock().expect("lock external");
                let response = pcp::test_support::encode_map_response(
                    request.nonce,
                    0,
                    request.internal_port,
                    granted,
                    request.lifetime_secs,
                );
                let _ = socket.send_to(&response, from).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn test_pcp_renewal_enforces_port_and_family_rules() {
        let external = Arc::new(Mutex::new(
            "8.8.4.4:31020".parse::<SocketAddr>().expect("addr"),
        ));
        let (server, server_task) = spawn_mock_pcp_server(Arc::clone(&external)).await;
        let strict = PortMappingConfig {
            allow_random_external_port: false,
            ..PortMappingConfig::default()
        };
        let timeouts = ProbeTimeouts {
            initial: Duration::from_millis(200),
            attempts: 2,
        };
        let suggested = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 31020);
        let mut lease = establish_pcp(server, None, 31020, suggested, strict, timeouts)
            .await
            .expect("same-port grant is accepted");
        assert!(!lease.renew(strict, timeouts).await.expect("renewal ok"));

        // The router moves the mapping to another port on renewal.
        *external.lock().expect("lock external") = "8.8.4.4:40000".parse().expect("addr");
        assert!(matches!(
            lease.renew(strict, timeouts).await,
            Err(PortMappingError::PortChanged {
                requested: 31020,
                assigned: 40000
            })
        ));
        assert_eq!(
            lease.external_addr,
            "8.8.4.4:31020".parse::<SocketAddr>().expect("addr"),
            "a rejected renewal does not adopt the new grant"
        );
        let permissive = PortMappingConfig::default();
        assert!(
            lease
                .renew(permissive, timeouts)
                .await
                .expect("random port allowed"),
            "external address changed"
        );

        // A renewal answered in the other family is rejected.
        *external.lock().expect("lock external") =
            "[2001:4860:1:2::10]:40000".parse().expect("addr");
        assert!(matches!(
            lease.renew(permissive, timeouts).await,
            Err(PortMappingError::Malformed(_))
        ));
        server_task.abort();
    }

    /// Cancelling the lifecycle releases its lease before the task ends, so
    /// a bounded await of its handle on shutdown cleans up the router.
    #[tokio::test]
    async fn test_lifecycle_handle_completes_after_releasing_on_shutdown() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.12".parse().expect("valid external IP"),
        ));
        let discoverer = TestDiscoverer {
            gateway: Arc::clone(&gateway),
            failures_before_success: AtomicUsize::new(0),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();
        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig::default(),
            31030,
            shutdown.clone(),
            on_update,
        ));
        wait_for_events(&events, 1).await;
        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("release finishes within the shutdown budget")
            .expect("port-mapping task should exit cleanly");
        assert_eq!(
            gateway
                .remove_port_calls
                .lock()
                .expect("lock remove_port_calls")
                .clone(),
            vec![31030]
        );
    }

    #[test]
    fn test_zero_lease_still_refreshes_periodically() {
        assert_eq!(renewal_interval(0), ZERO_LEASE_REFRESH_INTERVAL);
    }

    #[tokio::test]
    async fn test_igd_gateway_client_uses_mock_igd_server() {
        let server = MockIgdServer::start().await.expect("mock IGD server");
        server
            .mock(
                Action::GetExternalIPAddress,
                Responder::success()
                    .with_external_ip("198.51.100.5".parse::<IpAddr>().expect("valid external IP")),
            )
            .await;
        server
            .mock(
                Action::add_port_mapping()
                    .with_external_port(31004)
                    .with_protocol(Protocol::UDP),
                Responder::success(),
            )
            .await;
        server
            .mock(
                Action::delete_port_mapping()
                    .with_external_port(31004)
                    .with_protocol(Protocol::UDP),
                Responder::success(),
            )
            .await;

        let gateway = mock_gateway(&server);
        let external_ip = gateway
            .get_external_ip()
            .await
            .expect("external IP request should succeed");
        assert_eq!(
            external_ip,
            "198.51.100.5".parse::<IpAddr>().expect("valid external IP")
        );

        let local_addr: SocketAddr = "127.0.0.1:31004".parse().expect("valid local addr");
        gateway
            .add_port(31004, local_addr, 60, "ant-quic test")
            .await
            .expect("add_port should succeed");
        gateway
            .remove_port(31004)
            .await
            .expect("remove_port should succeed");

        let requests = server.received_requests().await;
        assert_eq!(requests.len(), 3);
    }

    /// Discoverer that skips SSDP and hands out the real `IgdGatewayClient`
    /// pointed at a `mock-igd` HTTP control endpoint, so the full lifecycle
    /// runs over actual SOAP/HTTP without needing multicast.
    struct MockIgdDiscoverer {
        gateway: IgdGatewayClient,
    }

    #[async_trait]
    impl GatewayDiscoverer for MockIgdDiscoverer {
        async fn discover(&self) -> Result<Box<dyn GatewayControl>, PortMappingError> {
            Ok(Box::new(self.gateway.clone()))
        }
    }

    /// Issue #190: exercise the full additive-mapping lifecycle against a
    /// mock IGD over real HTTP/SOAP — establish, lease renewal with the
    /// configured lease values, and `DeletePortMapping` cleanup on shutdown.
    #[tokio::test]
    async fn test_mock_igd_lifecycle_establishes_renews_and_cleans_up() {
        let server = MockIgdServer::start().await.expect("mock IGD server");
        server
            .mock(
                Action::GetExternalIPAddress,
                Responder::success()
                    .with_external_ip("198.51.100.7".parse::<IpAddr>().expect("valid external IP")),
            )
            .await;
        server
            .mock(
                Action::add_port_mapping().with_protocol(Protocol::UDP),
                Responder::success(),
            )
            .await;
        server
            .mock(
                Action::delete_port_mapping().with_protocol(Protocol::UDP),
                Responder::success(),
            )
            .await;

        let discoverer = MockIgdDiscoverer {
            gateway: mock_gateway(&server),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig {
                lease_duration_secs: 2,
                ..PortMappingConfig::default()
            },
            31020,
            shutdown.clone(),
            on_update,
        ));

        let established = wait_for_events(&events, 1).await;
        assert!(established.iter().any(|event| matches!(
            event,
            PortMappingEvent::Established { snapshot }
                if snapshot.external_addr == Some("198.51.100.7:31020".parse().expect("valid mapped addr"))
        )));

        // Lease of 2s renews after 1s; wait for the renewal event.
        let renewed = wait_for_events(&events, 2).await;
        assert!(renewed.iter().any(|event| matches!(
            event,
            PortMappingEvent::Renewed { snapshot }
                if snapshot.external_addr == Some("198.51.100.7:31020".parse().expect("valid mapped addr"))
        )));

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");

        let requests = server.received_requests().await;
        let add_requests: Vec<_> = requests
            .iter()
            .filter_map(|request| match &request.body {
                mock_igd::matcher::SoapRequestBody::AddPortMapping(body) => Some(body),
                _ => None,
            })
            .collect();
        assert!(
            add_requests.len() >= 2,
            "expected initial AddPortMapping plus at least one renewal, got {:?}",
            add_requests
        );
        for request in &add_requests {
            assert_eq!(request.external_port, 31020);
            assert_eq!(request.internal_port, 31020);
            assert_eq!(request.protocol.to_uppercase(), "UDP");
            assert_eq!(request.lease_duration, 2);
            assert_eq!(request.description, PORT_MAPPING_DESCRIPTION);
        }

        let delete_requests: Vec<_> = requests
            .iter()
            .filter_map(|request| match &request.body {
                mock_igd::matcher::SoapRequestBody::DeletePortMapping(body) => Some(body),
                _ => None,
            })
            .collect();
        assert_eq!(
            delete_requests.len(),
            1,
            "shutdown must issue exactly one DeletePortMapping, got {:?}",
            delete_requests
        );
        assert_eq!(delete_requests[0].external_port, 31020);
    }

    /// Issue #190: a mock IGD that rejects the requested external port must
    /// drive the client onto a random external port, and the chosen port
    /// must be reported back through the established snapshot.
    #[tokio::test]
    async fn test_mock_igd_port_conflict_retries_with_random_external_port() {
        let server = MockIgdServer::start().await.expect("mock IGD server");
        server
            .mock(
                Action::GetExternalIPAddress,
                Responder::success()
                    .with_external_ip("198.51.100.8".parse::<IpAddr>().expect("valid external IP")),
            )
            .await;
        // The requested same-port mapping is rejected with the IGD conflict
        // error; any other (random) external port succeeds.
        server
            .mock_with_priority(
                Action::add_port_mapping()
                    .with_external_port(31021)
                    .with_protocol(Protocol::UDP),
                Responder::error(718, "ConflictInMappingEntry"),
                10,
            )
            .await;
        server
            .mock(
                Action::add_port_mapping().with_protocol(Protocol::UDP),
                Responder::success(),
            )
            .await;
        server
            .mock(
                Action::delete_port_mapping().with_protocol(Protocol::UDP),
                Responder::success(),
            )
            .await;

        let discoverer = MockIgdDiscoverer {
            gateway: mock_gateway(&server),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig::default(),
            31021,
            shutdown.clone(),
            on_update,
        ));

        let events = wait_for_events(&events, 1).await;
        let mapped_addr = events
            .iter()
            .find_map(|event| match event {
                PortMappingEvent::Established { snapshot } => snapshot.external_addr,
                _ => None,
            })
            .expect("mapping should be established via the random-port fallback");

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");

        assert_eq!(
            mapped_addr.ip(),
            "198.51.100.8".parse::<IpAddr>().expect("valid external IP")
        );
        assert_ne!(
            mapped_addr.port(),
            31021,
            "conflicted same-port mapping must not be reported as established"
        );

        let requests = server.received_requests().await;
        let add_requests: Vec<_> = requests
            .iter()
            .filter_map(|request| match &request.body {
                mock_igd::matcher::SoapRequestBody::AddPortMapping(body) => Some(body),
                _ => None,
            })
            .collect();
        assert!(
            add_requests.len() >= 2,
            "expected rejected same-port request plus random-port retry, got {:?}",
            add_requests
        );
        assert_eq!(add_requests[0].external_port, 31021);
        assert_eq!(add_requests[1].external_port, mapped_addr.port());
        assert!(
            (32_768..=65_535).contains(&mapped_addr.port()),
            "fallback external port should come from the IGD random-port range, got {}",
            mapped_addr.port()
        );

        let delete_requests: Vec<_> = requests
            .iter()
            .filter_map(|request| match &request.body {
                mock_igd::matcher::SoapRequestBody::DeletePortMapping(body) => Some(body),
                _ => None,
            })
            .collect();
        assert_eq!(delete_requests.len(), 1);
        assert_eq!(delete_requests[0].external_port, mapped_addr.port());
    }

    /// Discoverer that records how often discovery runs, so tests can prove
    /// the lifecycle sticks to a selected gateway (no flapping) and only
    /// re-discovers after the active mapping fails.
    struct CountingDiscoverer {
        gateway: Arc<TestGateway>,
        discover_calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl GatewayDiscoverer for CountingDiscoverer {
        async fn discover(&self) -> Result<Box<dyn GatewayControl>, PortMappingError> {
            self.discover_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(TestGatewayHandle {
                inner: Arc::clone(&self.gateway),
            }))
        }
    }

    /// Issue #190 (multi-IGD determinism at the lifecycle layer): once a
    /// gateway is selected and the mapping is healthy, renewals must not
    /// re-run discovery — the client sticks to its chosen gateway.
    #[tokio::test]
    async fn test_healthy_mapping_does_not_rediscover_gateway() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.50".parse().expect("valid external IP"),
        ));
        gateway
            .add_port_results
            .lock()
            .expect("lock add_port_results")
            .extend([Ok(()), Ok(()), Ok(())]);

        let discover_calls = Arc::new(AtomicUsize::new(0));
        let discoverer = CountingDiscoverer {
            gateway,
            discover_calls: Arc::clone(&discover_calls),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig {
                lease_duration_secs: 2,
                ..PortMappingConfig::default()
            },
            31022,
            shutdown.clone(),
            on_update,
        ));

        // Established plus two renewals (lease 2s → renewal every 1s).
        let events = wait_for_events(&events, 3).await;
        assert!(matches!(
            events.as_slice(),
            [
                PortMappingEvent::Established { .. },
                PortMappingEvent::Renewed { .. },
                PortMappingEvent::Renewed { .. }
            ]
        ));
        assert_eq!(
            discover_calls.load(Ordering::SeqCst),
            1,
            "healthy mapping must not flap back through gateway discovery"
        );

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");
    }

    /// Issue #190: when a renewal fails the lifecycle must drop the stale
    /// mapping, clean it up on the gateway, and re-discover to re-establish.
    #[tokio::test]
    async fn test_renewal_failure_drops_mapping_and_rediscovers() {
        let gateway = Arc::new(TestGateway::new(
            "127.0.0.1:1900".parse().expect("valid gateway"),
            "203.0.113.51".parse().expect("valid external IP"),
        ));
        // establish Ok → renewal Err → re-establish Ok
        gateway
            .add_port_results
            .lock()
            .expect("lock add_port_results")
            .extend([Ok(()), Err("renewal lost".to_string()), Ok(())]);

        let discover_calls = Arc::new(AtomicUsize::new(0));
        let discoverer = CountingDiscoverer {
            gateway: Arc::clone(&gateway),
            discover_calls: Arc::clone(&discover_calls),
        };
        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            discoverer,
            PortMappingConfig {
                lease_duration_secs: 2,
                ..PortMappingConfig::default()
            },
            31023,
            shutdown.clone(),
            on_update,
        ));

        let events = wait_for_events(&events, 4).await;
        assert!(
            matches!(
                events.as_slice(),
                [
                    PortMappingEvent::Established { .. },
                    PortMappingEvent::Failed { .. },
                    PortMappingEvent::Removed { .. },
                    PortMappingEvent::Established { .. }
                ]
            ),
            "renewal failure should drop, clean up, and re-establish the mapping; got {:?}",
            events
        );
        assert_eq!(
            discover_calls.load(Ordering::SeqCst),
            2,
            "failed mapping must be re-established through a fresh discovery"
        );

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");

        let removed_ports = gateway
            .remove_port_calls
            .lock()
            .expect("lock remove_port_calls")
            .clone();
        assert_eq!(
            removed_ports,
            vec![31023, 31023],
            "stale mapping must be deleted after renewal failure and again on shutdown"
        );
    }

    /// Live smoke test for `just heavy-upnp` (requires `ANT_QUIC_LIVE_UPNP=1`
    /// and a real IGD on the LAN): discovery → mapping → cleanup on shutdown.
    #[tokio::test]
    #[ignore = "requires a real IGD/UPnP gateway on the LAN; run via `just heavy-upnp`"]
    async fn test_upnp_live_igd_mapping_lifecycle() {
        // Hold a real UDP port so the mapping targets a plausible listener.
        let socket =
            std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("bind UDP socket");
        let internal_port = socket.local_addr().expect("socket local addr").port();

        let shutdown = CancellationToken::new();
        let (events, on_update) = collect_events();

        let task = tokio::spawn(run_port_mapping_lifecycle(
            IgdGatewayDiscoverer,
            PortMappingConfig::default(),
            internal_port,
            shutdown.clone(),
            on_update,
        ));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let established_addr = loop {
            let current = events.lock().expect("lock events").clone();
            if let Some(addr) = current.iter().find_map(|event| match event {
                PortMappingEvent::Established { snapshot } => snapshot.external_addr,
                _ => None,
            }) {
                break addr;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no IGD established a mapping within 30s — is there a UPnP gateway on this LAN? events: {:?}",
                current
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert!(
            !established_addr.ip().is_unspecified(),
            "live IGD must report a concrete external address, got {established_addr}"
        );

        shutdown.cancel();
        task.await.expect("port-mapping task should exit cleanly");

        let final_events = events.lock().expect("lock events").clone();
        assert!(
            final_events
                .iter()
                .any(|event| matches!(event, PortMappingEvent::Removed { .. })),
            "graceful shutdown must remove the live mapping; got {:?}",
            final_events
        );
    }
}
