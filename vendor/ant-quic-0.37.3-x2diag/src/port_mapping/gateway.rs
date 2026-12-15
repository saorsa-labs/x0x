//! Default-gateway discovery for PCP and NAT-PMP.
//!
//! The parsers are pure so they are unit-tested on every platform; only the
//! OS-specific reading is gated.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

/// Default next hops. `ipv6` carries a scope id for link-local routers; its
/// port is unused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DefaultGateways {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<SocketAddrV6>,
}

const RTF_UP: u32 = 0x1;
const RTF_GATEWAY: u32 = 0x2;

/// Parse `/proc/net/route` and return the lowest-metric IPv4 default gateway.
///
/// Addresses are printed as the raw in-memory `__be32`, so native-endian
/// bytes recover network order on any host.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_net_route(contents: &str) -> Option<Ipv4Addr> {
    contents
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
                return None;
            }
            let flags = u32::from_str_radix(fields[3], 16).ok()?;
            if flags & (RTF_UP | RTF_GATEWAY) != (RTF_UP | RTF_GATEWAY) {
                return None;
            }
            let raw = u32::from_str_radix(fields[2], 16).ok()?;
            let gateway = Ipv4Addr::from(raw.to_ne_bytes());
            if gateway.is_unspecified() {
                return None;
            }
            let metric: u32 = fields[6].parse().ok()?;
            Some((metric, gateway))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

fn parse_hex_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        let pair = hex.get(index * 2..index * 2 + 2)?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(Ipv6Addr::from(bytes))
}

/// Parse `/proc/net/ipv6_route` and return the lowest-metric IPv6 default
/// next hop with its interface name.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_net_ipv6_route(contents: &str) -> Option<(Ipv6Addr, String)> {
    contents
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 || fields[1] != "00" || fields[9] == "lo" {
                return None;
            }
            if !parse_hex_ipv6(fields[0])?.is_unspecified() {
                return None;
            }
            let next_hop = parse_hex_ipv6(fields[4])?;
            if next_hop.is_unspecified() {
                return None;
            }
            let flags = u32::from_str_radix(fields[8], 16).ok()?;
            if flags & RTF_UP == 0 {
                return None;
            }
            let metric = u32::from_str_radix(fields[5], 16).ok()?;
            Some((metric, next_hop, fields[9].to_string()))
        })
        .min_by_key(|(metric, _, _)| *metric)
        .map(|(_, next_hop, iface)| (next_hop, iface))
}

/// Parse macOS `route -n get [-inet6] default` output into the gateway and
/// its interface (from a `%scope` suffix or the `interface:` line).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_route_get_default(output: &str) -> Option<(IpAddr, Option<String>)> {
    let mut gateway = None;
    let mut interface = None;
    for line in output.lines() {
        let Some((key, value)) = line.trim().split_once(':') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "gateway" => {
                let (addr, scope) = match value.split_once('%') {
                    Some((addr, scope)) => (addr, Some(scope.to_string())),
                    None => (value, None),
                };
                // `link#N` gateways (point-to-point defaults) are not routers.
                gateway = addr.parse::<IpAddr>().ok().map(|ip| (ip, scope));
            }
            "interface" if !value.is_empty() => interface = Some(value.to_string()),
            _ => {}
        }
    }
    let (ip, scope) = gateway?;
    if ip.is_unspecified() {
        return None;
    }
    Some((ip, scope.or(interface)))
}

/// Link-local next hops are unusable without their interface scope.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn scoped_ipv6_gateway(ip: Ipv6Addr, interface: Option<&str>) -> Option<SocketAddrV6> {
    let link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
    if !link_local {
        return Some(SocketAddrV6::new(ip, 0, 0, 0));
    }
    let scope_id = interface.map(interface_index).unwrap_or(0);
    (scope_id != 0).then(|| SocketAddrV6::new(ip, 0, 0, scope_id))
}

#[cfg(unix)]
fn interface_index(name: &str) -> u32 {
    match std::ffi::CString::new(name) {
        // SAFETY: `c_name` is a valid NUL-terminated string that outlives the call.
        Ok(c_name) => unsafe { libc::if_nametoindex(c_name.as_ptr()) },
        Err(_) => 0,
    }
}

#[cfg(not(unix))]
fn interface_index(_name: &str) -> u32 {
    0
}

/// Discover default gateways for PCP/NAT-PMP. Returns empty on unsupported
/// platforms so UPnP IGD still runs.
pub(crate) async fn discover_default_gateways() -> DefaultGateways {
    #[cfg(target_os = "linux")]
    {
        let ipv4 = tokio::fs::read_to_string("/proc/net/route")
            .await
            .ok()
            .and_then(|contents| parse_proc_net_route(&contents));
        let ipv6 = tokio::fs::read_to_string("/proc/net/ipv6_route")
            .await
            .ok()
            .and_then(|contents| parse_proc_net_ipv6_route(&contents))
            .and_then(|(ip, iface)| scoped_ipv6_gateway(ip, Some(&iface)));
        DefaultGateways { ipv4, ipv6 }
    }
    #[cfg(target_os = "macos")]
    {
        let ipv4 =
            route_get_default(&["-n", "get", "default"])
                .await
                .and_then(|(ip, _)| match ip {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                });
        let ipv6 = route_get_default(&["-n", "get", "-inet6", "default"])
            .await
            .and_then(|(ip, iface)| match ip {
                IpAddr::V6(v6) => scoped_ipv6_gateway(v6, iface.as_deref()),
                IpAddr::V4(_) => None,
            });
        DefaultGateways { ipv4, ipv6 }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        DefaultGateways::default()
    }
}

/// Runs once per port-mapping task, never on a packet path; the timeout and
/// `kill_on_drop` bound a hung `route`.
#[cfg(target_os = "macos")]
async fn route_get_default(args: &[&str]) -> Option<(IpAddr, Option<String>)> {
    let child = tokio::process::Command::new("/sbin/route")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(std::time::Duration::from_secs(2), child)
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_route_get_default(&String::from_utf8_lossy(&output.stdout))
}

/// Client address for an IPv6 pinhole: a stable global address when the
/// host has one, so temporary-address rotation does not orphan the
/// pinhole; otherwise the default-route source.
pub(crate) async fn determine_global_ipv6() -> Option<Ipv6Addr> {
    let route_source = default_route_global_ipv6().await;
    let stable = crate::host_addrs::stable_global_ipv6().await;
    crate::host_addrs::select_stable_ipv6(route_source, &stable)
}

/// The source address the kernel would pick toward the IPv6 internet.
/// `connect` on UDP sends nothing.
async fn default_route_global_ipv6() -> Option<Ipv6Addr> {
    let probe = tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
        .await
        .ok()?;
    let target = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
        53,
    );
    probe.connect(target).await.ok()?;
    let local = probe.local_addr().ok()?;
    match local.ip() {
        IpAddr::V6(v6) if super::is_globally_routable_advertise_address(local) => Some(v6),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROC_NET_ROUTE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";

    #[test]
    fn proc_net_route_picks_lowest_metric_default() {
        assert_eq!(
            parse_proc_net_route(PROC_NET_ROUTE),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn proc_net_route_ignores_non_default_and_down_routes() {
        let only_subnet = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
";
        assert_eq!(parse_proc_net_route(only_subnet), None);
        let down = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0002\t0\t0\t100\t00000000\t0\t0\t0
";
        assert_eq!(parse_proc_net_route(down), None);
        assert_eq!(parse_proc_net_route(""), None);
        assert_eq!(parse_proc_net_route("garbage\nnot a route\n"), None);
    }

    const PROC_NET_IPV6_ROUTE: &str = "\
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003    wlan0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000100 00000001 00000000 00450003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";

    #[test]
    fn proc_net_ipv6_route_picks_lowest_metric_default_next_hop() {
        let (next_hop, iface) =
            parse_proc_net_ipv6_route(PROC_NET_IPV6_ROUTE).expect("default route");
        assert_eq!(next_hop, "fe80::2".parse::<Ipv6Addr>().expect("v6"));
        assert_eq!(iface, "eth0");
    }

    #[test]
    fn proc_net_ipv6_route_ignores_unreachable_and_prefix_routes() {
        let no_default = "\
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";
        assert_eq!(parse_proc_net_ipv6_route(no_default), None);
        assert_eq!(parse_proc_net_ipv6_route("short line"), None);
    }

    #[test]
    fn route_get_default_parses_ipv4_and_scoped_ipv6() {
        let v4 = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.254\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n";
        assert_eq!(
            parse_route_get_default(v4),
            Some((
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 254)),
                Some("en0".to_string())
            ))
        );

        let v6 =
            "   route to: ::\ndestination: default\n    gateway: fe80::1%en1\n  interface: en1\n";
        assert_eq!(
            parse_route_get_default(v6),
            Some((
                "fe80::1".parse::<IpAddr>().expect("v6"),
                Some("en1".to_string())
            ))
        );

        let link_only = "   route to: default\n    gateway: link#17\n  interface: utun3\n";
        assert_eq!(parse_route_get_default(link_only), None);
        assert_eq!(
            parse_route_get_default("route: writing to routing socket: not in table"),
            None
        );
    }

    #[test]
    fn global_ipv6_gateway_needs_no_scope_and_unknown_link_local_is_dropped() {
        let global: Ipv6Addr = "2001:db8::1".parse().expect("v6");
        assert_eq!(
            scoped_ipv6_gateway(global, None),
            Some(SocketAddrV6::new(global, 0, 0, 0))
        );
        let link_local: Ipv6Addr = "fe80::1".parse().expect("v6");
        assert_eq!(
            scoped_ipv6_gateway(link_local, Some("no-such-interface-xyz")),
            None
        );
    }
}
