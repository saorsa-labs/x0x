// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! This host's own interface addresses: on-link checks for dial-back and
//! stable global IPv6 selection for PCP pinholes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::reachability::{ReachabilityScope, socket_addr_scope};

/// Non-loopback, specified IP addresses on this host's interfaces, plus the
/// default-route source address of each family.
pub(crate) fn interface_ips() -> Vec<IpAddr> {
    let fingerprint = crate::happy_eyeballs::NetworkFingerprint::current();
    let mut ips = os_interface_ips();
    ips.extend(fingerprint.ipv4_source().map(IpAddr::V4));
    ips.extend(fingerprint.ipv6_source().map(IpAddr::V6));
    let mut unique = Vec::with_capacity(ips.len());
    for ip in ips {
        let ip = ip.to_canonical();
        if !ip.is_loopback() && !ip.is_unspecified() && !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    unique
}

#[cfg(unix)]
fn os_interface_ips() -> Vec<IpAddr> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs only writes the list head; it is freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }
    let mut ips = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: `cursor` is a node of the list from getifaddrs, which stays
        // alive until freeifaddrs.
        let entry = unsafe { &*cursor };
        if !entry.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` is non-null and its family tag names the
            // concrete sockaddr type behind it.
            let family = i32::from(unsafe { (*entry.ifa_addr).sa_family });
            if family == libc::AF_INET {
                // SAFETY: AF_INET entries point at a sockaddr_in.
                let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                ips.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))));
            } else if family == libc::AF_INET6 {
                // SAFETY: AF_INET6 entries point at a sockaddr_in6.
                let sin6 = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in6) };
                ips.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
            }
        }
        cursor = entry.ifa_next;
    }
    // SAFETY: `head` came from a successful getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(head) };
    ips
}

#[cfg(not(unix))]
fn os_interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

fn is_global(ip: IpAddr) -> bool {
    socket_addr_scope(SocketAddr::new(ip, 0)) == Some(ReachabilityScope::Global)
}

/// Whether `a` and `b` share their first `bits` bits.
fn same_prefix(a: IpAddr, b: IpAddr, bits: u32) -> bool {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

/// This host's interface addresses, used to tell a same-host or on-link peer
/// from a genuinely remote one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LocalHostAddrs {
    ips: Vec<IpAddr>,
}

impl LocalHostAddrs {
    pub(crate) fn new(ips: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut unique = Vec::new();
        for ip in ips {
            let ip = ip.to_canonical();
            if !ip.is_loopback() && !ip.is_unspecified() && !unique.contains(&ip) {
                unique.push(ip);
            }
        }
        Self { ips: unique }
    }

    /// Interface addresses of this host plus any specific `bound` addresses.
    pub(crate) fn current(bound: impl IntoIterator<Item = SocketAddr>) -> Self {
        Self::new(
            interface_ips()
                .into_iter()
                .chain(bound.into_iter().map(|addr| addr.ip())),
        )
    }

    /// `ip` is one of our own addresses.
    pub(crate) fn is_same_host(&self, ip: IpAddr) -> bool {
        self.ips.contains(&ip.to_canonical())
    }

    /// `ip` shares a global IPv6 `/64` or a global IPv4 `/24` with us.
    pub(crate) fn is_on_link(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.ips.iter().any(|local| {
            let bits = if local.is_ipv4() { 24 } else { 64 };
            is_global(*local) && same_prefix(*local, ip, bits)
        })
    }

    /// Widest scope a peer at `remote` can vouch for: a same-host peer only
    /// for loopback, an on-link peer only for the local network.
    pub(crate) fn peer_scope(&self, remote: IpAddr) -> Option<ReachabilityScope> {
        let scope = socket_addr_scope(SocketAddr::new(remote, 0))?;
        let cap = if self.is_same_host(remote) {
            ReachabilityScope::Loopback
        } else if self.is_on_link(remote) {
            ReachabilityScope::LocalNetwork
        } else {
            ReachabilityScope::Global
        };
        Some(scope.min(cap))
    }
}

/// Global IPv6 addresses from Linux `/proc/net/if_inet6` that are neither
/// temporary, deprecated, tentative nor DAD-failed.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_if_inet6_stable_globals(content: &str) -> Vec<Ipv6Addr> {
    const IFA_F_TEMPORARY: u32 = 0x01;
    const IFA_F_DADFAILED: u32 = 0x08;
    const IFA_F_DEPRECATED: u32 = 0x20;
    const IFA_F_TENTATIVE: u32 = 0x40;
    const UNSTABLE: u32 = IFA_F_TEMPORARY | IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE;
    let mut out = Vec::new();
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
        let addr = Ipv6Addr::from(bits);
        if flags & UNSTABLE == 0 && is_global(IpAddr::V6(addr)) && !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

/// Stable (non-temporary, preferred) global IPv6 addresses on this host.
/// Empty where the platform does not expose address flags.
pub(crate) async fn stable_global_ipv6() -> Vec<Ipv6Addr> {
    #[cfg(target_os = "linux")]
    {
        tokio::fs::read_to_string("/proc/net/if_inet6")
            .await
            .map(|content| parse_if_inet6_stable_globals(&content))
            .unwrap_or_default()
    }
    #[cfg(all(target_os = "macos", feature = "network-discovery"))]
    {
        tokio::task::spawn_blocking(crate::candidate_discovery::macos::stable_global_ipv6_addresses)
            .await
            .unwrap_or_default()
    }
    #[cfg(not(any(
        target_os = "linux",
        all(target_os = "macos", feature = "network-discovery")
    )))]
    {
        Vec::new()
    }
}

/// Pick the pinhole client address: the route source when it is stable,
/// else a stable address on the route source's `/64`, else any stable
/// address, else the route source.
pub(crate) fn select_stable_ipv6(
    route_source: Option<Ipv6Addr>,
    stable: &[Ipv6Addr],
) -> Option<Ipv6Addr> {
    let stable: Vec<Ipv6Addr> = stable
        .iter()
        .copied()
        .filter(|addr| is_global(IpAddr::V6(*addr)))
        .collect();
    let Some(source) = route_source else {
        return stable.first().copied();
    };
    if stable.contains(&source) {
        return Some(source);
    }
    stable
        .iter()
        .find(|addr| same_prefix(IpAddr::V6(**addr), IpAddr::V6(source), 64))
        .or_else(|| stable.first())
        .copied()
        .or(Some(source))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn v6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn peer_scope_caps_same_host_and_on_link_peers() {
        let local = LocalHostAddrs::new([
            ip("2001:db8:1:2::10"),
            ip("203.0.113.10"),
            ip("192.168.1.10"),
            ip("127.0.0.1"),
        ]);
        assert_eq!(
            local.peer_scope(ip("2001:db8:1:2::10")),
            Some(ReachabilityScope::Loopback),
            "our own global address"
        );
        assert_eq!(
            local.peer_scope(ip("::ffff:203.0.113.10")),
            Some(ReachabilityScope::Loopback),
            "mapped form of our own IPv4"
        );
        assert_eq!(
            local.peer_scope(ip("2001:db8:1:2::99")),
            Some(ReachabilityScope::LocalNetwork),
            "same /64"
        );
        assert_eq!(
            local.peer_scope(ip("203.0.113.77")),
            Some(ReachabilityScope::LocalNetwork),
            "same global /24"
        );
        assert_eq!(
            local.peer_scope(ip("2001:db8:1:3::99")),
            Some(ReachabilityScope::Global)
        );
        assert_eq!(
            local.peer_scope(ip("198.51.100.7")),
            Some(ReachabilityScope::Global)
        );
        // A private /24 is not a global prefix; the peer's own scope applies.
        assert_eq!(
            local.peer_scope(ip("192.168.1.20")),
            Some(ReachabilityScope::LocalNetwork)
        );
        assert!(!local.is_same_host(ip("127.0.0.1")), "loopback is ignored");
    }

    #[test]
    fn if_inet6_keeps_only_stable_globals() {
        let content = "\
20010db8000100020000000000000010 02 40 00 80     eth0
20010db8000100020000000000000011 02 40 00 01     eth0
20010db8000100020000000000000012 02 40 00 20     eth0
20010db8000100020000000000000013 02 40 00 40     eth0
fe800000000000000000000000000001 02 40 20 80     eth0
00000000000000000000000000000001 01 80 10 80       lo
fd000000000000000000000000000001 02 40 00 80     eth0
garbage line
";
        assert_eq!(
            parse_if_inet6_stable_globals(content),
            vec![v6("2001:db8:1:2::10")]
        );
    }

    #[test]
    fn stable_ipv6_preferred_over_temporary_route_source() {
        let temporary = v6("2001:db8:1:2:aaaa:bbbb:cccc:dddd");
        let stable_same_prefix = v6("2001:db8:1:2::10");
        let stable_other = v6("2001:db8:9::10");
        assert_eq!(
            select_stable_ipv6(Some(temporary), &[stable_other, stable_same_prefix]),
            Some(stable_same_prefix)
        );
        assert_eq!(
            select_stable_ipv6(Some(temporary), &[stable_other]),
            Some(stable_other)
        );
        assert_eq!(
            select_stable_ipv6(Some(stable_other), &[stable_same_prefix, stable_other]),
            Some(stable_other),
            "a stable route source is kept"
        );
        assert_eq!(
            select_stable_ipv6(Some(temporary), &[]),
            Some(temporary),
            "fallback to the route source"
        );
        assert_eq!(select_stable_ipv6(None, &[]), None);
        assert_eq!(
            select_stable_ipv6(None, &[v6("fd00::1"), stable_other]),
            Some(stable_other)
        );
    }
}
