// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! `PREF64` / NAT64 IPv4-to-IPv6 address synthesis (RFC 6052, RFC 7050, RFC 8781).
//!
//! Enables IPv6-only hosts (such as mobile carriers with no default IPv4 route) to
//! reach IPv4-only known peers by discovering the local NAT64 prefix via Router
//! Advertisement `PREF64` options (RFC 8781 parser + [`Nat64PrefixCache::record_ra_option`]
//! ingestion API) or bounded `ipv4only.arpa` DNS64 lookup (RFC 7050), caching the
//! result per [`NetworkFingerprint`], and augmenting Happy Eyeballs direct dial
//! candidates with RFC 6052 IPv6 socket addresses.
//!
//! Per ADR-021 Phase 4C:
//! - Synthesis is on by default; opt out with `P2pConfigBuilder::nat64_synthesis(false)`.
//!   Dials that cannot benefit (non-global IPv4 targets, IPv6 targets, IPv4 or
//!   loopback binds, hosts with native IPv4) never resolve a prefix.
//! - Synthesis is never performed when the host has native IPv4 reachability or when
//!   the target peer already has a native IPv6 candidate.
//! - Original candidates are always retained alongside synthesized addresses so on-link
//!   IPv4 LAN and loopback reachability are never lost.
//! - Synthesis covers multi-candidate direct dials, single-address bootstrap and
//!   coordinator dials, and MASQUE relay dials. Automatic OS Router Advertisement
//!   socket listening is not implemented.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use thiserror::Error;
use tokio::sync::Notify;
use tracing::debug;

use crate::happy_eyeballs::NetworkFingerprint;

/// RFC 8781 Router Advertisement option type for `PREF64`.
pub const PREF64_RA_OPTION_TYPE: u8 = 38;

/// RFC 8781 Router Advertisement `PREF64` option length in 8-octet units (`16` bytes).
pub const PREF64_RA_OPTION_LEN_UNITS: u8 = 2;

/// RFC 7050 well-known domain used to probe DNS64 resolvers for the local NAT64 prefix.
pub const IPV4ONLY_ARPA: &str = "ipv4only.arpa";

/// RFC 7050 / RFC 8880 first well-known IPv4 address (`192.0.0.170`).
pub const RFC7050_WKA_1: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 170);

/// RFC 7050 / RFC 8880 second well-known IPv4 address (`192.0.0.171`).
pub const RFC7050_WKA_2: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 171);

/// Default bounded timeout for RFC 7050 `ipv4only.arpa` DNS64 discovery.
pub const DEFAULT_DNS64_DISCOVERY_TIMEOUT: Duration = Duration::from_millis(1500);

/// Default TTL for a DNS64-discovered NAT64 prefix (`10` minutes, matching RFC 8781 default).
pub const DEFAULT_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(600);

/// Default TTL for a negative discovery result (`60` seconds).
pub const DEFAULT_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum lifetime accepted from a Router Advertisement `PREF64` option (`65528` s per RFC 8781).
pub const MAX_RA_PREF64_LIFETIME: Duration = Duration::from_secs(65_528);

/// Standard RFC 6052 §2.2 NAT64 prefix lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Nat64PrefixLength {
    /// `/32` prefix (4 bytes).
    Len32,
    /// `/40` prefix (5 bytes).
    Len40,
    /// `/48` prefix (6 bytes).
    Len48,
    /// `/56` prefix (7 bytes).
    Len56,
    /// `/64` prefix (8 bytes).
    Len64,
    /// `/96` prefix (12 bytes; includes the RFC 6052 Well-Known Prefix `64:ff9b::/96`).
    Len96,
}

impl Nat64PrefixLength {
    /// All six RFC 6052 prefix lengths ordered from longest (`/96`) to shortest (`/32`).
    pub const ALL: [Self; 6] = [
        Self::Len96,
        Self::Len64,
        Self::Len56,
        Self::Len48,
        Self::Len40,
        Self::Len32,
    ];

    /// Construct from a bit count (`32`, `40`, `48`, `56`, `64`, or `96`).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            32 => Some(Self::Len32),
            40 => Some(Self::Len40),
            48 => Some(Self::Len48),
            56 => Some(Self::Len56),
            64 => Some(Self::Len64),
            96 => Some(Self::Len96),
            _ => None,
        }
    }

    /// Decode an RFC 8781 §4 3-bit Prefix Length Code (PLC).
    #[must_use]
    pub const fn from_rfc8781_plc(plc: u8) -> Option<Self> {
        match plc {
            0 => Some(Self::Len96),
            1 => Some(Self::Len64),
            2 => Some(Self::Len56),
            3 => Some(Self::Len48),
            4 => Some(Self::Len40),
            5 => Some(Self::Len32),
            _ => None,
        }
    }

    /// Encode as an RFC 8781 §4 3-bit Prefix Length Code (PLC).
    #[must_use]
    pub const fn to_rfc8781_plc(self) -> u8 {
        match self {
            Self::Len96 => 0,
            Self::Len64 => 1,
            Self::Len56 => 2,
            Self::Len48 => 3,
            Self::Len40 => 4,
            Self::Len32 => 5,
        }
    }

    /// Bit length of this prefix (`32`, `40`, `48`, `56`, `64`, or `96`).
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::Len32 => 32,
            Self::Len40 => 40,
            Self::Len48 => 48,
            Self::Len56 => 56,
            Self::Len64 => 64,
            Self::Len96 => 96,
        }
    }

    /// Byte length of this prefix (`4`, `5`, `6`, `7`, `8`, or `12`).
    #[must_use]
    pub const fn prefix_bytes(self) -> usize {
        (self.bits() / 8) as usize
    }
}

/// Errors produced while validating or discovering a NAT64 prefix.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Nat64Error {
    /// Prefix contains non-zero bits past its declared prefix length.
    #[error("NAT64 prefix has non-zero bits beyond /{0}")]
    NonZeroHostBits(u8),
    /// Prefix has a non-zero `u` octet (bits 64..71), violating RFC 6052 §2.2.
    #[error("NAT64 prefix has non-zero u-octet at byte 8 (RFC 6052 §2.2)")]
    NonZeroUOctet,
    /// Prefix fails RFC 6052 / RFC 7050 §3.1 safety checks (e.g. loopback, link-local, multicast).
    #[error("NAT64 prefix {0} is unsafe or reserved for synthesis")]
    UnsafePrefix(Ipv6Addr),
    /// RFC 8781 Router Advertisement `PREF64` option is malformed.
    #[error("malformed RFC 8781 PREF64 RA option: {0}")]
    MalformedRaOption(&'static str),
    /// `ipv4only.arpa` AAAA records yielded conflicting NAT64 prefixes.
    #[error("conflicting NAT64 prefixes discovered from ipv4only.arpa")]
    InconsistentPrefix,
    /// DNS64 discovery timed out before resolving `ipv4only.arpa`.
    #[error("NAT64 DNS64 discovery timed out")]
    DiscoveryTimeout,
    /// DNS64 resolution failed with an OS/resolver error.
    #[error("NAT64 DNS64 lookup failed: {0}")]
    LookupFailed(String),
}

/// Validated RFC 6052 NAT64 IPv6 prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nat64Prefix {
    bytes: [u8; 16],
    len: Nat64PrefixLength,
}

impl Nat64Prefix {
    /// RFC 6052 §2.1 Well-Known Prefix `64:ff9b::/96`.
    pub const WELL_KNOWN: Self = Self {
        bytes: [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        len: Nat64PrefixLength::Len96,
    };

    /// Validate and construct a NAT64 prefix.
    ///
    /// Enforces RFC 6052 §2.2 zero host bits and mandatory zero `u` octet at
    /// byte 8 (including for `/96`), and rejects reserved or non-synthesizable
    /// IPv6 ranges per RFC 7050 §3.1.
    pub fn new(network: Ipv6Addr, len: Nat64PrefixLength) -> Result<Self, Nat64Error> {
        let bytes = network.octets();
        let p = len.prefix_bytes();
        if bytes[p..].iter().any(|&b| b != 0) {
            return Err(Nat64Error::NonZeroHostBits(len.bits()));
        }
        if bytes[8] != 0 {
            return Err(Nat64Error::NonZeroUOctet);
        }
        if !is_safe_nat64_prefix(network) {
            return Err(Nat64Error::UnsafePrefix(network));
        }
        Ok(Self { bytes, len })
    }

    /// Whether this prefix is the RFC 6052 §2.1 Well-Known Prefix `64:ff9b::/96`.
    #[must_use]
    pub const fn is_well_known(&self) -> bool {
        matches!(self.len, Nat64PrefixLength::Len96)
            && self.bytes[0] == 0x00
            && self.bytes[1] == 0x64
            && self.bytes[2] == 0xff
            && self.bytes[3] == 0x9b
            && self.bytes[4] == 0
            && self.bytes[5] == 0
            && self.bytes[6] == 0
            && self.bytes[7] == 0
            && self.bytes[8] == 0
            && self.bytes[9] == 0
            && self.bytes[10] == 0
            && self.bytes[11] == 0
    }

    /// Network portion of this NAT64 prefix with all trailing bits zeroed.
    #[must_use]
    pub const fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from_bits(u128::from_be_bytes(self.bytes))
    }

    /// Prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> Nat64PrefixLength {
        self.len
    }

    /// Synthesize an RFC 6052 §2.2 IPv6 address embedding `ipv4`.
    #[must_use]
    pub fn synthesize_ipv4(&self, ipv4: Ipv4Addr) -> Ipv6Addr {
        let mut out = [0u8; 16];
        let v4 = ipv4.octets();
        let p = self.len.prefix_bytes();
        out[..p].copy_from_slice(&self.bytes[..p]);
        match self.len {
            Nat64PrefixLength::Len96 => {
                out[12..16].copy_from_slice(&v4);
            }
            Nat64PrefixLength::Len64 => {
                out[8] = 0;
                out[9..13].copy_from_slice(&v4);
            }
            Nat64PrefixLength::Len56 => {
                out[7] = v4[0];
                out[8] = 0;
                out[9..12].copy_from_slice(&v4[1..4]);
            }
            Nat64PrefixLength::Len48 => {
                out[6..8].copy_from_slice(&v4[0..2]);
                out[8] = 0;
                out[9..11].copy_from_slice(&v4[2..4]);
            }
            Nat64PrefixLength::Len40 => {
                out[5..8].copy_from_slice(&v4[0..3]);
                out[8] = 0;
                out[9] = v4[3];
            }
            Nat64PrefixLength::Len32 => {
                out[4..8].copy_from_slice(&v4);
                out[8] = 0;
            }
        }
        Ipv6Addr::from(out)
    }

    /// Synthesize an IPv6 socket address preserving the IPv4 target port.
    #[must_use]
    pub fn synthesize_socket_addr(&self, addr: SocketAddrV4) -> SocketAddrV6 {
        SocketAddrV6::new(self.synthesize_ipv4(*addr.ip()), addr.port(), 0, 0)
    }

    /// Extract the embedded IPv4 address if `addr` matches this RFC 6052 prefix
    /// (including mandatory zero `u` byte at octet 8 and zero suffix octets).
    #[must_use]
    pub fn extract_ipv4(&self, addr: Ipv6Addr) -> Option<Ipv4Addr> {
        let octets = addr.octets();
        let p = self.len.prefix_bytes();
        if octets[..p] != self.bytes[..p] || octets[8] != 0 {
            return None;
        }
        let v4 = match self.len {
            Nat64PrefixLength::Len96 => [octets[12], octets[13], octets[14], octets[15]],
            Nat64PrefixLength::Len64 => {
                if octets[13..16] != [0, 0, 0] {
                    return None;
                }
                [octets[9], octets[10], octets[11], octets[12]]
            }
            Nat64PrefixLength::Len56 => {
                if octets[12..16] != [0, 0, 0, 0] {
                    return None;
                }
                [octets[7], octets[9], octets[10], octets[11]]
            }
            Nat64PrefixLength::Len48 => {
                if octets[11..16] != [0, 0, 0, 0, 0] {
                    return None;
                }
                [octets[6], octets[7], octets[9], octets[10]]
            }
            Nat64PrefixLength::Len40 => {
                if octets[10..16] != [0, 0, 0, 0, 0, 0] {
                    return None;
                }
                [octets[5], octets[6], octets[7], octets[9]]
            }
            Nat64PrefixLength::Len32 => {
                if octets[9..16] != [0, 0, 0, 0, 0, 0, 0] {
                    return None;
                }
                [octets[4], octets[5], octets[6], octets[7]]
            }
        };
        Some(Ipv4Addr::from(v4))
    }
}

impl fmt::Display for Nat64Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.len.bits())
    }
}

/// Parsed RFC 8781 Router Advertisement `PREF64` option (Option Type 38).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pref64RaOption {
    /// Advertised NAT64 prefix.
    pub prefix: Nat64Prefix,
    /// Scaled lifetime in seconds (multiple of 8 s; `Duration::ZERO` withdraws the prefix).
    pub lifetime: Duration,
}

/// Parse a raw 16-byte RFC 8781 Router Advertisement `PREF64` option (Type 38).
///
/// Per RFC 8781 §4, any bits beyond the prefix length encoded in PLC are
/// masked to zero on receipt.
pub fn parse_pref64_ra_option(bytes: &[u8]) -> Result<Pref64RaOption, Nat64Error> {
    if bytes.len() != 16 {
        return Err(Nat64Error::MalformedRaOption(
            "PREF64 option must be exactly 16 bytes",
        ));
    }
    if bytes[0] != PREF64_RA_OPTION_TYPE {
        return Err(Nat64Error::MalformedRaOption(
            "unexpected ICMPv6 option type (expected 38)",
        ));
    }
    if bytes[1] != PREF64_RA_OPTION_LEN_UNITS {
        return Err(Nat64Error::MalformedRaOption(
            "PREF64 option length field must be 2",
        ));
    }
    let scaled_and_plc = u16::from_be_bytes([bytes[2], bytes[3]]);
    let plc = (scaled_and_plc & 0x0007) as u8;
    let scaled_lifetime = u64::from(scaled_and_plc >> 3);
    let prefix_len = Nat64PrefixLength::from_rfc8781_plc(plc)
        .ok_or(Nat64Error::MalformedRaOption("reserved PLC value (6 or 7)"))?;
    let mut prefix_octets = [0u8; 16];
    let p = prefix_len.prefix_bytes();
    prefix_octets[..p].copy_from_slice(&bytes[4..4 + p]);
    let prefix = Nat64Prefix::new(Ipv6Addr::from(prefix_octets), prefix_len)?;
    Ok(Pref64RaOption {
        prefix,
        lifetime: Duration::from_secs(scaled_lifetime * 8),
    })
}

/// Whether `prefix` is safe for RFC 6052 NAT64 address synthesis.
///
/// Rejects unspecified (`::`), loopback (`::1`), multicast (`ff00::/8`),
/// link-local (`fe80::/10`), deprecated site-local (`fec0::/10`),
/// IPv4-compatible (`::/96`), IPv4-mapped (`::ffff:0:0/96`), documentation
/// (`2001:db8::/32`), 6to4 (`2002::/16`), and Teredo (`2001::/32`).
#[must_use]
pub fn is_safe_nat64_prefix(prefix: Ipv6Addr) -> bool {
    let segs = prefix.segments();
    if prefix.is_unspecified() || prefix.is_loopback() || prefix.is_multicast() {
        return false;
    }
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    if (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return false;
    }
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        return false;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    if segs[0] == 0x2002 {
        return false;
    }
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    true
}

/// Whether `ip` is a globally routable IPv4 address eligible for Well-Known
/// Prefix (`64:ff9b::/96`) synthesis under RFC 6052 §3.1.
#[must_use]
pub fn is_globally_routable_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
    {
        return false;
    }
    if o[0] == 0 {
        return false;
    }
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    if o[0] == 198 && (o[1] & 0xfe) == 18 {
        return false;
    }
    if o[0] >= 240 {
        return false;
    }
    true
}

/// Whether `ip` is eligible for NAT64 synthesis under `prefix`.
///
/// Per RFC 6052 §3.1, the Well-Known Prefix (`64:ff9b::/96`) MUST NOT represent
/// non-global IPv4 addresses (RFC 1918 private, CGNAT `100.64/10`, `192.0.0/24`,
/// `198.18/15`, `240/4`, etc.). Network-specific prefixes exclude non-routable
/// local ranges (unspecified, loopback, link-local, multicast, broadcast).
#[must_use]
pub fn is_synthesizable_ipv4_for_prefix(ip: Ipv4Addr, prefix: Nat64Prefix) -> bool {
    if prefix.is_well_known() {
        is_globally_routable_ipv4(ip)
    } else {
        is_synthesizable_ipv4(ip)
    }
}

/// Whether `ip` is eligible for NAT64 synthesis with a network-specific prefix
/// (excludes unspecified, loopback, link-local, multicast, and broadcast).
#[must_use]
pub fn is_synthesizable_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast())
}

/// Extract a single consistent NAT64 prefix from AAAA records returned for
/// `ipv4only.arpa` (RFC 7050).
pub fn discover_prefix_from_aaaa_records(
    records: &[Ipv6Addr],
) -> Result<Option<Nat64Prefix>, Nat64Error> {
    if records.is_empty() {
        return Ok(None);
    }

    let mut matched: Option<Nat64Prefix> = None;
    for &addr in records {
        let mut candidate_for_record: Option<Nat64Prefix> = None;
        for len in Nat64PrefixLength::ALL {
            let mut prefix_octets = [0u8; 16];
            let p = len.prefix_bytes();
            prefix_octets[..p].copy_from_slice(&addr.octets()[..p]);
            let Ok(prefix) = Nat64Prefix::new(Ipv6Addr::from(prefix_octets), len) else {
                continue;
            };
            if let Some(embedded) = prefix.extract_ipv4(addr) {
                if embedded == RFC7050_WKA_1 || embedded == RFC7050_WKA_2 {
                    candidate_for_record = Some(prefix);
                    break;
                }
            }
        }
        if let Some(prefix) = candidate_for_record {
            if let Some(existing) = matched {
                if existing != prefix {
                    return Err(Nat64Error::InconsistentPrefix);
                }
            } else {
                matched = Some(prefix);
            }
        }
    }
    Ok(matched)
}

/// Discover the local NAT64 prefix via a bounded-timeout RFC 7050 DNS64 lookup
/// of `ipv4only.arpa`.
pub async fn discover_prefix_dns64(timeout: Duration) -> Result<Option<Nat64Prefix>, Nat64Error> {
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host((IPV4ONLY_ARPA, 0)))
        .await
        .map_err(|_| Nat64Error::DiscoveryTimeout)?
        .map_err(|e| Nat64Error::LookupFailed(e.to_string()))?;
    let aaaa_records: Vec<Ipv6Addr> = lookup
        .filter_map(|addr| match addr {
            SocketAddr::V6(v6) => Some(*v6.ip()),
            SocketAddr::V4(_) => None,
        })
        .collect();
    discover_prefix_from_aaaa_records(&aaaa_records)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixSource {
    Ra,
    Dns64,
}

#[derive(Debug, Clone, Copy)]
struct CachedNat64Entry {
    prefix: Option<Nat64Prefix>,
    source: PrefixSource,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct Nat64CacheState {
    fingerprint: Option<NetworkFingerprint>,
    entry: Option<CachedNat64Entry>,
    in_flight: Option<(NetworkFingerprint, Arc<Notify>)>,
}

struct InFlightGuard<'a> {
    state: &'a Mutex<Nat64CacheState>,
    fingerprint: NetworkFingerprint,
    notify: Arc<Notify>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.state.lock();
        if let Some((fp, ref active)) = guard.in_flight {
            if fp == self.fingerprint && Arc::ptr_eq(active, &self.notify) {
                guard.in_flight = None;
            }
        }
        self.notify.notify_waiters();
    }
}

/// Per-network cache of the discovered NAT64 prefix, keyed by
/// [`NetworkFingerprint`] (flushing automatically on interface/network change).
///
/// Enforces single-flight DNS64 discovery, RFC 8781 §5 precedence of RA-learned
/// prefixes over DNS64, prefix-scoped RA withdrawal, and stale-fingerprint
/// write rejection.
#[derive(Debug)]
pub struct Nat64PrefixCache {
    positive_ttl: Duration,
    negative_ttl: Duration,
    state: Mutex<Nat64CacheState>,
    #[cfg(test)]
    discovery_attempts: std::sync::atomic::AtomicUsize,
}

impl Default for Nat64PrefixCache {
    fn default() -> Self {
        Self::new(DEFAULT_POSITIVE_CACHE_TTL, DEFAULT_NEGATIVE_CACHE_TTL)
    }
}

impl Nat64PrefixCache {
    /// Create a cache with explicit positive and negative entry TTLs.
    #[must_use]
    pub fn new(positive_ttl: Duration, negative_ttl: Duration) -> Self {
        Self {
            positive_ttl,
            negative_ttl,
            state: Mutex::new(Nat64CacheState::default()),
            #[cfg(test)]
            discovery_attempts: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Number of DNS64 discoveries this cache has started (test-only probe).
    #[cfg(test)]
    pub(crate) fn discovery_attempts(&self) -> usize {
        self.discovery_attempts
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Look up the cached discovery outcome for `fingerprint` at `now`.
    ///
    /// Returns `None` on a cache miss or expiry, `Some(Some(prefix))` on a
    /// cached NAT64 prefix, and `Some(None)` on a cached negative result.
    #[must_use]
    pub fn get(
        &self,
        fingerprint: NetworkFingerprint,
        now: Instant,
    ) -> Option<Option<Nat64Prefix>> {
        let mut guard = self.state.lock();
        if guard.fingerprint != Some(fingerprint) {
            return None;
        }
        let entry = guard.entry?;
        if now < entry.expires_at {
            Some(entry.prefix)
        } else {
            guard.entry = None;
            None
        }
    }

    /// Forget the cached prefix and its network so the next dial
    /// rediscovers (network change, ADR-025). An in-flight discovery keeps
    /// its claim; its result stays keyed by the fingerprint it started on.
    pub fn invalidate(&self) {
        let mut guard = self.state.lock();
        guard.fingerprint = None;
        guard.entry = None;
    }

    /// Record an RFC 8781 Router Advertisement `PREF64` option for `fingerprint`.
    ///
    /// A zero lifetime withdraws the cached prefix only when it matches
    /// `option.prefix` (prefix-scoped withdrawal).
    pub fn record_ra_option(
        &self,
        fingerprint: NetworkFingerprint,
        option: Pref64RaOption,
        now: Instant,
    ) {
        let mut guard = self.state.lock();
        if option.lifetime.is_zero() {
            if guard.fingerprint == Some(fingerprint) {
                if let Some(existing) = guard.entry {
                    if existing.prefix == Some(option.prefix) {
                        guard.entry = Some(CachedNat64Entry {
                            prefix: None,
                            source: PrefixSource::Ra,
                            expires_at: now + self.negative_ttl,
                        });
                    }
                }
            }
            return;
        }
        guard.fingerprint = Some(fingerprint);
        let ttl = option.lifetime.min(MAX_RA_PREF64_LIFETIME);
        guard.entry = Some(CachedNat64Entry {
            prefix: Some(option.prefix),
            source: PrefixSource::Ra,
            expires_at: now + ttl,
        });
    }

    /// Record a DNS64 discovery result (`Some(prefix)` or negative `None`).
    ///
    /// Never overwrites a live RA-learned entry for the same network
    /// (RFC 8781 §5) and ignores writes for a stale fingerprint once another
    /// network has become active.
    pub fn record_discovery(
        &self,
        fingerprint: NetworkFingerprint,
        prefix: Option<Nat64Prefix>,
        now: Instant,
    ) {
        let mut guard = self.state.lock();
        if let Some((in_flight_fp, _)) = guard.in_flight {
            if in_flight_fp != fingerprint {
                return;
            }
        }
        if let Some(active_fp) = guard.fingerprint {
            if active_fp != fingerprint {
                if let Some(existing) = guard.entry {
                    if now < existing.expires_at {
                        return;
                    }
                }
            } else if let Some(existing) = guard.entry {
                if existing.source == PrefixSource::Ra
                    && existing.prefix.is_some()
                    && now < existing.expires_at
                {
                    return;
                }
            }
        }
        guard.fingerprint = Some(fingerprint);
        let ttl = if prefix.is_some() {
            self.positive_ttl
        } else {
            self.negative_ttl
        };
        guard.entry = Some(CachedNat64Entry {
            prefix,
            source: PrefixSource::Dns64,
            expires_at: now + ttl,
        });
    }

    fn record_single_flight_discovery(
        &self,
        fingerprint: NetworkFingerprint,
        notify: &Arc<Notify>,
        prefix: Option<Nat64Prefix>,
        now: Instant,
    ) {
        let mut guard = self.state.lock();
        let still_owner = matches!(
            &guard.in_flight,
            Some((in_flight_fp, in_flight_notify))
                if *in_flight_fp == fingerprint && Arc::ptr_eq(in_flight_notify, notify)
        );
        if !still_owner {
            return;
        }
        if guard.fingerprint == Some(fingerprint) {
            if let Some(existing) = guard.entry {
                if existing.source == PrefixSource::Ra
                    && existing.prefix.is_some()
                    && now < existing.expires_at
                {
                    return;
                }
            }
        }
        guard.fingerprint = Some(fingerprint);
        let ttl = if prefix.is_some() {
            self.positive_ttl
        } else {
            self.negative_ttl
        };
        guard.entry = Some(CachedNat64Entry {
            prefix,
            source: PrefixSource::Dns64,
            expires_at: now + ttl,
        });
    }

    /// Resolve the NAT64 prefix for `fingerprint`, using cached RA/DNS64 state
    /// first and falling back to single-flight bounded RFC 7050 DNS64 discovery
    /// ONLY when `fingerprint.is_ipv6_only()`.
    pub async fn resolve_for_fingerprint(
        &self,
        fingerprint: NetworkFingerprint,
        timeout: Duration,
    ) -> Option<Nat64Prefix> {
        self.resolve_with(fingerprint, timeout, || discover_prefix_dns64(timeout))
            .await
    }

    async fn resolve_with<F, Fut>(
        &self,
        fingerprint: NetworkFingerprint,
        timeout: Duration,
        discover: F,
    ) -> Option<Nat64Prefix>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Option<Nat64Prefix>, Nat64Error>>,
    {
        enum SingleFlightAction {
            Cached(Option<Nat64Prefix>),
            Wait(tokio::sync::futures::OwnedNotified),
            Lead(Arc<Notify>),
        }

        if !fingerprint.is_ipv6_only() || timeout.is_zero() {
            return None;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            let action = {
                let mut guard = self.state.lock();
                if guard.fingerprint == Some(fingerprint) {
                    if let Some(entry) = guard.entry {
                        if now < entry.expires_at {
                            SingleFlightAction::Cached(entry.prefix)
                        } else {
                            guard.entry = None;
                            if let Some((fp, ref notify)) = guard.in_flight {
                                if fp == fingerprint {
                                    SingleFlightAction::Wait(Arc::clone(notify).notified_owned())
                                } else {
                                    let notify = Arc::new(Notify::new());
                                    guard.in_flight = Some((fingerprint, Arc::clone(&notify)));
                                    guard.fingerprint = Some(fingerprint);
                                    guard.entry = None;
                                    SingleFlightAction::Lead(notify)
                                }
                            } else {
                                let notify = Arc::new(Notify::new());
                                guard.in_flight = Some((fingerprint, Arc::clone(&notify)));
                                SingleFlightAction::Lead(notify)
                            }
                        }
                    } else if let Some((fp, ref notify)) = guard.in_flight {
                        if fp == fingerprint {
                            SingleFlightAction::Wait(Arc::clone(notify).notified_owned())
                        } else {
                            let notify = Arc::new(Notify::new());
                            guard.in_flight = Some((fingerprint, Arc::clone(&notify)));
                            guard.fingerprint = Some(fingerprint);
                            guard.entry = None;
                            SingleFlightAction::Lead(notify)
                        }
                    } else {
                        let notify = Arc::new(Notify::new());
                        guard.in_flight = Some((fingerprint, Arc::clone(&notify)));
                        SingleFlightAction::Lead(notify)
                    }
                } else if let Some((fp, ref notify)) = guard.in_flight {
                    if fp == fingerprint {
                        SingleFlightAction::Wait(Arc::clone(notify).notified_owned())
                    } else {
                        let notify = Arc::new(Notify::new());
                        guard.in_flight = Some((fingerprint, Arc::clone(&notify)));
                        guard.fingerprint = Some(fingerprint);
                        guard.entry = None;
                        SingleFlightAction::Lead(notify)
                    }
                } else {
                    let notify = Arc::new(Notify::new());
                    guard.in_flight = Some((fingerprint, Arc::clone(&notify)));
                    guard.fingerprint = Some(fingerprint);
                    guard.entry = None;
                    SingleFlightAction::Lead(notify)
                }
            };
            match action {
                SingleFlightAction::Cached(prefix) => return prefix,
                SingleFlightAction::Lead(notify) => {
                    return self
                        .run_single_flight(fingerprint, notify, deadline, discover)
                        .await;
                }
                SingleFlightAction::Wait(notified) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return None;
                    }
                    if tokio::time::timeout(remaining, notified).await.is_err() {
                        return None;
                    }
                }
            }
        }
    }

    async fn run_single_flight<F, Fut>(
        &self,
        fingerprint: NetworkFingerprint,
        notify: Arc<Notify>,
        deadline: Instant,
        discover: F,
    ) -> Option<Nat64Prefix>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Option<Nat64Prefix>, Nat64Error>>,
    {
        let _guard = InFlightGuard {
            state: &self.state,
            fingerprint,
            notify: Arc::clone(&notify),
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        #[cfg(test)]
        self.discovery_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let discovered = match tokio::time::timeout(remaining, discover()).await {
            Ok(Ok(prefix)) => prefix,
            Ok(Err(err)) => {
                debug!("NAT64 DNS64 discovery failed on IPv6-only network: {err}");
                None
            }
            Err(_) => {
                debug!("NAT64 DNS64 discovery timed out within budget");
                None
            }
        };
        let now = Instant::now();
        self.record_single_flight_discovery(fingerprint, &notify, discovered, now);
        self.get(fingerprint, now).flatten()
    }
}

/// Apply ADR-021 Phase 4C NAT64 candidate augmentation rules.
///
/// - Never synthesizes when the host has native IPv4 reachability
///   (`!fingerprint.is_ipv6_only()`).
/// - Never synthesizes when `candidates` already contain any native IPv6 address.
/// - Always retains all original candidates (preserving on-link IPv4 LAN and
///   loopback reachability) and appends deduplicated synthesized IPv6 socket
///   addresses for eligible IPv4 candidates (enforcing RFC 6052 §3.1 for the
///   Well-Known Prefix).
/// - Returns `(augmented_candidates, synthesized_to_original)` so callers can
///   map any winning synthesized IPv6 socket address back to its canonical
///   IPv4 peer identity.
#[must_use]
pub fn augment_candidates(
    candidates: &[SocketAddr],
    fingerprint: NetworkFingerprint,
    prefix: Option<Nat64Prefix>,
) -> (Vec<SocketAddr>, HashMap<SocketAddr, SocketAddr>) {
    let mut out = candidates.to_vec();
    let mut reverse_map = HashMap::new();
    if !fingerprint.is_ipv6_only() || candidates.iter().any(SocketAddr::is_ipv6) {
        return (out, reverse_map);
    }
    let Some(prefix) = prefix else {
        return (out, reverse_map);
    };
    for &addr in candidates {
        if let SocketAddr::V4(v4) = addr {
            if is_synthesizable_ipv4_for_prefix(*v4.ip(), prefix) {
                let v6 = SocketAddr::V6(prefix.synthesize_socket_addr(v4));
                if !out.contains(&v6) {
                    out.push(v6);
                    reverse_map.insert(v6, addr);
                }
            }
        }
    }
    (out, reverse_map)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn rfc6052_all_six_prefix_lengths_synthesize_and_extract_round_trip() {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 33);
        let vectors: [(Ipv6Addr, Nat64PrefixLength, Ipv6Addr); 6] = [
            (
                "2001:db9::".parse().unwrap(),
                Nat64PrefixLength::Len32,
                "2001:db9:c000:221::".parse().unwrap(),
            ),
            (
                "2001:db9:100::".parse().unwrap(),
                Nat64PrefixLength::Len40,
                "2001:db9:1c0:2:21::".parse().unwrap(),
            ),
            (
                "2001:db9:122::".parse().unwrap(),
                Nat64PrefixLength::Len48,
                "2001:db9:122:c000:2:2100::".parse().unwrap(),
            ),
            (
                "2001:db9:122:300::".parse().unwrap(),
                Nat64PrefixLength::Len56,
                "2001:db9:122:3c0:0:221::".parse().unwrap(),
            ),
            (
                "2001:db9:122:344::".parse().unwrap(),
                Nat64PrefixLength::Len64,
                "2001:db9:122:344:c0:2:2100:0".parse().unwrap(),
            ),
            (
                "64:ff9b::".parse().unwrap(),
                Nat64PrefixLength::Len96,
                "64:ff9b::c000:221".parse().unwrap(),
            ),
        ];

        for (net, len, expected) in vectors {
            let prefix = Nat64Prefix::new(net, len).expect("valid prefix");
            let synth = prefix.synthesize_ipv4(ipv4);
            assert_eq!(synth, expected, "synthesis mismatch for {prefix}");
            assert_eq!(
                prefix.extract_ipv4(synth),
                Some(ipv4),
                "extract mismatch for {prefix}"
            );
            let mut bad_u = synth.octets();
            bad_u[8] = 0x01;
            assert_eq!(prefix.extract_ipv4(Ipv6Addr::from(bad_u)), None);
        }
    }

    #[test]
    fn prefix_validation_rejects_host_bits_non_zero_u_octet_and_unsafe_ranges() {
        assert_eq!(
            Nat64Prefix::new("64:ff9b::1".parse().unwrap(), Nat64PrefixLength::Len96),
            Err(Nat64Error::NonZeroHostBits(96))
        );
        assert_eq!(
            Nat64Prefix::new(
                "2001:db9::ff00:0:0:0".parse().unwrap(),
                Nat64PrefixLength::Len96
            ),
            Err(Nat64Error::NonZeroUOctet)
        );
        for unsafe_net in [
            "::",
            "fe80::",
            "fec0::",
            "ff02::",
            "::ffff:0:0",
            "2001:db8::",
            "2002:c000:201::",
            "2001:0:4136::",
        ] {
            let addr: Ipv6Addr = unsafe_net.parse().unwrap();
            assert!(
                matches!(
                    Nat64Prefix::new(addr, Nat64PrefixLength::Len96),
                    Err(Nat64Error::UnsafePrefix(_))
                ),
                "expected UnsafePrefix for {unsafe_net}"
            );
        }
    }

    #[test]
    fn rfc8781_pref64_ra_option_parses_all_six_plcs_and_rejects_malformed() {
        let cases: [(u8, Nat64PrefixLength, [u8; 12], Ipv6Addr); 6] = [
            (
                0,
                Nat64PrefixLength::Len96,
                [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0],
                "64:ff9b::".parse().unwrap(),
            ),
            (
                1,
                Nat64PrefixLength::Len64,
                [
                    0x20, 0x01, 0x0d, 0xb9, 0x01, 0x22, 0x03, 0x44, 0xde, 0xad, 0xbe, 0xef,
                ],
                "2001:db9:122:344::".parse().unwrap(),
            ),
            (
                2,
                Nat64PrefixLength::Len56,
                [
                    0x20, 0x01, 0x0d, 0xb9, 0x01, 0x22, 0x03, 0xff, 0xff, 0, 0, 0,
                ],
                "2001:db9:122:300::".parse().unwrap(),
            ),
            (
                3,
                Nat64PrefixLength::Len48,
                [0x20, 0x01, 0x0d, 0xb9, 0x01, 0x22, 0xff, 0xff, 0, 0, 0, 0],
                "2001:db9:122::".parse().unwrap(),
            ),
            (
                4,
                Nat64PrefixLength::Len40,
                [0x20, 0x01, 0x0d, 0xb9, 0x01, 0xff, 0, 0, 0, 0, 0, 0],
                "2001:db9:100::".parse().unwrap(),
            ),
            (
                5,
                Nat64PrefixLength::Len32,
                [0x20, 0x01, 0x0d, 0xb9, 0xff, 0xff, 0, 0, 0, 0, 0, 0],
                "2001:db9::".parse().unwrap(),
            ),
        ];

        for (plc, expected_len, prefix_field, expected_net) in cases {
            let mut raw = [0u8; 16];
            raw[0] = PREF64_RA_OPTION_TYPE;
            raw[1] = PREF64_RA_OPTION_LEN_UNITS;
            let scaled_and_plc = (75u16 << 3) | u16::from(plc);
            raw[2..4].copy_from_slice(&scaled_and_plc.to_be_bytes());
            raw[4..16].copy_from_slice(&prefix_field);
            let opt = parse_pref64_ra_option(&raw).expect("valid RA");
            assert_eq!(opt.prefix.prefix_len(), expected_len);
            assert_eq!(opt.prefix.network(), expected_net);
            assert_eq!(opt.lifetime, Duration::from_secs(600));
        }

        let mut zero_lifetime = [0u8; 16];
        zero_lifetime[0] = PREF64_RA_OPTION_TYPE;
        zero_lifetime[1] = PREF64_RA_OPTION_LEN_UNITS;
        zero_lifetime[4..8].copy_from_slice(&[0x00, 0x64, 0xff, 0x9b]);
        let opt0 = parse_pref64_ra_option(&zero_lifetime).expect("lifetime 0 valid");
        assert_eq!(opt0.lifetime, Duration::ZERO);
        assert_eq!(opt0.prefix, Nat64Prefix::WELL_KNOWN);

        for reserved_plc in [6u16, 7u16] {
            let mut bad = zero_lifetime;
            bad[2..4].copy_from_slice(&((10u16 << 3) | reserved_plc).to_be_bytes());
            assert!(matches!(
                parse_pref64_ra_option(&bad),
                Err(Nat64Error::MalformedRaOption(_))
            ));
        }

        let mut wrong_type = zero_lifetime;
        wrong_type[0] = 37;
        assert!(matches!(
            parse_pref64_ra_option(&wrong_type),
            Err(Nat64Error::MalformedRaOption(_))
        ));

        let mut wrong_len_field = zero_lifetime;
        wrong_len_field[1] = 3;
        assert!(matches!(
            parse_pref64_ra_option(&wrong_len_field),
            Err(Nat64Error::MalformedRaOption(_))
        ));

        assert!(matches!(
            parse_pref64_ra_option(&zero_lifetime[..12]),
            Err(Nat64Error::MalformedRaOption(_))
        ));
    }

    #[test]
    fn rfc7050_ipv4only_arpa_discovery_handles_consistent_and_conflicting_records() {
        let wkp = Nat64Prefix::WELL_KNOWN;
        let records = [
            wkp.synthesize_ipv4(RFC7050_WKA_1),
            wkp.synthesize_ipv4(RFC7050_WKA_2),
        ];
        assert_eq!(discover_prefix_from_aaaa_records(&records), Ok(Some(wkp)));

        let isp64 = Nat64Prefix::new(
            "2001:db9:abcd:1234::".parse().unwrap(),
            Nat64PrefixLength::Len64,
        )
        .unwrap();
        let records64 = [
            isp64.synthesize_ipv4(RFC7050_WKA_1),
            isp64.synthesize_ipv4(RFC7050_WKA_2),
        ];
        assert_eq!(
            discover_prefix_from_aaaa_records(&records64),
            Ok(Some(isp64))
        );

        let conflicting = [
            wkp.synthesize_ipv4(RFC7050_WKA_1),
            isp64.synthesize_ipv4(RFC7050_WKA_2),
        ];
        assert_eq!(
            discover_prefix_from_aaaa_records(&conflicting),
            Err(Nat64Error::InconsistentPrefix)
        );

        assert_eq!(discover_prefix_from_aaaa_records(&[]), Ok(None));
    }

    #[test]
    fn augment_candidates_enforces_rfc6052_wkp_private_rule_and_preserves_originals() {
        let v6_only = NetworkFingerprint::new(None, Some("2001:db9::1".parse().unwrap()));
        let dual_stack = NetworkFingerprint::new(
            Some(Ipv4Addr::new(198, 51, 100, 10)),
            Some("2001:db9::1".parse().unwrap()),
        );
        let v4_only = NetworkFingerprint::new(Some(Ipv4Addr::new(198, 51, 100, 10)), None);

        let public_v4: SocketAddr = "93.184.216.34:5483".parse().unwrap();
        let lan_v4: SocketAddr = "192.168.1.9:5483".parse().unwrap();
        let cgnat_v4: SocketAddr = "100.64.0.1:5483".parse().unwrap();
        let loopback_v4: SocketAddr = "127.0.0.1:5483".parse().unwrap();
        let peer_v6: SocketAddr = "[2001:db9::99]:5483".parse().unwrap();
        let wkp = Some(Nat64Prefix::WELL_KNOWN);

        let (ds_out, ds_map) = augment_candidates(&[public_v4], dual_stack, wkp);
        assert_eq!(ds_out, vec![public_v4]);
        assert!(ds_map.is_empty());

        let (v4_out, v4_map) = augment_candidates(&[public_v4], v4_only, wkp);
        assert_eq!(v4_out, vec![public_v4]);
        assert!(v4_map.is_empty());

        let (native6_out, native6_map) = augment_candidates(&[public_v4, peer_v6], v6_only, wkp);
        assert_eq!(native6_out, vec![public_v4, peer_v6]);
        assert!(native6_map.is_empty());

        let (wkp_out, wkp_map) =
            augment_candidates(&[public_v4, lan_v4, cgnat_v4, loopback_v4], v6_only, wkp);
        let expected_v6: SocketAddr = "[64:ff9b::5db8:d822]:5483".parse().unwrap();
        assert_eq!(
            wkp_out,
            vec![public_v4, lan_v4, cgnat_v4, loopback_v4, expected_v6]
        );
        assert_eq!(wkp_map.get(&expected_v6), Some(&public_v4));
        assert_eq!(wkp_map.len(), 1);

        let nsp = Some(
            Nat64Prefix::new("2001:db9:122::".parse().unwrap(), Nat64PrefixLength::Len96).unwrap(),
        );
        let (nsp_out, nsp_map) = augment_candidates(&[lan_v4, loopback_v4], v6_only, nsp);
        let expected_lan_v6: SocketAddr = "[2001:db9:122::c0a8:109]:5483".parse().unwrap();
        assert_eq!(nsp_out, vec![lan_v4, loopback_v4, expected_lan_v6]);
        assert_eq!(nsp_map.get(&expected_lan_v6), Some(&lan_v4));
    }

    #[test]
    fn nat64_cache_invalidate_forgets_prefix_and_network() {
        let cache = Nat64PrefixCache::new(Duration::from_secs(60), Duration::from_secs(10));
        let net = NetworkFingerprint::new(None, Some("2001:db9::1".parse().unwrap()));
        let t0 = Instant::now();
        cache.record_discovery(net, Some(Nat64Prefix::WELL_KNOWN), t0);
        assert_eq!(cache.get(net, t0), Some(Some(Nat64Prefix::WELL_KNOWN)));
        cache.invalidate();
        assert_eq!(cache.get(net, t0), None);
        cache.record_discovery(net, None, t0);
        assert_eq!(
            cache.get(net, t0),
            Some(None),
            "usable again after invalidate"
        );
    }

    #[test]
    fn nat64_cache_enforces_network_flush_ra_precedence_and_prefix_scoped_withdrawal() {
        let cache = Nat64PrefixCache::new(Duration::from_secs(60), Duration::from_secs(10));
        let net_a = NetworkFingerprint::new(None, Some("2001:db9::1".parse().unwrap()));
        let net_b = NetworkFingerprint::new(None, Some("2001:db9::2".parse().unwrap()));
        let nsp =
            Nat64Prefix::new("2001:db9:1::".parse().unwrap(), Nat64PrefixLength::Len96).unwrap();
        let t0 = Instant::now();

        cache.record_ra_option(
            net_a,
            Pref64RaOption {
                prefix: Nat64Prefix::WELL_KNOWN,
                lifetime: Duration::from_secs(120),
            },
            t0,
        );
        assert_eq!(cache.get(net_a, t0), Some(Some(Nat64Prefix::WELL_KNOWN)));
        assert_eq!(cache.get(net_b, t0), None);
        assert_eq!(cache.get(net_a, t0 + Duration::from_secs(121)), None);

        cache.record_ra_option(
            net_a,
            Pref64RaOption {
                prefix: Nat64Prefix::WELL_KNOWN,
                lifetime: Duration::from_secs(120),
            },
            t0,
        );
        cache.record_discovery(net_a, Some(nsp), t0);
        assert_eq!(cache.get(net_a, t0), Some(Some(Nat64Prefix::WELL_KNOWN)));

        cache.record_discovery(net_b, Some(nsp), t0);
        assert_eq!(cache.get(net_a, t0), Some(Some(Nat64Prefix::WELL_KNOWN)));

        cache.record_ra_option(
            net_a,
            Pref64RaOption {
                prefix: nsp,
                lifetime: Duration::ZERO,
            },
            t0,
        );
        assert_eq!(cache.get(net_a, t0), Some(Some(Nat64Prefix::WELL_KNOWN)));

        cache.record_ra_option(
            net_a,
            Pref64RaOption {
                prefix: Nat64Prefix::WELL_KNOWN,
                lifetime: Duration::ZERO,
            },
            t0,
        );
        assert_eq!(cache.get(net_a, t0), Some(None));
    }

    #[tokio::test]
    async fn nat64_cache_single_flight_deduplicates_concurrent_discovery() {
        let cache = Arc::new(Nat64PrefixCache::default());
        let fp = NetworkFingerprint::new(None, Some("2001:db9::1".parse().unwrap()));
        let calls = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..6 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            handles.push(tokio::spawn(async move {
                cache
                    .resolve_with(fp, Duration::from_secs(2), || {
                        let calls = Arc::clone(&calls);
                        async move {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            Ok(Some(Nat64Prefix::WELL_KNOWN))
                        }
                    })
                    .await
            }));
        }

        for h in handles {
            assert_eq!(h.await.expect("join"), Some(Nat64Prefix::WELL_KNOWN));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.discovery_attempts(), 1);
    }

    #[tokio::test]
    async fn nat64_cache_network_switch_interleaving_rejects_stale_leader() {
        let cache = Arc::new(Nat64PrefixCache::new(
            Duration::from_secs(60),
            Duration::from_secs(30),
        ));
        let net_a = NetworkFingerprint::new(None, Some("2001:db9::a".parse().unwrap()));
        let net_b = NetworkFingerprint::new(None, Some("2001:db9::b".parse().unwrap()));
        let prefix_b =
            Nat64Prefix::new("2001:db9:b::".parse().unwrap(), Nat64PrefixLength::Len96).unwrap();

        let a_started = Arc::new(Notify::new());
        let a_release = Arc::new(Notify::new());
        let b_started = Arc::new(Notify::new());
        let b_release = Arc::new(Notify::new());

        let task_a = {
            let cache = Arc::clone(&cache);
            let a_started = Arc::clone(&a_started);
            let a_release = Arc::clone(&a_release);
            tokio::spawn(async move {
                cache
                    .resolve_with(net_a, Duration::from_secs(2), || async move {
                        a_started.notify_one();
                        a_release.notified().await;
                        Ok(Some(Nat64Prefix::WELL_KNOWN))
                    })
                    .await
            })
        };
        a_started.notified().await;

        let task_b = {
            let cache = Arc::clone(&cache);
            let b_started = Arc::clone(&b_started);
            let b_release = Arc::clone(&b_release);
            tokio::spawn(async move {
                cache
                    .resolve_with(net_b, Duration::from_secs(2), || async move {
                        b_started.notify_one();
                        b_release.notified().await;
                        Ok(Some(prefix_b))
                    })
                    .await
            })
        };
        b_started.notified().await;

        a_release.notify_one();
        assert_eq!(task_a.await.expect("join a"), None);

        b_release.notify_one();
        assert_eq!(task_b.await.expect("join b"), Some(prefix_b));
        assert_eq!(cache.get(net_b, Instant::now()), Some(Some(prefix_b)));
        assert_eq!(cache.get(net_a, Instant::now()), None);
    }

    #[tokio::test]
    async fn nat64_cache_cancelled_leader_promotes_waiter() {
        let cache = Arc::new(Nat64PrefixCache::default());
        let fp = NetworkFingerprint::new(None, Some("2001:db9::c".parse().unwrap()));
        let leader_started = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));

        let leader = {
            let cache = Arc::clone(&cache);
            let leader_started = Arc::clone(&leader_started);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                cache
                    .resolve_with(fp, Duration::from_secs(2), || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        leader_started.notify_one();
                        std::future::pending::<Result<Option<Nat64Prefix>, Nat64Error>>().await
                    })
                    .await
            })
        };
        leader_started.notified().await;

        let waiter = {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            tokio::spawn(async move {
                cache
                    .resolve_with(fp, Duration::from_secs(2), || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(Some(Nat64Prefix::WELL_KNOWN))
                    })
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();
        let _ = leader.await;

        assert_eq!(
            waiter.await.expect("join waiter"),
            Some(Nat64Prefix::WELL_KNOWN)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn nat64_cache_waiter_budget_expiry_does_not_cancel_leader() {
        let cache = Arc::new(Nat64PrefixCache::default());
        let fp = NetworkFingerprint::new(None, Some("2001:db9::d".parse().unwrap()));
        let leader_started = Arc::new(Notify::new());
        let leader_release = Arc::new(Notify::new());

        let leader = {
            let cache = Arc::clone(&cache);
            let leader_started = Arc::clone(&leader_started);
            let leader_release = Arc::clone(&leader_release);
            tokio::spawn(async move {
                cache
                    .resolve_with(fp, Duration::from_secs(2), || async move {
                        leader_started.notify_one();
                        leader_release.notified().await;
                        Ok(Some(Nat64Prefix::WELL_KNOWN))
                    })
                    .await
            })
        };
        leader_started.notified().await;

        let waiter_result = cache
            .resolve_with(fp, Duration::from_millis(30), || async {
                unreachable!("waiter must not start a duplicate discovery")
            })
            .await;
        assert_eq!(waiter_result, None);

        leader_release.notify_one();
        assert_eq!(
            leader.await.expect("join leader"),
            Some(Nat64Prefix::WELL_KNOWN)
        );
        assert_eq!(
            cache.get(fp, Instant::now()),
            Some(Some(Nat64Prefix::WELL_KNOWN))
        );
    }

    #[tokio::test]
    async fn nat64_cache_timeout_negative_caches_blackholed_resolver() {
        let cache = Arc::new(Nat64PrefixCache::new(
            Duration::from_secs(60),
            Duration::from_secs(30),
        ));
        let fp = NetworkFingerprint::new(None, Some("2001:db9::e".parse().unwrap()));
        let calls = Arc::new(AtomicUsize::new(0));

        let first = cache
            .resolve_with(fp, Duration::from_millis(25), || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(Some(Nat64Prefix::WELL_KNOWN))
                }
            })
            .await;
        assert_eq!(first, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let second = cache
            .resolve_with(fp, Duration::from_millis(25), || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Some(Nat64Prefix::WELL_KNOWN))
                }
            })
            .await;
        assert_eq!(second, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
