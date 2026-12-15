// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! `PREF64`/NAT64 resolution for single-address dials: known-peer/bootstrap
//! direct dials, coordinator pre-dials and MASQUE relay dials (ADR-021 Phase 4C).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use super::{
    EndpointError, HappyEyeballsConfig, P2pEndpoint, PeerConnection, PeerId,
    PendingDirectConnection, TransportAddr, happy_eyeballs,
};

/// Stagger allowance for the two-candidate (IPv4 + synthesized IPv6) race.
const NAT64_RACE_STAGGER: Duration = Duration::from_millis(250);

/// A synthesized IPv6 address is only sendable from a non-loopback IPv6
/// (dual-stack) socket.
fn bind_allows_nat64(local: Option<SocketAddr>) -> bool {
    matches!(
        local,
        Some(SocketAddr::V6(local))
            if !local.ip().is_loopback() && local.ip().to_ipv4_mapped().is_none()
    )
}

impl P2pEndpoint {
    pub(super) fn nat64_local_bind_allows_ipv6(&self) -> bool {
        bind_allows_nat64(self.local_addr())
    }

    /// Cheap guards run before any fingerprint, socket or DNS work.
    pub(super) fn nat64_single_addr_eligible(&self, addr: SocketAddr) -> bool {
        // Global-only: RFC 1918/CGNAT/loopback/link-local targets are on-link
        // or unreachable via NAT64 and must never trigger discovery.
        self.config.nat.nat64_synthesis
            && matches!(addr, SocketAddr::V4(v4) if crate::nat64::is_globally_routable_ipv4(*v4.ip()))
            && self.nat64_local_bind_allows_ipv6()
    }

    fn nat64_discovery_budget(&self) -> Duration {
        (self
            .config
            .timeouts
            .nat_traversal
            .connection_establishment_timeout
            / 2)
        .min(crate::nat64::DEFAULT_DNS64_DISCOVERY_TIMEOUT)
    }

    /// Resolve `addr` into dial candidates, appending its NAT64-synthesized
    /// IPv6 form when the host is IPv6-only and a `PREF64` prefix is known.
    ///
    /// Returns `(candidates, synthesized_to_original)`; a no-op returns
    /// `(vec![addr], {})` without touching the network.
    pub(super) async fn resolve_single_addr_with_nat64(
        &self,
        addr: SocketAddr,
        budget: Duration,
    ) -> (Vec<SocketAddr>, HashMap<SocketAddr, SocketAddr>) {
        self.resolve_single_addr_with_nat64_for(
            addr,
            budget,
            happy_eyeballs::NetworkFingerprint::current,
        )
        .await
    }

    async fn resolve_single_addr_with_nat64_for(
        &self,
        addr: SocketAddr,
        budget: Duration,
        fingerprint: impl FnOnce() -> happy_eyeballs::NetworkFingerprint,
    ) -> (Vec<SocketAddr>, HashMap<SocketAddr, SocketAddr>) {
        if budget.is_zero() || !self.nat64_single_addr_eligible(addr) {
            return (vec![addr], HashMap::new());
        }
        // Hosts with native IPv4 return here without DNS (fingerprint guard).
        self.augment_candidates_with_nat64_for_fingerprint(&[addr], fingerprint(), budget)
            .await
    }

    /// Direct dial of one address, racing its NAT64-synthesized form when one
    /// exists. Identical to a plain direct dial whenever NAT64 does not apply.
    pub(super) async fn connect_single_addr_with_nat64(
        &self,
        addr: SocketAddr,
        hint_peer_id: Option<PeerId>,
    ) -> Result<PeerConnection, EndpointError> {
        // Heap-box the dual-stack/NAT64 future so callers do not embed its
        // full state machine in their stack frames.
        Box::pin(self.connect_single_addr_with_nat64_inner(addr, hint_peer_id)).await
    }

    async fn connect_single_addr_with_nat64_inner(
        &self,
        addr: SocketAddr,
        hint_peer_id: Option<PeerId>,
    ) -> Result<PeerConnection, EndpointError> {
        if !self.nat64_single_addr_eligible(addr) {
            return self.connect_direct_addr_with_hint(addr, hint_peer_id).await;
        }
        if let Some(existing) = self.prepare_direct_addr_attempt(addr).await? {
            return Ok(existing);
        }

        let started = tokio::time::Instant::now();
        let (candidates, reverse_map) = self
            .resolve_single_addr_with_nat64(addr, self.nat64_discovery_budget())
            .await;
        if reverse_map.is_empty() {
            let connection = self.attempt_direct_handshake(addr).await?;
            return self
                .finalize_direct_connection(connection, addr, hint_peer_id)
                .await;
        }

        let budget = self
            .config
            .timeouts
            .nat_traversal
            .connection_establishment_timeout
            .saturating_add(NAT64_RACE_STAGGER)
            .saturating_sub(started.elapsed());
        let endpoint = self.clone();
        self.race_dual_stack_and_finalize_with_nat64(
            &candidates,
            &HappyEyeballsConfig::default(),
            None,
            budget,
            hint_peer_id,
            &reverse_map,
            move |dial_addr| {
                let endpoint = endpoint.clone();
                async move {
                    endpoint
                        .attempt_direct_handshake(dial_addr)
                        .await
                        .map(PendingDirectConnection::new)
                        .map_err(|e| e.to_string())
                }
            },
        )
        .await
    }

    /// Wire address of a live connection registered under IPv4 `canonical`
    /// but carried over a NAT64-synthesized IPv6 path. Coordination looks the
    /// coordinator up by wire address, so it must be given this one.
    pub(super) async fn nat64_wire_addr_for(&self, canonical: SocketAddr) -> SocketAddr {
        if !self.config.nat.nat64_synthesis || !canonical.is_ipv4() {
            return canonical;
        }
        let transport_addr = TransportAddr::Udp(canonical);
        let peer_id = self
            .connected_peers
            .read()
            .await
            .iter()
            .find(|(_, peer)| peer.remote_addr == transport_addr)
            .map(|(peer_id, _)| *peer_id);
        let Some(peer_id) = peer_id else {
            return canonical;
        };
        match self.inner.get_connection(&peer_id) {
            Ok(Some(connection)) => match connection.remote_address() {
                SocketAddr::V6(wire)
                    if wire.port() == canonical.port() && wire.ip().to_ipv4_mapped().is_none() =>
                {
                    SocketAddr::V6(wire)
                }
                _ => canonical,
            },
            _ => canonical,
        }
    }

    /// Address to open a MASQUE relay session to. Relay sessions are keyed
    /// by dial address, so an IPv4 relay reachable only through NAT64 is
    /// dialed (and keyed) at its synthesized IPv6 address.
    pub(super) async fn nat64_relay_dial_addr(&self, relay_addr: SocketAddr) -> SocketAddr {
        if !self.nat64_single_addr_eligible(relay_addr) {
            return relay_addr;
        }
        let (_, reverse_map) = self
            .resolve_single_addr_with_nat64(relay_addr, self.nat64_discovery_budget())
            .await;
        reverse_map
            .into_iter()
            .find_map(|(synthesized, original)| (original == relay_addr).then_some(synthesized))
            .unwrap_or(relay_addr)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::unified_config::P2pConfig;

    const PUBLIC_V4: &str = "93.184.216.34:5483";
    const SYNTHESIZED_V6: &str = "[64:ff9b::5db8:d822]:5483";

    fn v6_only() -> happy_eyeballs::NetworkFingerprint {
        happy_eyeballs::NetworkFingerprint::new(None, Some("2001:db9::1".parse().unwrap()))
    }

    fn dual_stack() -> happy_eyeballs::NetworkFingerprint {
        happy_eyeballs::NetworkFingerprint::new(
            Some("198.51.100.7".parse().unwrap()),
            Some("2001:db9::1".parse().unwrap()),
        )
    }

    async fn endpoint(bind: &str, nat64: bool) -> P2pEndpoint {
        P2pEndpoint::new(
            P2pConfig::builder()
                .bind_addr(bind.parse::<SocketAddr>().unwrap())
                .nat64_synthesis(nat64)
                .build()
                .unwrap(),
        )
        .await
        .expect("endpoint")
    }

    fn seed_well_known_prefix(ep: &P2pEndpoint) {
        ep.nat64_cache().record_ra_option(
            v6_only(),
            crate::nat64::Pref64RaOption {
                prefix: crate::nat64::Nat64Prefix::WELL_KNOWN,
                lifetime: Duration::from_secs(600),
            },
            std::time::Instant::now(),
        );
    }

    /// Resolve `addr` with an injected fingerprint, counting fingerprint reads.
    async fn resolve(
        ep: &P2pEndpoint,
        addr: SocketAddr,
        fingerprint: happy_eyeballs::NetworkFingerprint,
        reads: &AtomicUsize,
    ) -> (Vec<SocketAddr>, HashMap<SocketAddr, SocketAddr>) {
        ep.resolve_single_addr_with_nat64_for(addr, Duration::from_secs(1), || {
            reads.fetch_add(1, Ordering::SeqCst);
            fingerprint
        })
        .await
    }

    #[tokio::test]
    async fn resolve_single_addr_synthesizes_for_ipv6_only_host_with_cached_pref64() {
        let ep = endpoint("[::]:0", true).await;
        seed_well_known_prefix(&ep);
        let public_v4: SocketAddr = PUBLIC_V4.parse().unwrap();
        let expected: SocketAddr = SYNTHESIZED_V6.parse().unwrap();
        let reads = AtomicUsize::new(0);

        // Same helper serves relay, coordinator and bootstrap dials.
        let (out, map) = resolve(&ep, public_v4, v6_only(), &reads).await;
        assert_eq!(out, vec![public_v4, expected]);
        assert_eq!(map.get(&expected), Some(&public_v4));
        assert_eq!(map.len(), 1);
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(ep.nat64_cache().discovery_attempts(), 0);
        ep.shutdown().await;
    }

    #[tokio::test]
    async fn resolve_single_addr_is_noop_for_non_global_targets_without_discovery() {
        let ep = endpoint("[::]:0", true).await;
        let reads = AtomicUsize::new(0);
        for target in [
            "127.0.0.1:5483",
            "10.1.2.3:5483",
            "172.16.0.9:5483",
            "192.168.1.9:5483",
            "100.64.0.1:5483",
            "169.254.1.1:5483",
            "[2001:db8::1]:5483",
        ] {
            let addr: SocketAddr = target.parse().unwrap();
            let (out, map) = resolve(&ep, addr, v6_only(), &reads).await;
            assert_eq!(out, vec![addr], "{target}");
            assert!(map.is_empty(), "{target}");
            assert!(!ep.nat64_single_addr_eligible(addr), "{target}");
        }
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert_eq!(ep.nat64_cache().discovery_attempts(), 0);
        ep.shutdown().await;
    }

    #[tokio::test]
    async fn resolve_single_addr_is_noop_for_ipv4_and_loopback_binds() {
        let public_v4: SocketAddr = PUBLIC_V4.parse().unwrap();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let ep = endpoint(bind, true).await;
            seed_well_known_prefix(&ep);
            let reads = AtomicUsize::new(0);
            let (out, map) = resolve(&ep, public_v4, v6_only(), &reads).await;
            assert_eq!(out, vec![public_v4], "{bind}");
            assert!(map.is_empty(), "{bind}");
            assert_eq!(reads.load(Ordering::SeqCst), 0, "{bind}");
            assert_eq!(ep.nat64_cache().discovery_attempts(), 0, "{bind}");
            assert_eq!(ep.nat64_relay_dial_addr(public_v4).await, public_v4);
            ep.shutdown().await;
        }
    }

    #[test]
    fn nat64_bind_guard_rejects_ipv4_loopback_and_mapped_binds() {
        for local in [
            "192.0.2.10:5483",
            "0.0.0.0:5483",
            "127.0.0.1:5483",
            "[::1]:5483",
            "[::ffff:192.0.2.10]:5483",
        ] {
            assert!(!bind_allows_nat64(Some(local.parse().unwrap())), "{local}");
        }
        assert!(!bind_allows_nat64(None));
        assert!(bind_allows_nat64(Some("[::]:5483".parse().unwrap())));
        assert!(bind_allows_nat64(Some(
            "[2001:db8::5]:5483".parse().unwrap()
        )));
    }

    #[tokio::test]
    async fn resolve_single_addr_is_noop_on_dual_stack_host_with_native_ipv4() {
        let ep = endpoint("[::]:0", true).await;
        let public_v4: SocketAddr = PUBLIC_V4.parse().unwrap();
        let reads = AtomicUsize::new(0);
        let (out, map) = resolve(&ep, public_v4, dual_stack(), &reads).await;
        assert_eq!(out, vec![public_v4]);
        assert!(map.is_empty());
        assert_eq!(ep.nat64_cache().discovery_attempts(), 0);
        ep.shutdown().await;
    }

    #[tokio::test]
    async fn resolve_single_addr_is_noop_when_opted_out() {
        let ep = endpoint("[::]:0", false).await;
        seed_well_known_prefix(&ep);
        let public_v4: SocketAddr = PUBLIC_V4.parse().unwrap();
        let reads = AtomicUsize::new(0);
        let (out, map) = resolve(&ep, public_v4, v6_only(), &reads).await;
        assert_eq!(out, vec![public_v4]);
        assert!(map.is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert_eq!(ep.nat64_cache().discovery_attempts(), 0);
        assert_eq!(ep.nat64_wire_addr_for(public_v4).await, public_v4);
        ep.shutdown().await;
    }
}
