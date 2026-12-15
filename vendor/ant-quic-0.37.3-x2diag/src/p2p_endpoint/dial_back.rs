// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Dial-back probe requester, responder hook and background trigger for
//! [`P2pEndpoint`] (wire protocol in `crate::dial_back`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use tokio::sync::broadcast;
use tracing::{debug, info};

use super::{P2pEndpoint, P2pEvent, PeerId};
use crate::dial_back::{DialBackReport, VerifiedProbe, probe_via_connection};
use crate::host_addrs::LocalHostAddrs;
use crate::reachability::{ReachabilityScope, socket_addr_scope};
use crate::shared::normalize_socket_addr;
use crate::socket_slot::is_synthetic_virtual_addr;
use crate::transport::TransportAddr;

/// Peers asked per address family in one round.
const PEERS_PER_FAMILY: usize = 2;

/// Settle time after a global connection before the first automatic probe.
const AUTO_PROBE_SETTLE: Duration = Duration::from_secs(2);

/// Minimum spacing of automatic probes per family. Shorter than
/// `DIRECT_REACHABILITY_TTL` so confirmed reachability stays fresh.
const AUTO_PROBE_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// How often the background task re-evaluates its triggers.
const AUTO_PROBE_TICK: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
struct Families {
    ipv4: bool,
    ipv6: bool,
}

impl Families {
    const BOTH: Self = Self {
        ipv4: true,
        ipv6: true,
    };

    fn wants(self, addr: SocketAddr) -> bool {
        if addr.is_ipv4() { self.ipv4 } else { self.ipv6 }
    }
}

struct Candidate {
    /// Scope this peer can vouch for, after the same-host / on-link cap.
    scope: ReachabilityScope,
    /// The bootstrap cache holds fresh global direct evidence for this peer.
    known_global: bool,
    connection: crate::high_level::Connection,
    remote: SocketAddr,
}

impl P2pEndpoint {
    /// Ask up to two connected peers per address family to send an unsolicited
    /// UDP probe from a fresh port to our observed address. A verified arrival
    /// is recorded as direct inbound reachability, scoped to the narrower of
    /// the probed address and the probe source.
    pub async fn probe_direct_reachability(&self) -> DialBackReport {
        Box::pin(self.probe_families(Families::BOTH, true)).await
    }

    async fn probe_families(&self, families: Families, allow_loopback: bool) -> DialBackReport {
        let mut report = DialBackReport::default();
        let Some(state) = self.inner.dial_back_state() else {
            return report;
        };
        let local = LocalHostAddrs::current(
            self.inner
                .bound_socket_addrs()
                .into_iter()
                .map(normalize_socket_addr),
        );
        let candidates = self
            .dial_back_candidates(families, allow_loopback, &local)
            .await;
        report.peers_probed = candidates.len();
        if candidates.is_empty() {
            return report;
        }
        let mapping = self.port_mapping_snapshot();
        let attempts = candidates.iter().map(|candidate| {
            let mapped = if candidate.remote.is_ipv4() {
                mapping.external_addr
            } else {
                mapping.ipv6_pinhole_addr
            };
            let target_port = mapped
                .filter(|addr| addr.is_ipv4() == candidate.remote.is_ipv4())
                .map_or(0, |addr| addr.port());
            probe_via_connection(&state, &candidate.connection, target_port)
        });
        for verified in join_all(attempts).await.into_iter().flatten() {
            let slot = if verified.probed_addr.is_ipv4() {
                &mut report.ipv4_reachable
            } else {
                &mut report.ipv6_reachable
            };
            if slot.is_none() && self.record_direct_reachability(&verified, &local).await {
                *slot = Some(verified.probed_addr);
            }
        }
        report
    }

    /// Up to `PEERS_PER_FAMILY` responders per family, preferring peers that
    /// can vouch for global reachability (not on our host or link) and then
    /// peers the bootstrap cache knows to be globally reachable themselves.
    async fn dial_back_candidates(
        &self,
        families: Families,
        allow_loopback: bool,
        local: &LocalHostAddrs,
    ) -> Vec<Candidate> {
        let peers: Vec<PeerId> = self.connected_peers.read().await.keys().copied().collect();
        let mut candidates = Vec::with_capacity(peers.len());
        for peer_id in peers {
            let Some(connection) = self.inner.get_connection(&peer_id).ok().flatten() else {
                continue;
            };
            let remote = normalize_socket_addr(connection.remote_address());
            // A relayed path cannot prove direct inbound reachability.
            if is_synthetic_virtual_addr(remote) || !families.wants(remote) {
                continue;
            }
            let Some(scope) = local.peer_scope(remote.ip()) else {
                continue;
            };
            if scope == ReachabilityScope::Loopback && !allow_loopback {
                continue;
            }
            let known_global = scope == ReachabilityScope::Global
                && self
                    .bootstrap_cache
                    .get_peer(&peer_id)
                    .await
                    .is_some_and(|cached| cached.capabilities.has_global_direct_reachability());
            candidates.push(Candidate {
                scope,
                known_global,
                connection,
                remote,
            });
        }
        candidates.sort_by_key(|c| std::cmp::Reverse((c.scope, c.known_global)));
        let (mut v4, mut v6) = (0usize, 0usize);
        candidates.retain(|candidate| {
            let count = if candidate.remote.is_ipv4() {
                &mut v4
            } else {
                &mut v6
            };
            *count += 1;
            *count <= PEERS_PER_FAMILY
        });
        candidates
    }

    /// Record verified inbound reachability; returns whether it was in scope.
    /// A same-host or on-link responder never records global reachability.
    async fn record_direct_reachability(
        &self,
        verified: &VerifiedProbe,
        local: &LocalHostAddrs,
    ) -> bool {
        let Some(scope) = verified.scope(local) else {
            return false;
        };
        let now = Instant::now();
        {
            let mut stats = self.stats.write().await;
            match scope {
                ReachabilityScope::Loopback => stats.last_direct_loopback_at = Some(now),
                ReachabilityScope::LocalNetwork => stats.last_direct_local_at = Some(now),
                ReachabilityScope::Global => stats.last_direct_global_at = Some(now),
            }
        }
        info!(
            probed_addr = %verified.probed_addr,
            received_source = %verified.received_source,
            %scope,
            "dial-back probe confirmed direct inbound reachability"
        );
        if scope == ReachabilityScope::Global {
            let flag = if verified.probed_addr.is_ipv4() {
                &self.inbound_direct_verified_v4
            } else {
                &self.inbound_direct_verified_v6
            };
            flag.store(true, Ordering::Release);
            self.apply_inbound_direct_verified_to_all();
        }
        true
    }

    /// Current per-family inbound-verified flags (ADR-025 keep-alive).
    pub(super) fn inbound_direct_verified_flags(&self) -> (bool, bool) {
        (
            self.inbound_direct_verified_v4.load(Ordering::Acquire),
            self.inbound_direct_verified_v6.load(Ordering::Acquire),
        )
    }

    /// Apply the per-family flags to one connection.
    pub(super) fn apply_inbound_direct_verified(&self, connection: &crate::high_level::Connection) {
        let (v4, v6) = self.inbound_direct_verified_flags();
        connection.set_inbound_direct_verified(v4, v6);
    }

    /// Apply the per-family flags to every open connection, survivors
    /// included.
    pub(super) fn apply_inbound_direct_verified_to_all(&self) {
        for (_, connection) in self.inner.all_open_connections() {
            self.apply_inbound_direct_verified(&connection);
        }
    }

    /// Forget proven reachability (network change) on the endpoint and on
    /// every open connection.
    pub(super) fn clear_inbound_direct_verified(&self) {
        self.inbound_direct_verified_v4
            .store(false, Ordering::Release);
        self.inbound_direct_verified_v6
            .store(false, Ordering::Release);
        self.apply_inbound_direct_verified_to_all();
    }

    pub(super) fn spawn_dial_back_responder(
        inner: &Arc<crate::nat_traversal_api::NatTraversalEndpoint>,
        connection: &crate::high_level::Connection,
        peer_id: PeerId,
        mut send: crate::high_level::SendStream,
        recv: crate::high_level::RecvStream,
        prefix: Vec<u8>,
    ) {
        let Some(state) = inner.dial_back_state() else {
            let _ = send.reset(crate::VarInt::from_u32(0));
            return;
        };
        let remote = connection.remote_address();
        tokio::spawn(crate::dial_back::serve_dial_back_stream(
            state, peer_id, remote, send, recv, prefix,
        ));
    }

    pub(super) fn is_loopback_only(&self) -> bool {
        let configured = self
            .config
            .bind_addr
            .as_ref()
            .and_then(TransportAddr::as_socket_addr)
            .is_some_and(|addr| addr.ip().is_loopback());
        configured || self.local_addr().is_none_or(|addr| addr.ip().is_loopback())
    }

    /// Probe after the first global connection settles, when a port mapping
    /// appears, and to refresh, at most once per `AUTO_PROBE_INTERVAL` per
    /// family.
    pub(super) fn spawn_dial_back_task(&self) {
        if self.is_loopback_only() {
            return;
        }
        let endpoint = self.clone();
        let mut events = self.subscribe();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(AUTO_PROBE_TICK);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_probe: [Option<Instant>; 2] = [None, None];
            let mut forced = Families {
                ipv4: false,
                ipv6: false,
            };
            let mut last_mapping = mapped_addrs(&endpoint);
            let mut due: Option<Instant> = None;
            let mut has_global_peer = false;
            loop {
                tokio::select! {
                    _ = endpoint.shutdown.cancelled() => return,
                    event = events.recv() => match event {
                        Ok(P2pEvent::PeerConnected { addr, .. }) => {
                            let global = addr.as_socket_addr().is_some_and(|addr| {
                                socket_addr_scope(normalize_socket_addr(addr))
                                    == Some(ReachabilityScope::Global)
                            });
                            if global {
                                has_global_peer = true;
                                due.get_or_insert_with(|| Instant::now() + AUTO_PROBE_SETTLE);
                            }
                            continue;
                        }
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return,
                    },
                    _ = tick.tick() => {}
                }

                let now = Instant::now();
                // A new IPv4 mapping or IPv6 pinhole re-probes its family.
                let mapping = mapped_addrs(&endpoint);
                if mapping != last_mapping {
                    if mapping.0.is_some() && mapping.0 != last_mapping.0 {
                        forced.ipv4 = true;
                        due = Some(now);
                    }
                    if mapping.1.is_some() && mapping.1 != last_mapping.1 {
                        forced.ipv6 = true;
                        due = Some(now);
                    }
                    last_mapping = mapping;
                }
                let stale = |at: Option<Instant>| {
                    at.is_none_or(|at| now.saturating_duration_since(at) >= AUTO_PROBE_INTERVAL)
                };
                if has_global_peer && due.is_none() && last_probe.iter().any(|at| stale(*at)) {
                    due = Some(now);
                }
                if due.is_none_or(|at| now < at) {
                    continue;
                }
                due = None;
                let families = Families {
                    ipv4: forced.ipv4 || stale(last_probe[0]),
                    ipv6: forced.ipv6 || stale(last_probe[1]),
                };
                if !families.ipv4 && !families.ipv6 {
                    continue;
                }
                forced = Families {
                    ipv4: false,
                    ipv6: false,
                };
                let report = endpoint.probe_families(families, false).await;
                debug!(?report, "automatic dial-back probe round finished");
                // Mark attempted families so an unreachable node does not
                // re-probe on every tick.
                if report.peers_probed > 0 {
                    let after = Instant::now();
                    if families.ipv4 {
                        last_probe[0] = Some(after);
                    }
                    if families.ipv6 {
                        last_probe[1] = Some(after);
                    }
                }
            }
        });
    }
}

/// Router-assigned (IPv4 mapping, IPv6 pinhole) addresses.
fn mapped_addrs(endpoint: &P2pEndpoint) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let snapshot = endpoint.port_mapping_snapshot();
    (snapshot.external_addr, snapshot.ipv6_pinhole_addr)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::bootstrap_cache::BootstrapCacheConfig;
    use crate::unified_config::P2pConfig;
    use std::sync::atomic::Ordering;

    struct TestNode {
        endpoint: P2pEndpoint,
        addr: SocketAddr,
        _accept: tokio::task::JoinHandle<()>,
        _cache_dir: tempfile::TempDir,
    }

    impl TestNode {
        async fn start() -> Self {
            let cache_dir = tempfile::tempdir().expect("temp dir");
            let config = P2pConfig::builder()
                .bind_addr(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)))
                .port_mapping_enabled(false)
                .mdns_enabled(false)
                .bootstrap_cache(
                    BootstrapCacheConfig::builder()
                        .cache_dir(cache_dir.path().to_path_buf())
                        .persist(false)
                        .build(),
                )
                .build()
                .expect("valid config");
            let endpoint = P2pEndpoint::new(config).await.expect("endpoint starts");
            let local = endpoint.local_addr().expect("local addr");
            let addr = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, local.port()));
            let accept = tokio::spawn({
                let endpoint = endpoint.clone();
                async move { while endpoint.accept().await.is_some() {} }
            });
            Self {
                endpoint,
                addr,
                _accept: accept,
                _cache_dir: cache_dir,
            }
        }

        async fn connect(&self, other: &TestNode) {
            tokio::time::timeout(
                Duration::from_secs(10),
                self.endpoint.connect_addr(other.addr),
            )
            .await
            .expect("connect does not time out")
            .expect("connect succeeds");
        }

        async fn wait_connected_to(&self, other: &TestNode) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if self
                    .endpoint
                    .get_quic_connection(&other.endpoint.peer_id())
                    .ok()
                    .flatten()
                    .is_some()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("peer connection never registered");
        }

        fn dial_back_state(&self) -> Arc<crate::dial_back::DialBackState> {
            self.endpoint
                .inner
                .dial_back_state()
                .expect("unified socket present")
        }
    }

    #[tokio::test]
    async fn loopback_dial_back_confirms_reachability() {
        let a = TestNode::start().await;
        let b = TestNode::start().await;
        a.connect(&b).await;
        a.wait_connected_to(&b).await;
        assert!(
            a.endpoint
                .stats
                .read()
                .await
                .last_direct_loopback_at
                .is_none()
        );

        let started = Instant::now();
        let report = a.endpoint.probe_direct_reachability().await;
        assert!(started.elapsed() < Duration::from_secs(2));

        assert_eq!(report.peers_probed, 1);
        let reachable = report.ipv4_reachable.expect("probe verified");
        assert_eq!(reachable.ip(), a.addr.ip());
        assert_eq!(reachable.port(), a.addr.port());
        assert_eq!(report.ipv6_reachable, None);
        assert!(
            a.endpoint
                .stats
                .read()
                .await
                .last_direct_loopback_at
                .is_some()
        );
        // The datagram was consumed by the registry, not left pending.
        assert_eq!(a.dial_back_state().probes.len(), 0);

        // The responder enforces its per-peer spacing.
        let again = a.endpoint.probe_direct_reachability().await;
        assert_eq!(again.peers_probed, 1);
        assert_eq!(again.ipv4_reachable, None);

        a.endpoint.shutdown().await;
        b.endpoint.shutdown().await;
    }

    #[tokio::test]
    async fn dropped_probe_reports_unreachable_without_recording() {
        let a = TestNode::start().await;
        let b = TestNode::start().await;
        b.dial_back_state()
            .drop_outbound_probes
            .store(true, Ordering::Relaxed);
        a.connect(&b).await;
        a.wait_connected_to(&b).await;

        let started = Instant::now();
        let report = a.endpoint.probe_direct_reachability().await;
        let elapsed = started.elapsed();
        assert!(
            elapsed <= crate::dial_back::DIAL_BACK_PROBE_TIMEOUT + Duration::from_secs(1),
            "probe returned within its timeout: {elapsed:?}"
        );
        assert_eq!(report.peers_probed, 1);
        assert_eq!(report.ipv4_reachable, None);
        assert_eq!(report.ipv6_reachable, None);
        let stats = a.endpoint.stats.read().await.clone();
        assert!(stats.last_direct_loopback_at.is_none());
        assert!(stats.last_direct_local_at.is_none());
        assert!(stats.last_direct_global_at.is_none());
        assert_eq!(a.dial_back_state().probes.len(), 0, "registration cleaned");

        a.endpoint.shutdown().await;
        b.endpoint.shutdown().await;
    }

    #[tokio::test]
    async fn unsolicited_probe_without_registration_passes_through() {
        let a = TestNode::start().await;
        let b = TestNode::start().await;
        a.connect(&b).await;
        a.wait_connected_to(&b).await;

        // A probe with an unknown nonce from a stranger must not disturb the
        // endpoint or record anything.
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger
            .send_to(&crate::dial_back::probe_datagram(&[0x5A; 16]), a.addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            a.endpoint
                .stats
                .read()
                .await
                .last_direct_loopback_at
                .is_none()
        );
        assert!(
            a.endpoint
                .get_quic_connection(&b.endpoint.peer_id())
                .unwrap()
                .is_some()
        );

        a.endpoint.shutdown().await;
        b.endpoint.shutdown().await;
    }

    #[tokio::test]
    async fn on_link_and_same_host_responders_never_record_global() {
        let a = TestNode::start().await;
        let ours: std::net::IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let local = LocalHostAddrs::new([ours]);
        let probed_addr = SocketAddr::new(ours, 9000);

        let same_prefix = VerifiedProbe {
            probed_addr,
            received_source: "[2001:db8:1:2::99]:50000".parse().unwrap(),
        };
        assert!(
            a.endpoint
                .record_direct_reachability(&same_prefix, &local)
                .await
        );
        let same_host = VerifiedProbe {
            probed_addr,
            received_source: SocketAddr::new(ours, 50000),
        };
        assert!(
            a.endpoint
                .record_direct_reachability(&same_host, &local)
                .await
        );

        let stats = a.endpoint.stats.read().await.clone();
        assert!(stats.last_direct_global_at.is_none(), "no global promotion");
        assert!(stats.last_direct_local_at.is_some());
        assert!(stats.last_direct_loopback_at.is_some());

        let remote = VerifiedProbe {
            probed_addr,
            received_source: "[2001:db8:9::99]:50000".parse().unwrap(),
        };
        assert!(a.endpoint.record_direct_reachability(&remote, &local).await);
        assert!(
            a.endpoint
                .stats
                .read()
                .await
                .last_direct_global_at
                .is_some()
        );
        a.endpoint.shutdown().await;
    }

    #[tokio::test]
    async fn no_peers_reports_nothing() {
        let a = TestNode::start().await;
        let report = a.endpoint.probe_direct_reachability().await;
        assert_eq!(report, DialBackReport::default());
        a.endpoint.shutdown().await;
    }
}
