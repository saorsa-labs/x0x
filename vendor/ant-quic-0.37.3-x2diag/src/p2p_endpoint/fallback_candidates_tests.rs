//! Multi-candidate / multi-coordinator fallback dialing and relay selection.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use crate::bootstrap_cache::{BootstrapCacheConfig, PeerCapabilities, PeerSource};
use crate::coordinator_control::RejectionReason;

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("valid socket addr")
}

async fn loopback_endpoint(cache_dir: &tempfile::TempDir) -> P2pEndpoint {
    P2pEndpoint::new(
        P2pConfig::builder()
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
            .expect("valid config"),
    )
    .await
    .expect("endpoint starts")
}

fn loopback(endpoint: &P2pEndpoint) -> SocketAddr {
    let local = endpoint.local_addr().expect("local addr");
    SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, local.port()))
}

/// A loopback UDP port with nothing listening on it.
fn dead_loopback_addr() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind probe socket");
    socket.local_addr().expect("probe addr")
}

#[test]
fn dial_candidates_are_normalized_deduped_ordered_and_capped() {
    let candidates = vec![
        addr("192.168.1.10:9000"),
        addr("203.0.113.5:9000"),
        addr("[::ffff:203.0.113.5]:9000"),
        addr("[2001:db8::5]:9000"),
        addr("127.0.0.1:9000"),
        addr("0.0.0.0:9000"),
        addr("203.0.113.6:0"),
        addr("[fe80::1]:9000"),
    ];
    assert_eq!(
        prioritize_dial_candidates(candidates),
        vec![
            addr("[2001:db8::5]:9000"),
            addr("203.0.113.5:9000"),
            addr("192.168.1.10:9000"),
            addr("[fe80::1]:9000"),
            addr("127.0.0.1:9000"),
        ]
    );

    let many: Vec<SocketAddr> = (1..=12u16)
        .map(|port| SocketAddr::from(([203, 0, 113, 9], port)))
        .collect();
    let capped = prioritize_dial_candidates(many.clone());
    assert_eq!(capped.len(), MAX_FALLBACK_DIAL_CANDIDATES);
    assert_eq!(capped, many[..MAX_FALLBACK_DIAL_CANDIDATES]);
}

#[test]
fn next_coordinator_walks_the_list_in_order() {
    let c1 = addr("198.51.100.1:9000");
    let c2 = addr("198.51.100.2:9000");
    let c3 = addr("198.51.100.3:9000");
    let list = [c1, c2, c3];
    assert_eq!(next_coordinator(&list, c1), Some(c2));
    assert_eq!(next_coordinator(&list, c2), Some(c3));
    assert_eq!(next_coordinator(&list, c3), None);
    assert_eq!(next_coordinator(&[c1], c1), None);
    assert_eq!(next_coordinator(&[], c1), None);
    // A coordinator outside the list restarts from the head.
    assert_eq!(next_coordinator(&[c2, c3], c1), Some(c2));
}

#[test]
fn coordinator_failover_errors_indict_the_coordinator_only() {
    let rejected = |reason| {
        HolePunchAwaitError::TraversalFailure(TraversalFailureReason::CoordinationRejected {
            reason,
        })
    };
    for reason in [
        RejectionReason::UnknownTarget,
        RejectionReason::RateLimited,
        RejectionReason::Expired,
    ] {
        assert!(is_coordinator_failover_error(&rejected(reason)));
    }
    assert!(!is_coordinator_failover_error(&rejected(
        RejectionReason::Unauthenticated
    )));
    assert!(is_coordinator_failover_error(
        &HolePunchAwaitError::TraversalFailure(TraversalFailureReason::CoordinationExpired)
    ));
    assert!(is_coordinator_failover_error(
        &HolePunchAwaitError::Endpoint(EndpointError::Timeout)
    ));
    assert!(!is_coordinator_failover_error(
        &HolePunchAwaitError::TraversalFailure(TraversalFailureReason::PunchWindowMissed)
    ));
    assert!(!is_coordinator_failover_error(
        &HolePunchAwaitError::Endpoint(EndpointError::ShuttingDown)
    ));

    for reason in [RejectionReason::RateLimited, RejectionReason::Expired] {
        assert!(coordinator_failure_indicts_health(&rejected(reason)));
    }
    assert!(coordinator_failure_indicts_health(
        &HolePunchAwaitError::TraversalFailure(TraversalFailureReason::CoordinatorUnavailable)
    ));
    assert!(!coordinator_failure_indicts_health(&rejected(
        RejectionReason::UnknownTarget
    )));
    assert!(!coordinator_failure_indicts_health(
        &HolePunchAwaitError::Endpoint(EndpointError::Timeout)
    ));
}

#[test]
fn relay_addrs_are_ordered_by_local_family() {
    let v4 = addr("203.0.113.1:9000");
    let v6 = addr("[2001:db8::1]:9000");
    let mapped = addr("[::ffff:203.0.113.2]:9000");
    assert_eq!(
        order_addrs_by_local_family(vec![v4, v6, mapped], (false, true)),
        vec![v6, v4, mapped]
    );
    assert_eq!(
        order_addrs_by_local_family(vec![v6, v4], (true, false)),
        vec![v4, v6]
    );
    assert_eq!(
        order_addrs_by_local_family(vec![v6, v4], (true, true)),
        vec![v6, v4]
    );
    assert!(addrs_span_both_families(&[v4, v6]));
    assert!(!addrs_span_both_families(&[v4, mapped]));
    assert!(!addrs_span_both_families(&[]));
}

/// Deliverable: with no known peers the proactive relay source
/// (`default_relay_addrs(None)`) still finds a verified relay in the
/// bootstrap cache, and skips cached peers with no relay evidence.
#[tokio::test]
async fn default_relay_addrs_without_target_uses_verified_cached_relay() {
    let cache_dir = tempfile::tempdir().expect("temp dir");
    let endpoint = loopback_endpoint(&cache_dir).await;
    assert!(endpoint.runtime_known_peer_udp_addrs().is_empty());

    let relay_v4 = addr("203.0.113.40:9000");
    let relay_v6 = addr("[2001:db8::40]:9000");
    let mut verified = CachedPeer::new(
        PeerId([0x40; 32]),
        vec![relay_v4, relay_v6],
        PeerSource::Seed,
    );
    verified
        .capabilities
        .record_direct_observation(relay_v4, std::time::SystemTime::now());
    verified.capabilities.refresh_effective_helper_flags();
    assert!(verified.capabilities.supports_relay);
    endpoint.bootstrap_cache.upsert(verified).await;

    let unverified_addr = addr("203.0.113.41:9000");
    endpoint
        .bootstrap_cache
        .upsert(CachedPeer::new(
            PeerId([0x41; 32]),
            vec![unverified_addr],
            PeerSource::Seed,
        ))
        .await;

    let selection = endpoint.default_relay_addrs(None).await;
    assert!(selection.addrs.contains(&relay_v4), "{selection:?}");
    assert!(
        selection.addrs.contains(&relay_v6),
        "every relay address is offered: {selection:?}"
    );
    assert!(!selection.addrs.contains(&unverified_addr), "{selection:?}");
    assert!(!selection.refused_any);

    endpoint.shutdown().await;
}

/// A multi-homed relay contributes one address per family, and an
/// IPv4-mapped spelling of the target is not offered as its own relay.
#[tokio::test]
async fn default_relay_addrs_caps_one_address_per_family() {
    let cache_dir = tempfile::tempdir().expect("temp dir");
    let endpoint = loopback_endpoint(&cache_dir).await;

    let mut relay_caps = PeerCapabilities::default();
    relay_caps.record_assist_hints(true, false);
    let v4_a = addr("203.0.113.70:9000");
    let v4_b = addr("203.0.113.71:9000");
    let v6_a = addr("[2001:db8::70]:9000");
    let v6_b = addr("[2001:db8::71]:9000");
    let target = addr("198.51.100.72:9000");
    let mapped_target = addr("[::ffff:198.51.100.72]:9000");
    endpoint.peer_hint_records.write().await.insert(
        PeerId([0x70; 32]),
        PeerHintRecord {
            addrs: vec![mapped_target, v4_a, v4_b, v6_a, v6_b],
            capabilities: relay_caps,
        },
    );

    let selection = endpoint.default_relay_addrs(Some(target)).await;
    assert_eq!(selection.addrs.len(), 2, "{selection:?}");
    assert!(selection.addrs.contains(&v4_a), "{selection:?}");
    assert!(selection.addrs.contains(&v6_a), "{selection:?}");
    assert!(!selection.addrs.contains(&mapped_target), "{selection:?}");

    assert_eq!(
        first_addr_per_family([v6_a, v6_b, v4_a, v4_b]),
        vec![v6_a, v4_a]
    );

    endpoint.shutdown().await;
}

/// A hinted dual-stack relay is kept for a target of the other family; a
/// single-stack one is not.
#[tokio::test]
async fn hinted_relay_cross_family_requires_dual_stack() {
    let cache_dir = tempfile::tempdir().expect("temp dir");
    let endpoint = loopback_endpoint(&cache_dir).await;

    let mut relay_caps = PeerCapabilities::default();
    relay_caps.record_assist_hints(true, false);
    let dual_v6 = addr("[2001:db8::50]:9000");
    let dual_v4 = addr("203.0.113.50:9000");
    let single_v6 = addr("[2001:db8::51]:9000");
    {
        let mut hints = endpoint.peer_hint_records.write().await;
        hints.insert(
            PeerId([0x50; 32]),
            PeerHintRecord {
                addrs: vec![dual_v6, dual_v4],
                capabilities: relay_caps.clone(),
            },
        );
        hints.insert(
            PeerId([0x51; 32]),
            PeerHintRecord {
                addrs: vec![single_v6],
                capabilities: relay_caps,
            },
        );
    }

    let target = addr("198.51.100.60:9000");
    let selection = endpoint.default_relay_addrs(Some(target)).await;
    assert!(selection.addrs.contains(&dual_v6), "{selection:?}");
    assert!(selection.addrs.contains(&dual_v4), "{selection:?}");
    assert!(!selection.addrs.contains(&single_v6), "{selection:?}");

    endpoint.shutdown().await;
}

/// Happy Eyeballs races every candidate, not just one per family: two dead
/// candidates ahead of the live one do not stop the dial.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_with_fallback_candidates_races_more_than_two_addresses() {
    let dialer_dir = tempfile::tempdir().expect("temp dir");
    let target_dir = tempfile::tempdir().expect("temp dir");
    let dialer = loopback_endpoint(&dialer_dir).await;
    let target = loopback_endpoint(&target_dir).await;
    let accept = tokio::spawn({
        let target = target.clone();
        async move { while target.accept().await.is_some() {} }
    });
    let live = loopback(&target);
    let candidates = vec![dead_loopback_addr(), dead_loopback_addr(), live];

    let strategy = StrategyConfig::default()
        .with_ipv4_timeout(Duration::from_secs(10))
        .with_ipv6_timeout(Duration::from_secs(10))
        .with_relay_enabled(false);
    let (conn, method) = tokio::time::timeout(
        Duration::from_secs(20),
        dialer.connect_with_fallback_candidates(candidates, Some(strategy), Some(target.peer_id())),
    )
    .await
    .expect("dial resolves")
    .expect("dial succeeds via the third candidate");

    assert_eq!(method, ConnectionMethod::DirectIPv4);
    assert_eq!(conn.peer_id, target.peer_id());
    assert_eq!(conn.remote_addr, TransportAddr::Udp(live));

    accept.abort();
    dialer.shutdown().await;
    target.shutdown().await;
}

/// A candidate answered by the wrong peer loses the race: the dial rejects
/// it and connects to the expected peer at the next candidate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn connect_with_fallback_candidates_rejects_wrong_peer_id() {
    let dirs: Vec<_> = (0..3)
        .map(|_| tempfile::tempdir().expect("temp dir"))
        .collect();
    let dialer = loopback_endpoint(&dirs[0]).await;
    let wrong = loopback_endpoint(&dirs[1]).await;
    let expected = loopback_endpoint(&dirs[2]).await;
    let accepts = [spawn_accept_loop(&wrong), spawn_accept_loop(&expected)];
    let addr_z = loopback(&wrong);
    let addr_x = loopback(&expected);

    let strategy = StrategyConfig::default()
        .with_ipv4_timeout(Duration::from_secs(10))
        .with_ipv6_timeout(Duration::from_secs(10))
        .with_relay_enabled(false);
    let (conn, method) = tokio::time::timeout(
        Duration::from_secs(20),
        dialer.connect_with_fallback_candidates(
            vec![addr_z, addr_x],
            Some(strategy),
            Some(expected.peer_id()),
        ),
    )
    .await
    .expect("dial resolves")
    .expect("dial succeeds against the expected peer");

    assert_eq!(method, ConnectionMethod::DirectIPv4);
    assert_eq!(conn.peer_id, expected.peer_id());
    assert_eq!(conn.remote_addr, TransportAddr::Udp(addr_x));
    assert!(!dialer.is_connected(&wrong.peer_id()).await);

    for accept in accepts {
        accept.abort();
    }
    for endpoint in [dialer, wrong, expected] {
        endpoint.shutdown().await;
    }
}

/// Run the hole-punch and relay stages against `coordinators` (all
/// unreachable) and return the exhausted ladder's error summary.
async fn exhaust_hole_punch(endpoint: &P2pEndpoint, coordinators: &[SocketAddr]) -> String {
    let mut config = StrategyConfig::default()
        .with_coordinator(coordinators[0])
        .with_holepunch_timeout(Duration::from_millis(400))
        .with_relay_timeout(Duration::from_millis(100))
        .with_max_holepunch_rounds(1)
        .with_relay_enabled(false);
    config.ipv6_enabled = false;
    let mut strategy = ConnectionStrategy::new(config);
    strategy.transition_to_ipv6("test: no direct path");
    assert!(matches!(
        strategy.current_stage(),
        ConnectionStage::HolePunching { coordinator, .. } if *coordinator == coordinators[0]
    ));

    let overall_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let result = endpoint
        .continue_fallback(
            strategy,
            Some(dead_loopback_addr()),
            None,
            Some(PeerId([0x70; 32])),
            coordinators,
            overall_deadline,
        )
        .await;
    assert!(tokio::time::Instant::now() < overall_deadline);
    match result {
        Err(EndpointError::AllStrategiesFailed(summary)) => summary,
        other => panic!("expected exhausted ladder, got {other:?}"),
    }
}

/// An unreachable first coordinator fails over to the next one in the list
/// before the ladder moves on to relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hole_punch_fails_over_to_next_coordinator() {
    let cache_dir = tempfile::tempdir().expect("temp dir");
    let endpoint = loopback_endpoint(&cache_dir).await;
    let c1 = dead_loopback_addr();
    let c2 = dead_loopback_addr();

    let single = exhaust_hole_punch(&endpoint, &[c1]).await;
    assert!(
        endpoint.coordinator_health.is_available(&c1),
        "without failover the coordinator is not cooled down"
    );
    let failover = exhaust_hole_punch(&endpoint, &[c1, c2]).await;
    assert_eq!(
        failover.matches("HolePunch").count(),
        single.matches("HolePunch").count() + 1,
        "the second coordinator got its own attempt: {failover}"
    );
    assert!(
        !endpoint.coordinator_health.is_available(&c1),
        "the failed-over coordinator is cooled down"
    );

    endpoint.shutdown().await;
}

fn spawn_accept_loop(endpoint: &P2pEndpoint) -> tokio::task::JoinHandle<()> {
    let endpoint = endpoint.clone();
    tokio::spawn(async move { while endpoint.accept().await.is_some() {} })
}

/// A reachable coordinator that rejects coordination (it has no connection
/// to the target) hands off to the next coordinator, which must receive a
/// fresh coordination request rather than the caller watching the first
/// coordinator's stale session. An unknown target does not cool the first
/// coordinator down for other targets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reachable_coordinator_rejection_fails_over_to_next_coordinator() {
    let dirs: Vec<_> = (0..4)
        .map(|_| tempfile::tempdir().expect("temp dir"))
        .collect();
    let dialer = loopback_endpoint(&dirs[0]).await;
    let coord_a = loopback_endpoint(&dirs[1]).await;
    let coord_b = loopback_endpoint(&dirs[2]).await;
    let target = loopback_endpoint(&dirs[3]).await;
    let accepts = [
        spawn_accept_loop(&dialer),
        spawn_accept_loop(&coord_a),
        spawn_accept_loop(&coord_b),
        spawn_accept_loop(&target),
    ];

    target
        .connect_addr(loopback(&coord_b))
        .await
        .expect("target connects to coordinator B");
    let a = loopback(&coord_a);
    let b = loopback(&coord_b);

    let mut config = StrategyConfig::default()
        .with_coordinator(a)
        .with_holepunch_timeout(Duration::from_secs(3))
        .with_relay_timeout(Duration::from_millis(100))
        .with_max_holepunch_rounds(1)
        .with_relay_enabled(false);
    config.ipv6_enabled = false;
    let mut strategy = ConnectionStrategy::new(config);
    strategy.transition_to_ipv6("test: no direct path");

    let overall_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let _ = dialer
        .continue_fallback(
            strategy,
            Some(loopback(&target)),
            None,
            Some(target.peer_id()),
            &[a, b],
            overall_deadline,
        )
        .await;

    assert!(
        coord_b.inner.coordination_requests_forwarded() >= 1,
        "coordinator B received a coordination request"
    );
    assert_eq!(coord_a.inner.coordination_requests_forwarded(), 0);
    assert!(
        dialer.coordinator_health.is_available(&a),
        "an unknown-target rejection does not cool coordinator A down"
    );

    for accept in accepts {
        accept.abort();
    }
    for endpoint in [dialer, coord_a, coord_b, target] {
        endpoint.shutdown().await;
    }
}

/// The per-peer list puts the target's relay-path peers ahead of the
/// general candidates.
#[tokio::test]
async fn coordinator_candidates_for_peer_prefers_target_relay_paths() {
    let cache_dir = tempfile::tempdir().expect("temp dir");
    let endpoint = loopback_endpoint(&cache_dir).await;
    let general = addr("203.0.113.80:9000");
    endpoint.add_known_peer(general).await;

    let target_id = PeerId([0x81; 32]);
    let path_relay_id = PeerId([0x82; 32]);
    let path_relay = addr("203.0.113.82:9000");
    let mut relay_entry = CachedPeer::new(path_relay_id, vec![path_relay], PeerSource::Seed);
    relay_entry.capabilities.record_assist_hints(false, true);
    endpoint.bootstrap_cache.upsert(relay_entry).await;

    let incapable = addr("203.0.113.83:9000");
    let own = loopback(&endpoint);
    let path = |relay_endpoint_id, locator| crate::bootstrap_cache::RelayPathHint {
        relay_endpoint_id,
        relay_locators: vec![locator],
        observed_latency_ms: None,
        last_used: std::time::SystemTime::now(),
    };
    let mut target = CachedPeer::new(
        target_id,
        vec![addr("198.51.100.81:9000")],
        PeerSource::Seed,
    );
    target.relay_paths.extend([
        path(PeerId([0x83; 32]), incapable),
        path(endpoint.peer_id(), addr("203.0.113.84:9000")),
        path(PeerId([0x85; 32]), own),
        path(path_relay_id, path_relay),
    ]);
    endpoint.bootstrap_cache.upsert(target).await;

    let for_peer = endpoint
        .coordinator_candidates_for_peer(Some(target_id))
        .await;
    assert_eq!(for_peer.first(), Some(&path_relay), "{for_peer:?}");
    assert!(for_peer.contains(&general), "{for_peer:?}");
    assert!(
        !for_peer.contains(&incapable),
        "a relay path peer with no coordination evidence is not promoted: {for_peer:?}"
    );
    assert!(
        !for_peer.contains(&addr("203.0.113.84:9000")),
        "our own relay path entry is skipped: {for_peer:?}"
    );
    assert!(!for_peer.contains(&own), "{for_peer:?}");

    let without_peer = endpoint.coordinator_candidates_for_peer(None).await;
    assert_ne!(
        without_peer.first(),
        Some(&path_relay),
        "relay paths are only promoted for their target: {without_peer:?}"
    );

    endpoint.shutdown().await;
}
