// Copyright 2026 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! `AQPM` coordinated relay punch: initiator and responder hooks for
//! [`P2pEndpoint`] (wire protocol in `crate::relay_punch`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use tracing::debug;

use tokio::sync::RwLock;

use super::{P2pEndpoint, PeerHintRecord, PeerId};
use crate::SocketSlotId;
use crate::bootstrap_cache::BootstrapCache;
use crate::nat_traversal_api::NatTraversalEndpoint;
use crate::node_status::NatType;
use crate::reachability::ReachabilityScope;
use crate::relay_punch::{
    EvidenceSource, OpenerPlan, PeerEvidence, RelayPunchRequest, RelayPunchResponse,
    RelayPunchState, is_candidate_allowed, learned_opener_window, nat_type_code,
    nat_type_from_code, opener_wave_offsets, ordered_candidates, permitted_scope, read_request,
    request_relay_punch, responder_delay_ms, sanitize_candidates, send_openers, write_response,
};
use crate::shared::normalize_socket_addr;
use crate::socket_slot::is_synthetic_virtual_addr;
use crate::symmetric_spray::{SymmetricSprayConfig, plan_easy_hard_spray};

/// Best local NAT estimate from what the endpoint has observed.
///
/// - Symmetric: an endpoint-dependent mapping was detected.
/// - FullCone: a router mapping (PCP / NAT-PMP / UPnP) is held. Such a
///   mapping is endpoint-independent and admits unsolicited inbound traffic.
/// - None: an observed external address is one of our own addresses.
/// - PortRestricted otherwise. Address-restricted filtering cannot be told
///   apart from port-restricted filtering without a probe from a second
///   port of the same remote IP, which the endpoint does not run, so
///   [`NatType::AddressRestricted`] is never reported. Both count as Easy
///   for spray planning, and port-restricted is the stricter assumption.
fn local_nat_type(inner: &NatTraversalEndpoint, state: &RelayPunchState) -> NatType {
    if inner.symmetric_nat_families().any() {
        return NatType::Symmetric;
    }
    if !state.mapped_addrs().is_empty() {
        return NatType::FullCone;
    }
    let observed = inner
        .get_all_observed_external_addresses()
        .unwrap_or_default();
    if observed.is_empty() {
        return NatType::Unknown;
    }
    let bound: Vec<SocketAddr> = inner
        .physical_local_addrs()
        .into_iter()
        .map(normalize_socket_addr)
        .collect();
    let interface_ips = crate::host_addrs::interface_ips();
    let matches_local = observed.iter().any(|addr| {
        let addr = normalize_socket_addr(*addr);
        bound.contains(&addr) || interface_ips.contains(&addr.ip())
    });
    if matches_local {
        NatType::None
    } else {
        NatType::PortRestricted
    }
}

/// Prepare observed external candidates for `AQPM` punch coordination.
///
/// Drops our active relay IP (so peers never spray the relay instead of our
/// NAT) and filters/deduplicates within `permitted`. When behind a symmetric
/// NAT with more than [`crate::relay_punch::MAX_RELAY_PUNCH_CANDIDATES`]
/// observed ports, keeps the highest (newest) ports of whichever per-IP group
/// overflows the cap in ascending port order so the receiver's linear-stride
/// detector observes `+d` rather than an inverted `-d`.
fn prepare_observed_punch_candidates(
    observed: impl IntoIterator<Item = SocketAddr>,
    relay_ip: Option<IpAddr>,
    symmetric: bool,
    permitted: ReachabilityScope,
) -> Vec<SocketAddr> {
    let mut allowed: Vec<SocketAddr> = Vec::new();
    for addr in observed {
        let addr = normalize_socket_addr(addr);
        if relay_ip.is_some_and(|rip| addr.ip() == rip) {
            continue;
        }
        if crate::relay_punch::is_candidate_allowed(addr, permitted) && !allowed.contains(&addr) {
            allowed.push(addr);
        }
    }
    let cap = crate::relay_punch::MAX_RELAY_PUNCH_CANDIDATES;
    if !symmetric || allowed.len() <= cap {
        return allowed;
    }
    allowed.sort_by_key(|a| (crate::relay_punch::candidate_rank(a), a.ip(), a.port()));
    let mut selected = Vec::with_capacity(cap);
    let mut i = 0;
    while i < allowed.len() && selected.len() < cap {
        let ip = allowed[i].ip();
        let start = i;
        while i < allowed.len() && allowed[i].ip() == ip {
            i += 1;
        }
        let group = &allowed[start..i];
        let remaining = cap - selected.len();
        let take_from = group.len().saturating_sub(remaining);
        selected.extend_from_slice(&group[take_from..]);
    }
    selected
}

/// Our candidates for the peer: observed external addresses (excluding our own
/// active relay IP), router mappings, then interface addresses on our bound
/// ports, filtered to `permitted` and capped to [`crate::relay_punch::MAX_RELAY_PUNCH_CANDIDATES`].
fn local_punch_candidates(
    inner: &NatTraversalEndpoint,
    state: &RelayPunchState,
    permitted: ReachabilityScope,
) -> Vec<SocketAddr> {
    if let Some(candidates) = state.candidate_override() {
        return sanitize_candidates(candidates, permitted);
    }
    let relay_ip = inner
        .relay_public_addr()
        .map(|a| normalize_socket_addr(a).ip());
    let mut out = prepare_observed_punch_candidates(
        inner
            .get_all_observed_external_addresses()
            .unwrap_or_default(),
        relay_ip,
        inner.symmetric_nat_families().any(),
        permitted,
    );
    out.extend(state.mapped_addrs());
    let mut interface_ips: Option<Vec<IpAddr>> = None;
    for bound in inner.physical_local_addrs() {
        let bound = normalize_socket_addr(bound);
        if !bound.ip().is_unspecified() {
            out.push(bound);
            continue;
        }
        let ips = interface_ips.get_or_insert_with(crate::host_addrs::interface_ips);
        for ip in ips.iter() {
            if ip.is_ipv4() == bound.is_ipv4() || bound.is_ipv6() {
                out.push(SocketAddr::new(*ip, bound.port()));
            }
        }
    }
    sanitize_candidates(out, permitted)
}

/// Authenticated evidence for `peer_id`'s IPs: hinted and cached addresses,
/// `ADD_ADDRESS` candidates, and the remote IPs of its open physical
/// connections. What the peer claims in an `AQPM` message is not evidence.
async fn peer_ip_evidence(
    bootstrap_cache: &BootstrapCache,
    peer_hint_records: &RwLock<HashMap<PeerId, PeerHintRecord>>,
    inner: &NatTraversalEndpoint,
    peer_id: PeerId,
) -> PeerEvidence {
    let mut evidence = PeerEvidence::default();
    if let Some(record) = peer_hint_records.read().await.get(&peer_id) {
        for addr in &record.addrs {
            evidence.insert(*addr);
        }
    }
    if let Some(cached) = bootstrap_cache.get_peer(&peer_id).await {
        for addr in cached.addresses {
            evidence.insert(addr);
        }
    }
    for candidate in inner.get_transport_candidates(peer_id) {
        if let Some(addr) = candidate.address.as_socket_addr() {
            evidence.insert(addr);
        }
    }
    for connection in inner.open_connections_for(&peer_id) {
        if connection.local_slot().is_physical() {
            evidence.insert(connection.remote_address());
        }
    }
    evidence
}

/// Opener targets the responder may use: the request's candidates in their
/// order, filtered by scope and by `evidence`. Also returns how many
/// in-scope candidates were refused for lack of evidence.
fn responder_targets(
    candidates: Vec<SocketAddr>,
    evidence: &PeerEvidence,
    permitted: ReachabilityScope,
) -> (Vec<SocketAddr>, usize) {
    let in_scope = ordered_candidates(candidates, permitted);
    let total = in_scope.len();
    let targets = evidence.filter(in_scope, permitted);
    let refused = total - targets.len();
    (targets, refused)
}

impl P2pEndpoint {
    /// Give the socket's relay-punch state a way to look up peer evidence.
    /// The source holds the inner endpoint weakly: the inner endpoint owns
    /// the socket that owns the state.
    pub(super) fn install_relay_punch_evidence_source(&self) {
        let Some(state) = self.inner.relay_punch_state() else {
            return;
        };
        let bootstrap_cache = Arc::clone(&self.bootstrap_cache);
        let hints = Arc::clone(&self.peer_hint_records);
        let inner = Arc::downgrade(&self.inner);
        state.set_evidence_source(EvidenceSource(Arc::new(move |peer_id| {
            let bootstrap_cache = Arc::clone(&bootstrap_cache);
            let hints = Arc::clone(&hints);
            let inner = inner.clone();
            Box::pin(async move {
                match inner.upgrade() {
                    Some(inner) => {
                        peer_ip_evidence(&bootstrap_cache, &hints, &inner, peer_id).await
                    }
                    None => PeerEvidence::default(),
                }
            })
        })));
    }

    /// Run one `AQPM` exchange with `peer_id` over `relayed` and return the
    /// probe targets: at most [`crate::relay_punch::MAX_LEARNED_OPENER_SOURCES`] learned opener
    /// sources, then the responder's fresh candidates, then `stale`,
    /// deduplicated and capped at `MAX_CONCURRENT_PROBE_PATHS`.
    ///
    /// `None` when the peer declines, does not answer, or does not speak
    /// `AQPM`; the caller then probes `stale` unilaterally.
    pub(super) async fn coordinate_relay_punch(
        &self,
        relayed: &crate::high_level::Connection,
        peer_id: PeerId,
        relay_addr: SocketAddr,
        round: u32,
        stale: &[SocketAddr],
    ) -> Option<Vec<SocketAddr>> {
        if self.disable_relay_punch.load(Ordering::Relaxed) {
            return None;
        }
        let state = self.inner.relay_punch_state()?;
        let socket = self.inner.multiplexed_socket()?;
        let permitted = permitted_scope(relay_addr);
        let local_nat = local_nat_type(&self.inner, &state);
        let rtt = relayed.rtt();
        let request = RelayPunchRequest {
            round,
            rtt_ms: u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX),
            local_nat_type: nat_type_code(local_nat),
            candidates: local_punch_candidates(&self.inner, &state, permitted),
        };
        let sent_at = Instant::now();
        let response = match request_relay_punch(relayed, &request).await {
            Some(response) if response.accepted => response,
            other => {
                self.migration_stats
                    .relay_punch_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    declined = other.is_some(),
                    "AQPM coordination unavailable; probing unilaterally"
                );
                return None;
            }
        };
        self.migration_stats
            .relay_punch_coordinated
            .fetch_add(1, Ordering::Relaxed);
        let evidence = state.evidence_for(peer_id).await;
        let ordered_remote = ordered_candidates(response.candidates, permitted);
        let remote_candidates = sanitize_candidates(ordered_remote.iter().copied(), permitted);
        if !self
            .relay_migration_wait(Duration::from_millis(u64::from(response.delay_ms)), relayed)
            .await
        {
            return None;
        }

        // Low #3 / H1: the responder names the spray IP, so spray only
        // toward an IP we already hold evidence for (and never the relay IP).
        let remote_nat = nat_type_from_code(response.remote_nat_type);
        let config = SymmetricSprayConfig::default();
        let relay_ip = normalize_socket_addr(relay_addr).ip();
        let spray_input: Vec<SocketAddr> = evidence
            .filter(ordered_remote, permitted)
            .into_iter()
            .filter(|addr| normalize_socket_addr(*addr).ip() != relay_ip)
            .collect();
        if let Some(plan) = plan_easy_hard_spray(local_nat, remote_nat, &spray_input, &config)
            && evidence.contains(plan.target_ip())
            && state
                .spray_cooldown
                .try_acquire(plan.target_ip(), Instant::now())
        {
            debug!(target_ip = %plan.target_ip(), ports = plan.ports().len(), "AQPM Easy-to-Hard spray");
            tokio::spawn(send_openers(
                socket,
                Arc::clone(&state),
                SocketSlotId::PRIMARY,
                OpenerPlan {
                    spray: plan.targets(),
                    spray_pacing: config.pacing,
                    ..OpenerPlan::default()
                },
                self.shutdown.child_token(),
            ));
        }

        // M1: an opener counts only inside the request's window, from an
        // IP the responder named and we hold evidence for (loopback context
        // excepted), and never takes more than two slots.
        let remote_ips: Vec<IpAddr> = remote_candidates.iter().map(SocketAddr::ip).collect();
        let learned = state
            .openers
            .sources_from(sent_at, learned_opener_window(rtt), |source| {
                let source = normalize_socket_addr(source);
                remote_ips.contains(&source.ip())
                    && evidence.permits(source, permitted)
                    && is_candidate_allowed(source, permitted)
            });
        let mut merged: Vec<SocketAddr> = Vec::with_capacity(crate::MAX_CONCURRENT_PROBE_PATHS);
        for addr in learned
            .into_iter()
            .chain(remote_candidates)
            .chain(stale.iter().copied().map(normalize_socket_addr))
        {
            if merged.len() >= crate::MAX_CONCURRENT_PROBE_PATHS {
                break;
            }
            if !super::is_relay_direct_candidate(addr, relay_addr)
                && !is_synthetic_virtual_addr(addr)
                && !merged.contains(&addr)
            {
                merged.push(addr);
            }
        }
        Some(merged)
    }

    /// Serve one inbound `AQPM` stream on its own task. `prefix` holds bytes
    /// the stream demux already consumed.
    pub(super) fn spawn_relay_punch_responder(
        inner: &Arc<NatTraversalEndpoint>,
        connection: &crate::high_level::Connection,
        peer_id: PeerId,
        mut send: crate::high_level::SendStream,
        mut recv: crate::high_level::RecvStream,
        prefix: Vec<u8>,
        shutdown: &CancellationToken,
    ) {
        let (Some(state), Some(socket)) = (inner.relay_punch_state(), inner.multiplexed_socket())
        else {
            let _ = send.reset(crate::VarInt::from_u32(0));
            return;
        };
        let Some(in_flight) = state.enter(peer_id) else {
            debug!(?peer_id, "AQPM request over the in-flight limit");
            let _ = send.reset(crate::VarInt::from_u32(0));
            return;
        };
        let inner = Arc::clone(inner);
        let connection = connection.clone();
        let shutdown = shutdown.child_token();
        tokio::spawn(async move {
            let _in_flight = in_flight;
            let context = normalize_socket_addr(connection.remote_address());
            let permitted = permitted_scope(context);
            let local_nat = local_nat_type(&inner, &state);
            let nat_code = nat_type_code(local_nat);
            let Some(request) = read_request(&mut recv, prefix).await else {
                let _ = write_response(&mut send, &RelayPunchResponse::rejected(nat_code)).await;
                return;
            };
            if !state.limiter.try_acquire(peer_id, Instant::now()) {
                debug!(?peer_id, "AQPM request rate limited");
                let _ = write_response(&mut send, &RelayPunchResponse::rejected(nat_code)).await;
                return;
            }
            // H1: openers go only to IPs we hold evidence for (never our own relay IP).
            let evidence = state.evidence_for(peer_id).await;
            let local_relay_ip = inner
                .relay_public_addr()
                .map(|a| normalize_socket_addr(a).ip());
            let filtered_candidates: Vec<SocketAddr> = request
                .candidates
                .into_iter()
                .filter(|addr| {
                    local_relay_ip.is_none_or(|rip| normalize_socket_addr(*addr).ip() != rip)
                })
                .collect();
            let (targets, refused) = responder_targets(filtered_candidates, &evidence, permitted);
            if refused > 0 {
                state
                    .openers_refused
                    .fetch_add(refused as u64, Ordering::Relaxed);
                debug!(
                    ?peer_id,
                    refused, "AQPM candidates without evidence refused"
                );
            }
            let delay_ms = responder_delay_ms(request.rtt_ms);
            let response = RelayPunchResponse {
                accepted: true,
                delay_ms,
                remote_nat_type: nat_code,
                candidates: local_punch_candidates(&inner, &state, permitted),
            };
            if !write_response(&mut send, &response).await {
                return;
            }
            // The claimed NAT type alone cannot start a spray: the targets
            // are evidence-backed and the per-IP budget still applies.
            let config = SymmetricSprayConfig::default();
            let remote_nat = nat_type_from_code(request.local_nat_type);
            let spray = plan_easy_hard_spray(local_nat, remote_nat, &targets, &config)
                .filter(|plan| {
                    evidence.contains(plan.target_ip())
                        && state
                            .spray_cooldown
                            .try_acquire(plan.target_ip(), Instant::now())
                })
                .map(|plan| plan.targets())
                .unwrap_or_default();
            let slot = if connection.local_slot().is_physical() {
                connection.local_slot()
            } else {
                SocketSlotId::PRIMARY
            };
            let plan = OpenerPlan {
                targets,
                waves: opener_wave_offsets(delay_ms),
                spray,
                spray_pacing: config.pacing,
                loopback_exempt: permitted == ReachabilityScope::Loopback,
            };
            let sent = send_openers(socket, Arc::clone(&state), slot, plan, shutdown).await;
            debug!(?peer_id, round = request.round, sent, "AQPM request served");
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("socket address")
    }

    /// H1: a third-party IP the peer names is refused; only evidence-backed
    /// IPs remain.
    #[test]
    fn responder_refuses_candidates_without_evidence() {
        let evidence: PeerEvidence = [addr("198.51.100.20:5000")].into_iter().collect();
        let (targets, refused) = responder_targets(
            vec![addr("203.0.113.66:443"), addr("198.51.100.20:6000")],
            &evidence,
            ReachabilityScope::Global,
        );
        assert_eq!(targets, vec![addr("198.51.100.20:6000")]);
        assert_eq!(refused, 1);

        let (targets, refused) = responder_targets(
            vec![addr("203.0.113.66:443")],
            &PeerEvidence::default(),
            ReachabilityScope::Global,
        );
        assert!(targets.is_empty(), "no evidence, no openers");
        assert_eq!(refused, 1);
    }

    #[test]
    fn loopback_needs_a_loopback_context() {
        let none = PeerEvidence::default();
        let (targets, _) = responder_targets(
            vec![addr("127.0.0.1:9000")],
            &none,
            ReachabilityScope::Loopback,
        );
        assert_eq!(targets, vec![addr("127.0.0.1:9000")]);
        let (targets, _) = responder_targets(
            vec![addr("127.0.0.1:9000")],
            &none,
            ReachabilityScope::Global,
        );
        assert!(targets.is_empty());
        let (targets, refused) = responder_targets(
            vec![addr("203.0.113.66:443")],
            &none,
            ReachabilityScope::Loopback,
        );
        assert!(
            targets.is_empty() && refused == 1,
            "a loopback context does not excuse a global target"
        );
    }

    #[test]
    fn evidence_ignores_virtual_and_matches_mapped_v4() {
        let evidence: PeerEvidence = [
            addr("[fd00:53a0:5251::9]:9000"),
            addr("[::ffff:198.51.100.20]:5000"),
        ]
        .into_iter()
        .collect();
        assert!(evidence.contains("198.51.100.20".parse().expect("ip")));
        assert!(!evidence.contains("fd00:53a0:5251::9".parse().expect("ip")));
    }

    #[test]
    fn symmetric_over_eight_observed_ports_keeps_newest_ascending_for_linear_spray() {
        let relay_ip: IpAddr = "198.52.1.10".parse().expect("relay ip");
        let mut observed: Vec<SocketAddr> = (40001u16..=40012)
            .map(|p| SocketAddr::new("198.52.3.10".parse().expect("ip"), p))
            .collect();
        observed.push(SocketAddr::new(relay_ip, 5483));

        let prepared = prepare_observed_punch_candidates(
            observed,
            Some(relay_ip),
            true,
            ReachabilityScope::Global,
        );
        let wire = sanitize_candidates(prepared, ReachabilityScope::Global);
        let expected: Vec<SocketAddr> = (40005u16..=40012)
            .map(|p| SocketAddr::new("198.52.3.10".parse().expect("ip"), p))
            .collect();
        assert_eq!(wire, expected);

        let targets = ordered_candidates(wire, ReachabilityScope::Global);
        let plan = plan_easy_hard_spray(
            NatType::PortRestricted,
            NatType::Symmetric,
            &targets,
            &SymmetricSprayConfig::default(),
        )
        .expect("linear spray plan");
        match plan {
            crate::symmetric_spray::SprayPlan::LinearDelta { target_ip, ports } => {
                assert_eq!(target_ip, "198.52.3.10".parse::<IpAddr>().expect("ip"));
                assert_eq!(
                    ports.first().copied(),
                    Some(40013),
                    "first sprayed port must be top + 1, got {ports:?}"
                );
            }
            other => panic!("expected LinearDelta, got {other:?}"),
        }
    }

    #[test]
    fn symmetric_dual_stack_overflow_preserves_ipv6_and_newest_v4_ascending() {
        let v6 = addr("[2001:db8:3::10]:5483");
        let mut observed = vec![v6, addr("10.10.3.2:5483")];
        observed.extend(
            (40001u16..=40010).map(|p| SocketAddr::new("198.52.3.10".parse().expect("ip"), p)),
        );

        let prepared =
            prepare_observed_punch_candidates(observed, None, true, ReachabilityScope::Global);
        let wire = sanitize_candidates(prepared, ReachabilityScope::Global);
        let mut expected = vec![v6];
        expected.extend(
            (40004u16..=40010).map(|p| SocketAddr::new("198.52.3.10".parse().expect("ip"), p)),
        );
        assert_eq!(wire, expected);

        let targets = ordered_candidates(wire, ReachabilityScope::Global);
        let plan = plan_easy_hard_spray(
            NatType::PortRestricted,
            NatType::Symmetric,
            &targets,
            &SymmetricSprayConfig::default(),
        )
        .expect("linear spray plan");
        match plan {
            crate::symmetric_spray::SprayPlan::LinearDelta { target_ip, ports } => {
                assert_eq!(target_ip, "198.52.3.10".parse::<IpAddr>().expect("ip"));
                assert_eq!(ports.first().copied(), Some(40011));
            }
            other => panic!("expected LinearDelta, got {other:?}"),
        }
    }
}
