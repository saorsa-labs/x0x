// Copyright 2026 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Easy ↔ Hard port-spray planning (ADR-025 Pillar 3B).
//!
//! A peer behind an endpoint-independent mapping NAT ("Easy") cannot predict
//! which external port a peer behind an endpoint-dependent mapping NAT
//! ("Hard", [`NatType::Symmetric`]) allocates for the new flow toward it. The
//! Easy side opens its own filter for a bounded set of predicted ports on the
//! Hard side's IP. The Hard side's `PATH_CHALLENGE` then passes when its new
//! external port is in that set.
//!
//! Everything here is pure and bounded: the planner returns at most
//! [`MAX_LINEAR_DELTA_PORTS`] or [`MAX_BIRTHDAY_PROBE_PORTS`] ports and never
//! plans for Easy ↔ Easy or Hard ↔ Hard pairs.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use rand::Rng;

use crate::node_status::NatType;
use crate::reachability::{ReachabilityScope, socket_addr_scope};
use crate::shared::normalize_socket_addr;

/// Largest stride magnitude treated as a linear allocator.
pub(crate) const MAX_LINEAR_STRIDE: i32 = 16;

/// Upper bound on ports in a [`SprayPlan::LinearDelta`].
pub(crate) const MAX_LINEAR_DELTA_PORTS: usize = 32;

/// Upper bound on ports in a [`SprayPlan::BirthdayParadox`].
pub(crate) const MAX_BIRTHDAY_PROBE_PORTS: usize = 128;

/// Default birthday burst. The Hard side opens one or a few mappings per
/// round, so a wide random spray costs many packets for a small chance; the
/// per-destination budget in `relay_punch` caps it further.
pub(crate) const DEFAULT_BIRTHDAY_BURST: usize = 16;

/// Distinct observed ports needed before a random (birthday) spray: proof
/// that the Hard side allocates many unpredictable mappings. With fewer,
/// the linear-delta plan is used.
pub(crate) const MIN_BIRTHDAY_EVIDENCE_PORTS: usize = 3;

/// Upper bound on spray packets for one peer per cooldown window.
pub(crate) const MAX_SPRAY_PACKETS_PER_PEER: usize = 256;

/// Minimum spacing between sprays toward one peer.
pub(crate) const SPRAY_PEER_COOLDOWN: Duration = Duration::from_secs(30);

/// Lowest destination port a spray targets.
pub(crate) const MIN_SPRAY_PORT: u16 = 1024;

/// Minimum spacing between any two sprays, across all peers. With the
/// per-spray cap this bounds spray output to `MAX_SPRAY_PACKETS_PER_PEER`
/// packets per second even when a peer rotates the target IP it claims.
pub(crate) const SPRAY_GLOBAL_INTERVAL: Duration = Duration::from_secs(1);

/// Bound on per-peer cooldown entries.
const SPRAY_COOLDOWN_MAX_PEERS: usize = 1024;

/// Spray planner limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SymmetricSprayConfig {
    /// Radius around the base port for a linear-delta plan.
    pub(crate) linear_radius: u16,
    /// Port count for a birthday-paradox plan.
    pub(crate) birthday_ports: usize,
    /// Spacing between spray packets.
    pub(crate) pacing: Duration,
}

impl Default for SymmetricSprayConfig {
    fn default() -> Self {
        Self {
            linear_radius: MAX_LINEAR_STRIDE as u16,
            birthday_ports: DEFAULT_BIRTHDAY_BURST,
            pacing: Duration::from_millis(2),
        }
    }
}

/// Ports to spray on the Hard side's IP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SprayPlan {
    /// Ports near the last observed external port.
    LinearDelta { target_ip: IpAddr, ports: Vec<u16> },
    /// Random ports, for an allocator with no detectable pattern.
    BirthdayParadox { target_ip: IpAddr, ports: Vec<u16> },
}

impl SprayPlan {
    pub(crate) fn target_ip(&self) -> IpAddr {
        match self {
            Self::LinearDelta { target_ip, .. } | Self::BirthdayParadox { target_ip, .. } => {
                *target_ip
            }
        }
    }

    pub(crate) fn ports(&self) -> &[u16] {
        match self {
            Self::LinearDelta { ports, .. } | Self::BirthdayParadox { ports, .. } => ports,
        }
    }

    /// Spray destinations, capped at [`MAX_SPRAY_PACKETS_PER_PEER`].
    pub(crate) fn targets(&self) -> Vec<SocketAddr> {
        let ip = self.target_ip();
        self.ports()
            .iter()
            .take(MAX_SPRAY_PACKETS_PER_PEER)
            .map(|&port| SocketAddr::new(ip, port))
            .collect()
    }
}

/// Endpoint-independent mapping: the external port is stable per local port.
pub(crate) fn is_easy_nat(nat: NatType) -> bool {
    matches!(
        nat,
        NatType::None | NatType::FullCone | NatType::AddressRestricted | NatType::PortRestricted
    )
}

/// The constant stride between consecutive observed external ports, when all
/// steps agree and `1 <= |stride| <= 16`.
pub(crate) fn detect_linear_stride(ports: &[u16]) -> Option<i32> {
    if ports.len() < 2 {
        return None;
    }
    let mut stride = None;
    for pair in ports.windows(2) {
        let step = i32::from(pair[1]) - i32::from(pair[0]);
        if step == 0 || step.abs() > MAX_LINEAR_STRIDE {
            return None;
        }
        match stride {
            None => stride = Some(step),
            Some(previous) if previous != step => return None,
            Some(_) => {}
        }
    }
    stride
}

/// Up to [`MAX_LINEAR_DELTA_PORTS`] ports around `base_port`.
///
/// With a stride, the next allocations along that stride come first, then the
/// opposite direction. Without one, ports alternate `+1, -1, +2, -2, ...` up to
/// `radius`. Ports below [`MIN_SPRAY_PORT`] are skipped.
pub(crate) fn plan_linear_delta_ports(
    base_port: u16,
    stride: Option<i32>,
    radius: u16,
) -> Vec<u16> {
    let radius = i32::from(radius.clamp(1, MAX_LINEAR_STRIDE as u16));
    let mut out = Vec::with_capacity(MAX_LINEAR_DELTA_PORTS);
    let push = |offset: i32, out: &mut Vec<u16>| {
        let port = i32::from(base_port) + offset;
        if let Ok(port) = u16::try_from(port) {
            if port >= MIN_SPRAY_PORT && !out.contains(&port) && out.len() < MAX_LINEAR_DELTA_PORTS
            {
                out.push(port);
            }
        }
    };
    match stride {
        Some(stride) => {
            let steps = (MAX_LINEAR_DELTA_PORTS as i32 * 3 / 4).max(1);
            for k in 1..=steps {
                push(stride * k, &mut out);
            }
            for k in 1..=radius {
                push(-stride.signum() * k, &mut out);
            }
        }
        None => {
            for k in 1..=radius {
                push(k, &mut out);
                push(-k, &mut out);
            }
        }
    }
    out
}

/// Up to `min(count, MAX_BIRTHDAY_PROBE_PORTS)` distinct random ports in
/// `MIN_SPRAY_PORT..=65535`, none of them in `exclude`.
pub(crate) fn plan_birthday_paradox_ports(
    count: usize,
    exclude: &[u16],
    rng: &mut impl Rng,
) -> Vec<u16> {
    let count = count.min(MAX_BIRTHDAY_PROBE_PORTS);
    let mut seen: HashSet<u16> = exclude.iter().copied().collect();
    let mut out = Vec::with_capacity(count);
    // The port space has ~64k entries, so collisions are rare; the attempt
    // bound only guards against a pathological `exclude`.
    let mut attempts = 0usize;
    while out.len() < count && attempts < count.saturating_mul(16) {
        attempts += 1;
        let port = rng.gen_range(MIN_SPRAY_PORT..=u16::MAX);
        if seen.insert(port) {
            out.push(port);
        }
    }
    out
}

/// Plan a spray when exactly one side is Hard and the other is Easy.
///
/// `remote_observed` are the Hard side's external addresses in observation
/// order (not ranked or sorted), so the stride reflects allocation order.
/// Only globally scoped addresses on one IP are used: a spray toward a
/// private or loopback target would never cross a NAT. A random spray needs
/// [`MIN_BIRTHDAY_EVIDENCE_PORTS`] distinct ports with no stride; otherwise
/// the plan is linear around the last port.
pub(crate) fn plan_easy_hard_spray(
    local_nat: NatType,
    remote_nat: NatType,
    remote_observed: &[SocketAddr],
    config: &SymmetricSprayConfig,
) -> Option<SprayPlan> {
    plan_easy_hard_spray_with_rng(
        local_nat,
        remote_nat,
        remote_observed,
        config,
        &mut rand::thread_rng(),
    )
}

/// [`plan_easy_hard_spray`] with a caller-supplied random source.
pub(crate) fn plan_easy_hard_spray_with_rng(
    local_nat: NatType,
    remote_nat: NatType,
    remote_observed: &[SocketAddr],
    config: &SymmetricSprayConfig,
    rng: &mut impl Rng,
) -> Option<SprayPlan> {
    if !(is_easy_nat(local_nat) && remote_nat == NatType::Symmetric) {
        return None;
    }
    let observed: Vec<SocketAddr> = remote_observed
        .iter()
        .map(|addr| normalize_socket_addr(*addr))
        .filter(|addr| socket_addr_scope(*addr) == Some(ReachabilityScope::Global))
        .collect();
    // Prefer the IP with the most distinct observed ports (the family actually
    // exhibiting endpoint-dependent mapping on dual-stack peers), breaking ties
    // by first-seen order.
    let mut distinct_by_ip: HashMap<IpAddr, HashSet<u16>> = HashMap::new();
    let mut ip_order: Vec<IpAddr> = Vec::new();
    for addr in &observed {
        if addr.port() == 0 {
            continue;
        }
        let entry = distinct_by_ip.entry(addr.ip()).or_insert_with(|| {
            ip_order.push(addr.ip());
            HashSet::new()
        });
        entry.insert(addr.port());
    }
    let mut best_ip: Option<(IpAddr, usize)> = None;
    for ip in ip_order {
        let count = distinct_by_ip.get(&ip).map_or(0, HashSet::len);
        if best_ip.is_none_or(|(_, best)| count > best) {
            best_ip = Some((ip, count));
        }
    }
    let target_ip = best_ip?.0;
    let ports: Vec<u16> = observed
        .iter()
        .filter(|addr| addr.ip() == target_ip && addr.port() != 0)
        .map(SocketAddr::port)
        .collect();
    let stride = detect_linear_stride(&ports);
    let distinct = ports.iter().collect::<HashSet<_>>().len();
    if let Some(&base) = ports.last() {
        if stride.is_some() || distinct < MIN_BIRTHDAY_EVIDENCE_PORTS {
            let planned = plan_linear_delta_ports(base, stride, config.linear_radius);
            if !planned.is_empty() {
                return Some(SprayPlan::LinearDelta {
                    target_ip,
                    ports: planned,
                });
            }
        }
    }
    // `get_all_observed_external_addresses` can collect ports out of
    // allocation order (e.g. from a hash map) or miss an intermediate flow.
    // Check sorted distinct ports for a linear stride or tight linear cluster
    // before falling back to random birthday-paradox probing.
    let mut sorted = ports.clone();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() >= 2 {
        let sorted_stride = detect_linear_stride(&sorted).or_else(|| {
            let span = i32::from(*sorted.last()?) - i32::from(*sorted.first()?);
            let max_span = MAX_LINEAR_STRIDE.saturating_mul(sorted.len() as i32);
            (span <= max_span).then_some(1)
        });
        if let (Some(stride), Some(&base)) = (sorted_stride, sorted.last()) {
            let planned = plan_linear_delta_ports(base, Some(stride), config.linear_radius);
            if !planned.is_empty() {
                return Some(SprayPlan::LinearDelta {
                    target_ip,
                    ports: planned,
                });
            }
        }
    }
    let planned = plan_birthday_paradox_ports(config.birthday_ports, &ports, rng);
    (!planned.is_empty()).then_some(SprayPlan::BirthdayParadox {
        target_ip,
        ports: planned,
    })
}

/// Per-peer spray cooldown, bounded to `SPRAY_COOLDOWN_MAX_PEERS` entries.
#[derive(Debug, Default)]
pub(crate) struct SprayCooldown {
    last: parking_lot::Mutex<HashMap<IpAddr, Instant>>,
    last_any: parking_lot::Mutex<Option<Instant>>,
}

impl SprayCooldown {
    /// Claim a spray toward `target` at `now`; `false` while `target` or the
    /// global gate is cooling down, or when the table is full of live entries.
    pub(crate) fn try_acquire(&self, target: IpAddr, now: Instant) -> bool {
        let mut last_any = self.last_any.lock();
        if last_any.is_some_and(|at| now.saturating_duration_since(at) < SPRAY_GLOBAL_INTERVAL) {
            return false;
        }
        let mut last = self.last.lock();
        if let Some(previous) = last.get(&target) {
            if now.saturating_duration_since(*previous) < SPRAY_PEER_COOLDOWN {
                return false;
            }
        } else if last.len() >= SPRAY_COOLDOWN_MAX_PEERS {
            last.retain(|_, at| now.saturating_duration_since(*at) < SPRAY_PEER_COOLDOWN);
            if last.len() >= SPRAY_COOLDOWN_MAX_PEERS {
                return false;
            }
        }
        last.insert(target, now);
        *last_any = Some(now);
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("socket address")
    }

    #[test]
    fn stride_detection_accepts_consistent_small_steps() {
        assert_eq!(detect_linear_stride(&[40000, 40002, 40004]), Some(2));
        assert_eq!(detect_linear_stride(&[40010, 40009]), Some(-1));
        assert_eq!(detect_linear_stride(&[40000, 40016]), Some(16));
    }

    #[test]
    fn stride_detection_rejects_noise() {
        assert_eq!(detect_linear_stride(&[]), None);
        assert_eq!(detect_linear_stride(&[40000]), None);
        assert_eq!(detect_linear_stride(&[40000, 40000]), None);
        assert_eq!(detect_linear_stride(&[40000, 40017]), None);
        assert_eq!(detect_linear_stride(&[40000, 40002, 40005]), None);
    }

    #[test]
    fn linear_delta_follows_stride_and_is_bounded() {
        let ports = plan_linear_delta_ports(50000, Some(2), 16);
        assert_eq!(&ports[..3], &[50002, 50004, 50006]);
        assert!(ports.len() <= MAX_LINEAR_DELTA_PORTS);
        let unique: HashSet<u16> = ports.iter().copied().collect();
        assert_eq!(unique.len(), ports.len());
    }

    #[test]
    fn linear_delta_without_stride_alternates() {
        let ports = plan_linear_delta_ports(50000, None, 3);
        assert_eq!(ports, vec![50001, 49999, 50002, 49998, 50003, 49997]);
    }

    #[test]
    fn linear_delta_clamps_to_port_range() {
        let low = plan_linear_delta_ports(1025, None, 16);
        assert!(low.iter().all(|&p| p >= MIN_SPRAY_PORT));
        let high = plan_linear_delta_ports(65534, Some(1), 16);
        assert!(high.contains(&65535));
        assert!(high.len() <= MAX_LINEAR_DELTA_PORTS);
    }

    #[test]
    fn birthday_ports_are_distinct_bounded_and_exclude() {
        let mut rng = StdRng::seed_from_u64(7);
        let ports = plan_birthday_paradox_ports(10_000, &[2000], &mut rng);
        assert_eq!(ports.len(), MAX_BIRTHDAY_PROBE_PORTS);
        let unique: HashSet<u16> = ports.iter().copied().collect();
        assert_eq!(unique.len(), ports.len());
        assert!(ports.iter().all(|&p| p >= MIN_SPRAY_PORT && p != 2000));
    }

    #[test]
    fn spray_only_for_easy_to_hard() {
        let mut rng = StdRng::seed_from_u64(1);
        let config = SymmetricSprayConfig::default();
        let observed = [addr("203.0.113.9:40000"), addr("203.0.113.9:40002")];
        for (local, remote) in [
            (NatType::FullCone, NatType::PortRestricted),
            (NatType::Symmetric, NatType::Symmetric),
            (NatType::Symmetric, NatType::FullCone),
            (NatType::Unknown, NatType::Symmetric),
        ] {
            assert!(
                plan_easy_hard_spray_with_rng(local, remote, &observed, &config, &mut rng)
                    .is_none(),
                "{local:?} -> {remote:?} must not spray"
            );
        }
        let plan = plan_easy_hard_spray_with_rng(
            NatType::PortRestricted,
            NatType::Symmetric,
            &observed,
            &config,
            &mut rng,
        )
        .expect("easy to hard plans");
        assert!(matches!(plan, SprayPlan::LinearDelta { .. }));
        assert_eq!(plan.ports()[0], 40004);
        assert_eq!(plan.target_ip(), addr("203.0.113.9:1").ip());
    }

    #[test]
    fn spray_falls_back_to_birthday_without_pattern() {
        let mut rng = StdRng::seed_from_u64(3);
        let observed = [
            addr("203.0.113.9:40000"),
            addr("203.0.113.9:51234"),
            addr("203.0.113.9:33333"),
        ];
        let plan = plan_easy_hard_spray_with_rng(
            NatType::None,
            NatType::Symmetric,
            &observed,
            &SymmetricSprayConfig::default(),
            &mut rng,
        )
        .expect("plan");
        assert!(matches!(plan, SprayPlan::BirthdayParadox { .. }));
        assert_eq!(plan.ports().len(), DEFAULT_BIRTHDAY_BURST);
        assert!(plan.targets().len() <= MAX_SPRAY_PACKETS_PER_PEER);
    }

    /// M2: one or two mappings are not evidence for a random allocator;
    /// the plan stays linear and small.
    #[test]
    fn birthday_needs_multi_port_evidence() {
        let mut rng = StdRng::seed_from_u64(9);
        let config = SymmetricSprayConfig::default();
        for observed in [
            vec![addr("203.0.113.9:40000")],
            vec![addr("203.0.113.9:40000"), addr("203.0.113.9:51234")],
        ] {
            let plan = plan_easy_hard_spray_with_rng(
                NatType::FullCone,
                NatType::Symmetric,
                &observed,
                &config,
                &mut rng,
            )
            .expect("plan");
            assert!(
                matches!(plan, SprayPlan::LinearDelta { .. }),
                "{observed:?} -> {plan:?}"
            );
            assert!(plan.ports().len() <= MAX_LINEAR_DELTA_PORTS);
        }
    }

    /// Low #4: the stride follows observation order, not sorted order.
    #[test]
    fn stride_uses_observation_order() {
        let mut rng = StdRng::seed_from_u64(11);
        let observed = [
            addr("203.0.113.9:40006"),
            addr("203.0.113.9:40004"),
            addr("203.0.113.9:40002"),
        ];
        let plan = plan_easy_hard_spray_with_rng(
            NatType::FullCone,
            NatType::Symmetric,
            &observed,
            &SymmetricSprayConfig::default(),
            &mut rng,
        )
        .expect("plan");
        assert_eq!(&plan.ports()[..2], &[40000, 39998], "descending allocator");
    }

    #[test]
    fn spray_ignores_non_global_targets() {
        let mut rng = StdRng::seed_from_u64(5);
        let observed = [addr("192.168.1.5:40000"), addr("127.0.0.1:40001")];
        assert!(
            plan_easy_hard_spray_with_rng(
                NatType::FullCone,
                NatType::Symmetric,
                &observed,
                &SymmetricSprayConfig::default(),
                &mut rng,
            )
            .is_none()
        );
    }

    #[test]
    fn cooldown_limits_repeat_sprays() {
        let cooldown = SprayCooldown::default();
        let ip: IpAddr = "203.0.113.9".parse().expect("ip");
        let now = Instant::now();
        assert!(cooldown.try_acquire(ip, now));
        assert!(!cooldown.try_acquire(ip, now + Duration::from_secs(5)));
        assert!(cooldown.try_acquire(ip, now + SPRAY_PEER_COOLDOWN));
    }

    #[test]
    fn cooldown_gates_sprays_across_peers() {
        let cooldown = SprayCooldown::default();
        let now = Instant::now();
        let first: IpAddr = "203.0.113.9".parse().expect("ip");
        let second: IpAddr = "198.51.100.9".parse().expect("ip");
        assert!(cooldown.try_acquire(first, now));
        assert!(
            !cooldown.try_acquire(second, now + Duration::from_millis(100)),
            "a rotated target IP still waits for the global gate"
        );
        assert!(cooldown.try_acquire(second, now + SPRAY_GLOBAL_INTERVAL));
    }

    #[test]
    fn unordered_and_gapped_linear_ports_choose_linear_delta() {
        let mut rng = StdRng::seed_from_u64(99);
        let unordered = [
            addr("198.52.5.10:20004"),
            addr("198.52.5.10:20002"),
            addr("198.52.5.10:20003"),
        ];
        let plan = plan_easy_hard_spray_with_rng(
            NatType::PortRestricted,
            NatType::Symmetric,
            &unordered,
            &SymmetricSprayConfig::default(),
            &mut rng,
        )
        .expect("linear plan for unordered ports");
        match plan {
            SprayPlan::LinearDelta { ports, .. } => {
                assert_eq!(ports[0], 20005);
                assert!(ports.contains(&20006));
            }
            other => panic!("expected LinearDelta for unordered ports, got {other:?}"),
        }

        let gapped = [
            addr("198.52.5.10:20005"),
            addr("198.52.5.10:20002"),
            addr("198.52.5.10:20003"),
        ];
        let plan2 = plan_easy_hard_spray_with_rng(
            NatType::PortRestricted,
            NatType::Symmetric,
            &gapped,
            &SymmetricSprayConfig::default(),
            &mut rng,
        )
        .expect("linear plan for gapped cluster");
        match plan2 {
            SprayPlan::LinearDelta { ports, .. } => {
                assert_eq!(ports[0], 20006);
            }
            other => panic!("expected LinearDelta for gapped cluster, got {other:?}"),
        }

        // Exact boundary `span == max_span` stays linear, while `span == max_span + 1`
        // falls back to random birthday probing.
        let at_bound = [
            addr("198.52.5.10:20000"),
            addr("198.52.5.10:20010"),
            addr("198.52.5.10:20048"),
        ];
        assert!(matches!(
            plan_easy_hard_spray_with_rng(
                NatType::PortRestricted,
                NatType::Symmetric,
                &at_bound,
                &SymmetricSprayConfig::default(),
                &mut rng,
            ),
            Some(SprayPlan::LinearDelta { .. })
        ));
        let over_bound = [
            addr("198.52.5.10:20000"),
            addr("198.52.5.10:20010"),
            addr("198.52.5.10:20049"),
        ];
        assert!(matches!(
            plan_easy_hard_spray_with_rng(
                NatType::PortRestricted,
                NatType::Symmetric,
                &over_bound,
                &SymmetricSprayConfig::default(),
                &mut rng,
            ),
            Some(SprayPlan::BirthdayParadox { .. })
        ));

        // Descending allocator preserves negative stride when observed in order.
        let descending = [
            addr("198.52.5.10:30010"),
            addr("198.52.5.10:30009"),
            addr("198.52.5.10:30008"),
        ];
        match plan_easy_hard_spray_with_rng(
            NatType::PortRestricted,
            NatType::Symmetric,
            &descending,
            &SymmetricSprayConfig::default(),
            &mut rng,
        )
        .expect("descending linear plan")
        {
            SprayPlan::LinearDelta { ports, .. } => {
                assert_eq!(ports[0], 30007);
                assert_eq!(ports[1], 30006);
            }
            other => panic!("expected descending LinearDelta, got {other:?}"),
        }
    }
}
