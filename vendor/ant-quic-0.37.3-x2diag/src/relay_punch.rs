// Copyright 2026 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Coordinated hole punching over a live relayed QUIC connection (ADR-025
//! Pillar 3A).
//!
//! The initiator (the side whose connection runs on a virtual MASQUE path)
//! sends an `AQPM` v1 request on an authenticated bidirectional stream of the
//! relayed connection. The responder answers with its fresh candidates and a
//! delay, then sends small non-QUIC opener datagrams from its own physical
//! socket to the initiator's candidates. Those openers create the responder's
//! NAT / stateful-firewall state, so the initiator's `PATH_CHALLENGE` probes
//! (ADR-021 in-connection migration) can pass.
//!
//! No QUIC frame type or transport parameter is involved. A peer without
//! `AQPM` support resets or ignores the stream, and the initiator falls back
//! to unilateral probing.
//!
//! Openers and sprays go only to IPs backed by evidence the endpoint already
//! holds for the peer ([`PeerEvidence`]), and every destination IP has one
//! packet budget shared by all peers ([`TargetIpBudget`]). Without both a
//! peer, or many peers together, could aim our socket at a third party.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::SocketSlotId;
use crate::nat_traversal_api::PeerId;
use crate::node_status::NatType;
use crate::reachability::{ReachabilityScope, socket_addr_scope};
use crate::shared::normalize_socket_addr;
use crate::socket_slot::is_synthetic_virtual_addr;
use crate::symmetric_spray::SprayCooldown;

/// Stream prefix: `AQPM` plus wire version 1.
pub(crate) const RELAY_PUNCH_MAGIC: [u8; 5] = [b'A', b'Q', b'P', b'M', 0x01];

/// Upper bound on candidates in one request or response.
pub(crate) const MAX_RELAY_PUNCH_CANDIDATES: usize = 8;

/// Upper bound on one encoded request or response.
pub(crate) const MAX_RELAY_PUNCH_FRAME_BYTES: usize = 512;

/// Upper bound on the responder's suggested delay.
pub(crate) const MAX_RELAY_PUNCH_DELAY_MS: u16 = 500;

/// Opener datagram magic. The first byte has neither the QUIC long-header bit
/// (0x80) nor the fixed bit (0x40) set, so no QUIC stack accepts it.
pub(crate) const PUNCH_OPENER_MAGIC: [u8; 4] = [0x00, b'P', b'M', 0x01];

/// Exact opener datagram size: magic plus 16 random bytes.
pub(crate) const PUNCH_OPENER_LEN: usize = PUNCH_OPENER_MAGIC.len() + 16;

/// Initiator budget for the whole request/response exchange.
pub(crate) const RELAY_PUNCH_TIMEOUT: Duration = Duration::from_millis(1500);

/// Minimum spacing between served requests from one peer.
pub(crate) const RELAY_PUNCH_PER_PEER_INTERVAL: Duration = Duration::from_secs(3);

/// Served requests per second across all peers.
pub(crate) const RELAY_PUNCH_GLOBAL_PER_SEC: u32 = 32;

/// Bound on per-peer rate-limit entries.
pub(crate) const RELAY_PUNCH_RATE_LIMIT_MAX_PEERS: usize = 1024;

/// Offset of the second opener wave.
pub(crate) const PUNCH_OPENER_WAVE_SPACING: Duration = Duration::from_millis(40);

/// Responder budget for reading the request and for writing the response.
const RESPONDER_IO_TIMEOUT: Duration = Duration::from_millis(500);

/// Concurrent responder tasks per socket.
const MAX_IN_FLIGHT: usize = 16;

/// Concurrent responder tasks per peer, so one peer cannot hold every slot.
pub(crate) const MAX_IN_FLIGHT_PER_PEER: usize = 2;

/// Opener and spray packets per destination IP per
/// [`TARGET_IP_BUDGET_WINDOW`], across all peers.
/// Sized to accommodate opener waves plus a full [`crate::symmetric_spray::MAX_LINEAR_DELTA_PORTS`]
/// linear spray (~2.3 KiB / 30 s per destination IP).
pub(crate) const TARGET_IP_OPENER_BUDGET: u32 = 48;

/// Window of [`TARGET_IP_OPENER_BUDGET`].
pub(crate) const TARGET_IP_BUDGET_WINDOW: Duration = Duration::from_secs(30);

/// Bound on per-destination budget entries.
const TARGET_IP_BUDGET_MAX_IPS: usize = 4096;

/// Learned opener sources merged ahead of the responder's candidates.
pub(crate) const MAX_LEARNED_OPENER_SOURCES: usize = 2;

/// Floor of the RTT used for the learned-opener window.
const LEARNED_OPENER_MIN_RTT: Duration = Duration::from_millis(250);

/// Cap of the learned-opener window.
const LEARNED_OPENER_MAX_WINDOW: Duration = Duration::from_secs(2);

/// Bound on remembered opener arrivals.
const OPENER_LOG_CAP: usize = 64;

/// Lifetime of a remembered opener arrival.
const OPENER_LOG_TTL: Duration = Duration::from_secs(5);

const REQUEST_HEADER_LEN: usize = RELAY_PUNCH_MAGIC.len() + 4 + 4 + 1 + 1;
const RESPONSE_HEADER_LEN: usize = RELAY_PUNCH_MAGIC.len() + 1 + 2 + 1 + 1;

/// Initiator request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayPunchRequest {
    pub(crate) round: u32,
    pub(crate) rtt_ms: u32,
    pub(crate) local_nat_type: u8,
    pub(crate) candidates: Vec<SocketAddr>,
}

/// Responder answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayPunchResponse {
    pub(crate) accepted: bool,
    pub(crate) delay_ms: u16,
    pub(crate) remote_nat_type: u8,
    pub(crate) candidates: Vec<SocketAddr>,
}

impl RelayPunchResponse {
    pub(crate) fn rejected(remote_nat_type: u8) -> Self {
        Self {
            accepted: false,
            delay_ms: 0,
            remote_nat_type,
            candidates: Vec::new(),
        }
    }
}

/// Wire code of a [`NatType`].
pub(crate) fn nat_type_code(nat: NatType) -> u8 {
    match nat {
        NatType::None => 0,
        NatType::FullCone => 1,
        NatType::AddressRestricted => 2,
        NatType::PortRestricted => 3,
        NatType::Symmetric => 4,
        NatType::Unknown => 255,
    }
}

/// [`NatType`] of a wire code; unknown codes map to [`NatType::Unknown`].
pub(crate) fn nat_type_from_code(code: u8) -> NatType {
    match code {
        0 => NatType::None,
        1 => NatType::FullCone,
        2 => NatType::AddressRestricted,
        3 => NatType::PortRestricted,
        4 => NatType::Symmetric,
        _ => NatType::Unknown,
    }
}

/// Responder delay: half the initiator's RTT, kept within `10..=250` ms.
pub(crate) fn responder_delay_ms(rtt_ms: u32) -> u16 {
    // The clamp keeps the value far below u16::MAX.
    (rtt_ms / 2).clamp(10, 250) as u16
}

/// Responder opener waves, as offsets from the first: now, 40 ms later, and
/// `2 * delay_ms` later. The late wave reaches an initiator that starts its
/// own sending only after the response and its delay (Easy to Hard).
pub(crate) fn opener_wave_offsets(delay_ms: u16) -> Vec<Duration> {
    let mut offsets = vec![
        Duration::ZERO,
        PUNCH_OPENER_WAVE_SPACING,
        Duration::from_millis(u64::from(delay_ms) * 2),
    ];
    offsets.sort();
    offsets.dedup();
    offsets
}

/// How long after the request an opener still counts as an answer to it:
/// `2 * max(rtt, 250 ms)`, at most 2 s.
pub(crate) fn learned_opener_window(rtt: Duration) -> Duration {
    (rtt.max(LEARNED_OPENER_MIN_RTT) * 2).min(LEARNED_OPENER_MAX_WINDOW)
}

fn encode_candidates(out: &mut Vec<u8>, candidates: &[SocketAddr]) {
    let candidates = &candidates[..candidates.len().min(MAX_RELAY_PUNCH_CANDIDATES)];
    out.push(candidates.len() as u8);
    for addr in candidates {
        let addr = normalize_socket_addr(*addr);
        match addr.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
}

/// Decode exactly `count` candidates that fill `bytes` completely.
fn decode_candidates(count: u8, mut bytes: &[u8]) -> Option<Vec<SocketAddr>> {
    let count = usize::from(count);
    if count > MAX_RELAY_PUNCH_CANDIDATES {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let (&family, rest) = bytes.split_first()?;
        let (ip, rest) = match family {
            4 => {
                let octets: [u8; 4] = rest.get(..4)?.try_into().ok()?;
                (IpAddr::V4(Ipv4Addr::from(octets)), rest.get(4..)?)
            }
            6 => {
                let octets: [u8; 16] = rest.get(..16)?.try_into().ok()?;
                (IpAddr::V6(Ipv6Addr::from(octets)), rest.get(16..)?)
            }
            _ => return None,
        };
        let port = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]);
        out.push(SocketAddr::new(ip, port));
        bytes = rest.get(2..)?;
    }
    bytes.is_empty().then_some(out)
}

pub(crate) fn encode_request(request: &RelayPunchRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(REQUEST_HEADER_LEN + MAX_RELAY_PUNCH_CANDIDATES * 19);
    out.extend_from_slice(&RELAY_PUNCH_MAGIC);
    out.extend_from_slice(&request.round.to_be_bytes());
    out.extend_from_slice(&request.rtt_ms.to_be_bytes());
    out.push(request.local_nat_type);
    encode_candidates(&mut out, &request.candidates);
    out
}

pub(crate) fn decode_request(bytes: &[u8]) -> Option<RelayPunchRequest> {
    if bytes.len() < REQUEST_HEADER_LEN
        || bytes.len() > MAX_RELAY_PUNCH_FRAME_BYTES
        || bytes[..RELAY_PUNCH_MAGIC.len()] != RELAY_PUNCH_MAGIC
    {
        return None;
    }
    let body = &bytes[RELAY_PUNCH_MAGIC.len()..];
    let round = u32::from_be_bytes(body.get(..4)?.try_into().ok()?);
    let rtt_ms = u32::from_be_bytes(body.get(4..8)?.try_into().ok()?);
    let local_nat_type = *body.get(8)?;
    let count = *body.get(9)?;
    let candidates = decode_candidates(count, body.get(10..)?)?;
    Some(RelayPunchRequest {
        round,
        rtt_ms,
        local_nat_type,
        candidates,
    })
}

pub(crate) fn encode_response(response: &RelayPunchResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(RESPONSE_HEADER_LEN + MAX_RELAY_PUNCH_CANDIDATES * 19);
    out.extend_from_slice(&RELAY_PUNCH_MAGIC);
    out.push(u8::from(response.accepted));
    out.extend_from_slice(
        &response
            .delay_ms
            .min(MAX_RELAY_PUNCH_DELAY_MS)
            .to_be_bytes(),
    );
    out.push(response.remote_nat_type);
    encode_candidates(&mut out, &response.candidates);
    out
}

pub(crate) fn decode_response(bytes: &[u8]) -> Option<RelayPunchResponse> {
    if bytes.len() < RESPONSE_HEADER_LEN
        || bytes.len() > MAX_RELAY_PUNCH_FRAME_BYTES
        || bytes[..RELAY_PUNCH_MAGIC.len()] != RELAY_PUNCH_MAGIC
    {
        return None;
    }
    let body = &bytes[RELAY_PUNCH_MAGIC.len()..];
    let accepted = match *body.first()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let delay_ms = u16::from_be_bytes([*body.get(1)?, *body.get(2)?]);
    if delay_ms > MAX_RELAY_PUNCH_DELAY_MS {
        return None;
    }
    let remote_nat_type = *body.get(3)?;
    let count = *body.get(4)?;
    let candidates = decode_candidates(count, body.get(5..)?)?;
    Some(RelayPunchResponse {
        accepted,
        delay_ms,
        remote_nat_type,
        candidates,
    })
}

/// One opener datagram with a fresh random tail.
pub(crate) fn opener_datagram() -> [u8; PUNCH_OPENER_LEN] {
    let mut out = [0u8; PUNCH_OPENER_LEN];
    out[..PUNCH_OPENER_MAGIC.len()].copy_from_slice(&PUNCH_OPENER_MAGIC);
    let tail: [u8; 16] = rand::random();
    out[PUNCH_OPENER_MAGIC.len()..].copy_from_slice(&tail);
    out
}

/// Whether `payload` is an opener datagram.
pub(crate) fn is_opener_datagram(payload: &[u8]) -> bool {
    payload.len() == PUNCH_OPENER_LEN && payload[..PUNCH_OPENER_MAGIC.len()] == PUNCH_OPENER_MAGIC
}

/// Widest candidate scope permitted for a connection whose relevant remote
/// (the relay, or the relayed peer as the responder sees it) is `context`.
///
/// A loopback context (same-host tests) permits loopback and LAN targets, a
/// LAN context permits LAN targets, and anything else permits global targets
/// only, so a remote peer cannot aim our openers at our own private network.
pub(crate) fn permitted_scope(context: SocketAddr) -> ReachabilityScope {
    if is_synthetic_virtual_addr(context) {
        return ReachabilityScope::Global;
    }
    match socket_addr_scope(context) {
        Some(ReachabilityScope::Loopback) => ReachabilityScope::Loopback,
        Some(ReachabilityScope::LocalNetwork) => ReachabilityScope::LocalNetwork,
        _ => ReachabilityScope::Global,
    }
}

/// Whether `addr` may be a punch target under `permitted` (see
/// [`permitted_scope`]).
pub(crate) fn is_candidate_allowed(addr: SocketAddr, permitted: ReachabilityScope) -> bool {
    let addr = normalize_socket_addr(addr);
    if addr.port() == 0 || is_synthetic_virtual_addr(addr) {
        return false;
    }
    let ip_ok = match addr.ip() {
        IpAddr::V4(ip) => !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()),
        IpAddr::V6(ip) => !(ip.is_unspecified() || ip.is_multicast()),
    };
    if !ip_ok {
        return false;
    }
    match socket_addr_scope(addr) {
        Some(ReachabilityScope::Global) => true,
        Some(scope) => scope >= permitted,
        None => false,
    }
}

pub(crate) fn candidate_rank(addr: &SocketAddr) -> u8 {
    match (socket_addr_scope(*addr), addr.is_ipv6()) {
        (Some(ReachabilityScope::Global), true) => 0,
        (Some(ReachabilityScope::Global), false) => 1,
        (Some(ReachabilityScope::LocalNetwork), _) => 2,
        _ => 3,
    }
}

/// Normalize, filter by [`is_candidate_allowed`], dedupe, rank (global IPv6,
/// global IPv4, LAN, loopback) and cap at [`MAX_RELAY_PUNCH_CANDIDATES`].
pub(crate) fn sanitize_candidates(
    candidates: impl IntoIterator<Item = SocketAddr>,
    permitted: ReachabilityScope,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for addr in candidates {
        let addr = normalize_socket_addr(addr);
        if is_candidate_allowed(addr, permitted) && !out.contains(&addr) {
            out.push(addr);
        }
    }
    out.sort_by_key(candidate_rank);
    out.truncate(MAX_RELAY_PUNCH_CANDIDATES);
    out
}

/// [`sanitize_candidates`] without the ranking: normalized, filtered and
/// deduplicated in the order given, so port samples keep their observation
/// order for stride detection.
pub(crate) fn ordered_candidates(
    candidates: impl IntoIterator<Item = SocketAddr>,
    permitted: ReachabilityScope,
) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for addr in candidates {
        let addr = normalize_socket_addr(addr);
        if is_candidate_allowed(addr, permitted) && !out.contains(&addr) {
            out.push(addr);
        }
        if out.len() >= MAX_RELAY_PUNCH_CANDIDATES {
            break;
        }
    }
    out
}

/// IPs the endpoint holds authenticated evidence for, for one peer: its
/// cached and hinted addresses, `ADD_ADDRESS` candidates, and the remote IPs
/// of its live physical connections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PeerEvidence {
    ips: HashSet<IpAddr>,
}

impl PeerEvidence {
    pub(crate) fn insert(&mut self, addr: SocketAddr) {
        let addr = normalize_socket_addr(addr);
        if !is_synthetic_virtual_addr(addr) && !addr.ip().is_unspecified() {
            self.ips.insert(addr.ip());
        }
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        self.ips
            .contains(&normalize_socket_addr(SocketAddr::new(ip, 0)).ip())
    }

    /// Whether we may send openers to `addr`. A loopback target is allowed
    /// without evidence only in a loopback context (same-host peers).
    pub(crate) fn permits(&self, addr: SocketAddr, permitted: ReachabilityScope) -> bool {
        let addr = normalize_socket_addr(addr);
        (permitted == ReachabilityScope::Loopback && addr.ip().is_loopback())
            || self.contains(addr.ip())
    }

    /// `candidates` that [`Self::permits`], in order.
    pub(crate) fn filter(
        &self,
        candidates: impl IntoIterator<Item = SocketAddr>,
        permitted: ReachabilityScope,
    ) -> Vec<SocketAddr> {
        candidates
            .into_iter()
            .filter(|addr| self.permits(*addr, permitted))
            .collect()
    }
}

impl FromIterator<SocketAddr> for PeerEvidence {
    fn from_iter<I: IntoIterator<Item = SocketAddr>>(iter: I) -> Self {
        let mut evidence = Self::default();
        for addr in iter {
            evidence.insert(addr);
        }
        evidence
    }
}

type EvidenceLookup =
    dyn Fn(PeerId) -> futures_util::future::BoxFuture<'static, PeerEvidence> + Send + Sync;

/// Looks up [`PeerEvidence`] for a peer; installed by the endpoint.
#[derive(Clone)]
pub(crate) struct EvidenceSource(pub(crate) Arc<EvidenceLookup>);

impl std::fmt::Debug for EvidenceSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EvidenceSource")
    }
}

#[derive(Debug, Clone, Copy)]
struct BudgetWindow {
    start: Instant,
    used: u32,
}

/// Opener / spray packets per destination IP across all peers.
#[derive(Debug, Default)]
pub(crate) struct TargetIpBudget {
    windows: Mutex<HashMap<IpAddr, BudgetWindow>>,
}

impl TargetIpBudget {
    /// Take one packet toward `ip` at `now`; `false` once the window's budget
    /// is spent or the table is full of live windows.
    pub(crate) fn try_take(&self, ip: IpAddr, now: Instant) -> bool {
        let ip = normalize_socket_addr(SocketAddr::new(ip, 0)).ip();
        let mut windows = self.windows.lock();
        let live = |window: &BudgetWindow| {
            now.saturating_duration_since(window.start) < TARGET_IP_BUDGET_WINDOW
        };
        if !windows.contains_key(&ip) && windows.len() >= TARGET_IP_BUDGET_MAX_IPS {
            windows.retain(|_, window| live(window));
            if windows.len() >= TARGET_IP_BUDGET_MAX_IPS {
                return false;
            }
        }
        let window = windows.entry(ip).or_insert(BudgetWindow {
            start: now,
            used: 0,
        });
        if !live(window) {
            *window = BudgetWindow {
                start: now,
                used: 0,
            };
        }
        if window.used >= TARGET_IP_OPENER_BUDGET {
            return false;
        }
        window.used += 1;
        true
    }

    #[cfg(test)]
    fn tracked_ips(&self) -> usize {
        self.windows.lock().len()
    }
}

#[derive(Debug, Default)]
struct RateState {
    window_start: Option<Instant>,
    window_count: u32,
    per_peer: HashMap<PeerId, Instant>,
}

/// Responder-side budget: a global per-second cap plus a per-peer spacing.
#[derive(Debug, Default)]
pub(crate) struct RelayPunchRateLimiter {
    state: Mutex<RateState>,
}

impl RelayPunchRateLimiter {
    pub(crate) fn try_acquire(&self, peer: PeerId, now: Instant) -> bool {
        let mut state = self.state.lock();
        let window_expired = state
            .window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= Duration::from_secs(1));
        if window_expired {
            state.window_start = Some(now);
            state.window_count = 0;
        }
        if state.window_count >= RELAY_PUNCH_GLOBAL_PER_SEC {
            return false;
        }
        if let Some(last) = state.per_peer.get(&peer) {
            if now.saturating_duration_since(*last) < RELAY_PUNCH_PER_PEER_INTERVAL {
                return false;
            }
        } else if state.per_peer.len() >= RELAY_PUNCH_RATE_LIMIT_MAX_PEERS {
            state.per_peer.retain(|_, last| {
                now.saturating_duration_since(*last) < RELAY_PUNCH_PER_PEER_INTERVAL
            });
            if state.per_peer.len() >= RELAY_PUNCH_RATE_LIMIT_MAX_PEERS {
                return false;
            }
        }
        state.per_peer.insert(peer, now);
        state.window_count += 1;
        true
    }

    #[cfg(test)]
    fn tracked_peers(&self) -> usize {
        self.state.lock().per_peer.len()
    }
}

/// Recent opener arrivals on physical slots. The initiator uses them to learn
/// the responder's freshly mapped address; QUIC path validation still decides
/// whether a learned address is used.
#[derive(Debug, Default)]
pub(crate) struct PunchOpenerLog {
    entries: Mutex<Vec<(SocketAddr, SocketSlotId, Instant)>>,
}

impl PunchOpenerLog {
    pub(crate) fn record(&self, source: SocketAddr, slot: SocketSlotId, now: Instant) {
        let mut entries = self.entries.lock();
        entries.retain(|(_, _, at)| now.saturating_duration_since(*at) < OPENER_LOG_TTL);
        if entries.len() >= OPENER_LOG_CAP {
            entries.remove(0);
        }
        entries.push((normalize_socket_addr(source), slot, now));
    }

    /// Up to [`MAX_LEARNED_OPENER_SOURCES`] distinct sources seen in
    /// `[since, since + window]` that `accept`, earliest first.
    pub(crate) fn sources_from(
        &self,
        since: Instant,
        window: Duration,
        accept: impl Fn(SocketAddr) -> bool,
    ) -> Vec<SocketAddr> {
        let until = since + window;
        let entries = self.entries.lock();
        let mut out = Vec::new();
        for (source, _, at) in entries.iter() {
            if out.len() >= MAX_LEARNED_OPENER_SOURCES {
                break;
            }
            if *at >= since && *at <= until && accept(*source) && !out.contains(source) {
                out.push(*source);
            }
        }
        out
    }
}

/// Per-socket relay-punch state shared by the receive path, the initiator
/// and the responder.
#[derive(Debug, Default)]
pub(crate) struct RelayPunchState {
    pub(crate) limiter: RelayPunchRateLimiter,
    pub(crate) openers: PunchOpenerLog,
    pub(crate) spray_cooldown: SprayCooldown,
    pub(crate) target_budget: TargetIpBudget,
    /// Router-mapped addresses (PCP / NAT-PMP / UPnP), refreshed by the
    /// endpoint on port-mapping events.
    pub(crate) mapped_addrs: Mutex<Vec<SocketAddr>>,
    evidence: Mutex<Option<EvidenceSource>>,
    /// Test hook: candidates advertised instead of the endpoint's own.
    candidate_override: Mutex<Option<Vec<SocketAddr>>>,
    in_flight: AtomicUsize,
    in_flight_per_peer: Mutex<HashMap<PeerId, usize>>,
    /// Opener / spray packets sent.
    pub(crate) openers_sent: AtomicU64,
    /// Opener / spray packets withheld: no evidence for the target IP, or
    /// its budget was spent.
    pub(crate) openers_refused: AtomicU64,
}

/// Releases one responder slot, global and per peer, on drop.
pub(crate) struct InFlightGuard {
    state: Arc<RelayPunchState>,
    peer: PeerId,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.state.in_flight.fetch_sub(1, Ordering::AcqRel);
        let mut per_peer = self.state.in_flight_per_peer.lock();
        if let Some(count) = per_peer.get_mut(&self.peer) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                per_peer.remove(&self.peer);
            }
        }
    }
}

impl RelayPunchState {
    /// Claim a responder slot for `peer`; `None` when the socket or the
    /// peer is at its in-flight limit.
    pub(crate) fn enter(self: &Arc<Self>, peer: PeerId) -> Option<InFlightGuard> {
        let mut per_peer = self.in_flight_per_peer.lock();
        let count = per_peer.get(&peer).copied().unwrap_or(0);
        if count >= MAX_IN_FLIGHT_PER_PEER {
            return None;
        }
        if self.in_flight.fetch_add(1, Ordering::AcqRel) >= MAX_IN_FLIGHT {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        per_peer.insert(peer, count + 1);
        Some(InFlightGuard {
            state: Arc::clone(self),
            peer,
        })
    }

    pub(crate) fn set_mapped_addrs(&self, addrs: impl IntoIterator<Item = SocketAddr>) {
        let mut mapped = self.mapped_addrs.lock();
        mapped.clear();
        mapped.extend(addrs);
    }

    pub(crate) fn mapped_addrs(&self) -> Vec<SocketAddr> {
        self.mapped_addrs.lock().clone()
    }

    pub(crate) fn set_candidate_override(&self, candidates: Option<Vec<SocketAddr>>) {
        *self.candidate_override.lock() = candidates;
    }

    pub(crate) fn candidate_override(&self) -> Option<Vec<SocketAddr>> {
        self.candidate_override.lock().clone()
    }

    pub(crate) fn set_evidence_source(&self, source: EvidenceSource) {
        *self.evidence.lock() = Some(source);
    }

    /// Evidence for `peer`; empty when no source is installed.
    pub(crate) async fn evidence_for(&self, peer: PeerId) -> PeerEvidence {
        let source = self.evidence.lock().clone();
        match source {
            Some(source) => (source.0)(peer).await,
            None => PeerEvidence::default(),
        }
    }

    /// Whether one packet to `target` may go now: always for a loopback
    /// target when `loopback_exempt`, otherwise within the destination
    /// IP's budget.
    fn admit(&self, target: SocketAddr, loopback_exempt: bool, now: Instant) -> bool {
        let target = normalize_socket_addr(target);
        let admitted = (loopback_exempt && target.ip().is_loopback())
            || self.target_budget.try_take(target.ip(), now);
        if !admitted {
            self.openers_refused.fetch_add(1, Ordering::Relaxed);
        }
        admitted
    }
}

/// Send `request` on a new bidirectional stream of `connection` and wait for
/// the answer. `None` on any error, timeout or malformed answer, which
/// includes a peer that does not speak `AQPM`.
pub(crate) async fn request_relay_punch(
    connection: &crate::high_level::Connection,
    request: &RelayPunchRequest,
) -> Option<RelayPunchResponse> {
    let exchange = async {
        let (mut send, mut recv) = connection.open_bi().await.ok()?;
        send.write_all(&encode_request(request)).await.ok()?;
        send.finish().ok()?;
        let bytes = recv.read_to_end(MAX_RELAY_PUNCH_FRAME_BYTES).await.ok()?;
        decode_response(&bytes)
    };
    tokio::time::timeout(RELAY_PUNCH_TIMEOUT, exchange)
        .await
        .ok()
        .flatten()
}

/// Read the rest of a request whose first bytes the stream demux consumed.
pub(crate) async fn read_request(
    recv: &mut crate::high_level::RecvStream,
    prefix: Vec<u8>,
) -> Option<RelayPunchRequest> {
    let limit = MAX_RELAY_PUNCH_FRAME_BYTES.saturating_sub(prefix.len());
    match tokio::time::timeout(RESPONDER_IO_TIMEOUT, recv.read_to_end(limit)).await {
        Ok(Ok(rest)) => {
            let mut bytes = prefix;
            bytes.extend_from_slice(&rest);
            decode_request(&bytes)
        }
        _ => None,
    }
}

/// Write `response` and finish the stream, bounded by the responder budget.
pub(crate) async fn write_response(
    send: &mut crate::high_level::SendStream,
    response: &RelayPunchResponse,
) -> bool {
    let bytes = encode_response(response);
    tokio::time::timeout(RESPONDER_IO_TIMEOUT, async {
        send.write_all(&bytes).await.is_ok() && send.finish().is_ok()
    })
    .await
    .unwrap_or(false)
}

/// What [`send_openers`] sends.
#[derive(Debug, Clone, Default)]
pub(crate) struct OpenerPlan {
    /// Opener targets, already checked against the peer's evidence.
    pub(crate) targets: Vec<SocketAddr>,
    /// Wave offsets from the start (see [`opener_wave_offsets`]).
    pub(crate) waves: Vec<Duration>,
    /// Paced spray destinations, already checked against the evidence.
    pub(crate) spray: Vec<SocketAddr>,
    pub(crate) spray_pacing: Duration,
    /// Loopback targets skip the per-IP budget (loopback context only).
    pub(crate) loopback_exempt: bool,
}

/// Send opener waves to `plan.targets` and paced `plan.spray` from physical
/// `slot` of `socket`. When `plan.spray` is non-empty, it fires immediately
/// after wave 0 while reserving enough per-IP budget for remaining opener
/// waves so late waves are never starved. Every packet is charged to its
/// destination IP's budget in `state`. Stops early on `shutdown`.
pub(crate) async fn send_openers(
    socket: Arc<crate::high_level::MultiplexedUdpSocket>,
    state: Arc<RelayPunchState>,
    slot: SocketSlotId,
    plan: OpenerPlan,
    shutdown: CancellationToken,
) -> usize {
    let mut sent = 0usize;
    let started = tokio::time::Instant::now();
    let targets = &plan.targets[..plan.targets.len().min(MAX_RELAY_PUNCH_CANDIDATES)];
    // `None`: the destination's budget is spent.
    let send_one = async |target: SocketAddr| -> Option<bool> {
        if !state.admit(target, plan.loopback_exempt, Instant::now()) {
            return None;
        }
        match socket
            .send_raw_on_physical_slot(slot, target, &opener_datagram())
            .await
        {
            Ok(()) => {
                state.openers_sent.fetch_add(1, Ordering::Relaxed);
                Some(true)
            }
            Err(error) => {
                debug!(%target, %error, "relay-punch opener send failed");
                Some(false)
            }
        }
    };
    let reserved_opener_pkts = targets.len().saturating_mul(plan.waves.len());
    let spray_cap = if plan.loopback_exempt {
        crate::symmetric_spray::MAX_SPRAY_PACKETS_PER_PEER
    } else {
        (TARGET_IP_OPENER_BUDGET as usize)
            .saturating_sub(reserved_opener_pkts)
            .min(crate::symmetric_spray::MAX_SPRAY_PACKETS_PER_PEER)
    };
    let spray = &plan.spray[..plan.spray.len().min(spray_cap)];
    let mut spray_sent = false;
    let send_spray = async |sent: &mut usize| {
        for target in spray {
            if shutdown.is_cancelled() {
                return;
            }
            match send_one(*target).await {
                Some(true) => *sent += 1,
                Some(false) => {}
                None => break,
            }
            if !plan.spray_pacing.is_zero() {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(plan.spray_pacing) => {}
                }
            }
        }
    };
    if !targets.is_empty() {
        for (wave_idx, offset) in plan.waves.iter().enumerate() {
            tokio::select! {
                _ = shutdown.cancelled() => return sent,
                _ = tokio::time::sleep_until(started + *offset) => {}
            }
            for target in targets {
                if send_one(*target).await == Some(true) {
                    sent += 1;
                }
            }
            if wave_idx == 0 && !spray.is_empty() {
                send_spray(&mut sent).await;
                spray_sent = true;
            }
        }
    }
    if !spray_sent && !spray.is_empty() {
        send_spray(&mut sent).await;
    }
    sent
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("socket address")
    }

    fn sample_request() -> RelayPunchRequest {
        RelayPunchRequest {
            round: 3,
            rtt_ms: 120,
            local_nat_type: nat_type_code(NatType::PortRestricted),
            candidates: vec![addr("203.0.113.5:4000"), addr("[2001:db8::5]:4001")],
        }
    }

    #[test]
    fn request_round_trips() {
        let request = sample_request();
        let bytes = encode_request(&request);
        assert_eq!(&bytes[..5], b"AQPM\x01");
        assert!(bytes.len() >= 8, "dispatcher reads an 8-byte prefix");
        assert_eq!(decode_request(&bytes), Some(request));
    }

    #[test]
    fn empty_request_is_long_enough_for_the_prefix() {
        let request = RelayPunchRequest {
            round: 0,
            rtt_ms: 0,
            local_nat_type: 255,
            candidates: Vec::new(),
        };
        let bytes = encode_request(&request);
        assert!(bytes.len() >= 8);
        assert_eq!(decode_request(&bytes), Some(request));
    }

    #[test]
    fn response_round_trips() {
        let response = RelayPunchResponse {
            accepted: true,
            delay_ms: 60,
            remote_nat_type: nat_type_code(NatType::Symmetric),
            candidates: vec![addr("198.51.100.7:5000")],
        };
        assert_eq!(decode_response(&encode_response(&response)), Some(response));
        let rejected = RelayPunchResponse::rejected(255);
        assert_eq!(decode_response(&encode_response(&rejected)), Some(rejected));
    }

    #[test]
    fn decode_is_strict() {
        let bytes = encode_request(&sample_request());
        assert!(decode_request(&bytes[..bytes.len() - 1]).is_none());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode_request(&longer).is_none());
        let mut bad_magic = bytes.clone();
        bad_magic[4] = 0x02;
        assert!(decode_request(&bad_magic).is_none());
        let mut bad_family = bytes.clone();
        bad_family[REQUEST_HEADER_LEN] = 5;
        assert!(decode_request(&bad_family).is_none());
        let mut too_many = bytes;
        too_many[REQUEST_HEADER_LEN - 1] = 9;
        assert!(decode_request(&too_many).is_none());

        let mut response = encode_response(&RelayPunchResponse::rejected(0));
        response[5] = 2;
        assert!(decode_response(&response).is_none());
        let mut late = encode_response(&RelayPunchResponse::rejected(0));
        late[6..8].copy_from_slice(&501u16.to_be_bytes());
        assert!(decode_response(&late).is_none());
        assert!(decode_response(&[0u8; MAX_RELAY_PUNCH_FRAME_BYTES + 1]).is_none());
    }

    #[test]
    fn encode_caps_candidates() {
        let candidates: Vec<SocketAddr> = (0..20)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)), 4000))
            .collect();
        let request = RelayPunchRequest {
            candidates,
            ..sample_request()
        };
        let decoded = decode_request(&encode_request(&request)).expect("decodes");
        assert_eq!(decoded.candidates.len(), MAX_RELAY_PUNCH_CANDIDATES);
        let response = RelayPunchResponse {
            accepted: true,
            delay_ms: 9999,
            remote_nat_type: 0,
            candidates: Vec::new(),
        };
        let decoded = decode_response(&encode_response(&response)).expect("decodes");
        assert_eq!(decoded.delay_ms, MAX_RELAY_PUNCH_DELAY_MS);
    }

    #[test]
    fn nat_codes_round_trip() {
        for nat in [
            NatType::None,
            NatType::FullCone,
            NatType::AddressRestricted,
            NatType::PortRestricted,
            NatType::Symmetric,
            NatType::Unknown,
        ] {
            assert_eq!(nat_type_from_code(nat_type_code(nat)), nat);
        }
        assert_eq!(nat_type_from_code(77), NatType::Unknown);
    }

    #[test]
    fn delay_is_half_rtt_clamped() {
        assert_eq!(responder_delay_ms(0), 10);
        assert_eq!(responder_delay_ms(100), 50);
        assert_eq!(responder_delay_ms(10_000), 250);
    }

    #[test]
    fn sanitizer_rejects_unsafe_targets() {
        let global = ReachabilityScope::Global;
        assert!(!is_candidate_allowed(addr("0.0.0.0:4000"), global));
        assert!(!is_candidate_allowed(addr("203.0.113.5:0"), global));
        assert!(!is_candidate_allowed(addr("224.0.0.1:4000"), global));
        assert!(!is_candidate_allowed(addr("[ff02::1]:4000"), global));
        assert!(!is_candidate_allowed(
            addr("[fd00:53a0:5251::1]:4000"),
            ReachabilityScope::Loopback
        ));
        assert!(!is_candidate_allowed(addr("192.168.1.2:4000"), global));
        assert!(!is_candidate_allowed(addr("100.64.0.1:4000"), global));
        assert!(!is_candidate_allowed(addr("127.0.0.1:4000"), global));
        assert!(is_candidate_allowed(addr("203.0.113.5:4000"), global));
    }

    #[test]
    fn sanitizer_permits_local_scope_only_in_local_context() {
        let lan = permitted_scope(addr("192.168.1.1:9000"));
        assert!(is_candidate_allowed(addr("192.168.1.2:4000"), lan));
        assert!(!is_candidate_allowed(addr("127.0.0.1:4000"), lan));
        let loopback = permitted_scope(addr("127.0.0.1:9000"));
        assert!(is_candidate_allowed(addr("127.0.0.1:4000"), loopback));
        assert!(is_candidate_allowed(addr("192.168.1.2:4000"), loopback));
        assert_eq!(
            permitted_scope(addr("203.0.113.1:9000")),
            ReachabilityScope::Global
        );
        assert_eq!(
            permitted_scope(addr("[fd00:53a0:5251::7]:9000")),
            ReachabilityScope::Global,
            "a virtual relay path is not a local context"
        );
    }

    #[test]
    fn sanitizer_ranks_dedupes_and_caps() {
        let input = vec![
            addr("192.168.1.2:4000"),
            addr("203.0.113.5:4000"),
            addr("[2001:db8::1]:4000"),
            addr("203.0.113.5:4000"),
            addr("[::ffff:203.0.113.5]:4000"),
        ];
        let out = sanitize_candidates(input, ReachabilityScope::LocalNetwork);
        assert_eq!(
            out,
            vec![
                addr("[2001:db8::1]:4000"),
                addr("203.0.113.5:4000"),
                addr("192.168.1.2:4000"),
            ]
        );
        let many =
            (1..=20).map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)), 4000));
        assert_eq!(
            sanitize_candidates(many, ReachabilityScope::Global).len(),
            MAX_RELAY_PUNCH_CANDIDATES
        );
    }

    #[test]
    fn rate_limiter_spaces_peers_and_caps_global() {
        let limiter = RelayPunchRateLimiter::default();
        let now = Instant::now();
        let peer = PeerId([1; 32]);
        assert!(limiter.try_acquire(peer, now));
        assert!(!limiter.try_acquire(peer, now + Duration::from_secs(1)));
        assert!(limiter.try_acquire(peer, now + RELAY_PUNCH_PER_PEER_INTERVAL));

        let limiter = RelayPunchRateLimiter::default();
        let mut granted = 0;
        for i in 0..64u8 {
            if limiter.try_acquire(PeerId([i; 32]), now) {
                granted += 1;
            }
        }
        assert_eq!(granted, RELAY_PUNCH_GLOBAL_PER_SEC);
    }

    #[test]
    fn rate_limiter_table_is_bounded() {
        let limiter = RelayPunchRateLimiter::default();
        let start = Instant::now();
        for i in 0..(RELAY_PUNCH_RATE_LIMIT_MAX_PEERS + 100) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let at = start + Duration::from_millis(40 * i as u64);
            let _ = limiter.try_acquire(PeerId(id), at);
        }
        assert!(limiter.tracked_peers() <= RELAY_PUNCH_RATE_LIMIT_MAX_PEERS);
    }

    #[test]
    fn opener_datagram_shape() {
        let a = opener_datagram();
        let b = opener_datagram();
        assert_eq!(a.len(), PUNCH_OPENER_LEN);
        assert!(is_opener_datagram(&a));
        assert_ne!(a, b, "random tail");
        assert_eq!(a[0] & 0xC0, 0, "not a QUIC packet");
        assert!(!is_opener_datagram(&a[..19]));
        assert!(!is_opener_datagram(&crate::dial_back::probe_datagram(
            &[0; 16]
        )));
    }

    #[test]
    fn opener_log_filters_by_window_and_source_and_is_bounded() {
        let log = PunchOpenerLog::default();
        let t0 = Instant::now();
        let window = Duration::from_millis(500);
        let ip: IpAddr = "203.0.113.5".parse().expect("ip");
        log.record(addr("203.0.113.5:4000"), SocketSlotId::PRIMARY, t0);
        log.record(addr("198.51.100.1:4000"), SocketSlotId::PRIMARY, t0);
        let from_ip = |source: SocketAddr| source.ip() == ip;
        assert_eq!(
            log.sources_from(t0, window, from_ip),
            vec![addr("203.0.113.5:4000")]
        );
        assert!(
            log.sources_from(t0 + Duration::from_millis(1), window, from_ip)
                .is_empty(),
            "before the request"
        );
        log.record(
            addr("203.0.113.5:4100"),
            SocketSlotId::PRIMARY,
            t0 + Duration::from_secs(1),
        );
        assert_eq!(
            log.sources_from(t0, window, from_ip),
            vec![addr("203.0.113.5:4000")],
            "after the window"
        );
        for i in 0..200u16 {
            log.record(
                SocketAddr::new(ip, 5000 + i),
                SocketSlotId::PRIMARY,
                t0 + Duration::from_millis(1),
            );
        }
        assert!(log.entries.lock().len() <= OPENER_LOG_CAP);
    }

    /// M1: a flood of spoofed openers from the responder's IP takes at
    /// most two probe slots.
    #[test]
    fn learned_sources_are_capped() {
        let log = PunchOpenerLog::default();
        let t0 = Instant::now();
        let ip: IpAddr = "203.0.113.5".parse().expect("ip");
        for port in 4000..4050 {
            log.record(SocketAddr::new(ip, port), SocketSlotId::PRIMARY, t0);
        }
        let learned = log.sources_from(t0, Duration::from_secs(1), |_| true);
        assert_eq!(learned.len(), MAX_LEARNED_OPENER_SOURCES);
    }

    #[test]
    fn learned_window_scales_with_rtt_and_is_capped() {
        assert_eq!(
            learned_opener_window(Duration::from_millis(10)),
            Duration::from_millis(500)
        );
        assert_eq!(
            learned_opener_window(Duration::from_millis(400)),
            Duration::from_millis(800)
        );
        assert_eq!(
            learned_opener_window(Duration::from_secs(5)),
            Duration::from_secs(2)
        );
    }

    /// M2: a late wave at `2 * delay_ms` follows the two early ones.
    #[test]
    fn opener_waves_include_a_late_wave() {
        assert_eq!(
            opener_wave_offsets(150),
            vec![
                Duration::ZERO,
                PUNCH_OPENER_WAVE_SPACING,
                Duration::from_millis(300)
            ]
        );
        assert_eq!(
            opener_wave_offsets(10),
            vec![
                Duration::ZERO,
                Duration::from_millis(20),
                PUNCH_OPENER_WAVE_SPACING
            ]
        );
        assert_eq!(opener_wave_offsets(20).len(), 2, "duplicates merge");
    }

    /// H1: many peers together cannot exceed one destination IP's budget.
    #[test]
    fn target_ip_budget_caps_all_peers_together() {
        let state = RelayPunchState::default();
        let victim = addr("203.0.113.66:443");
        let now = Instant::now();
        let mut admitted = 0;
        for _peer in 0..10 {
            for port in 0..8u16 {
                let target = SocketAddr::new(victim.ip(), 1024 + port);
                if state.admit(target, false, now) {
                    admitted += 1;
                }
            }
        }
        assert_eq!(admitted, TARGET_IP_OPENER_BUDGET);
        assert_eq!(
            state.openers_refused.load(Ordering::Relaxed),
            u64::from(80 - TARGET_IP_OPENER_BUDGET)
        );
        assert!(
            state.admit(addr("198.51.100.1:443"), false, now),
            "other IPs have their own budget"
        );
        assert!(
            state.admit(victim, false, now + TARGET_IP_BUDGET_WINDOW),
            "the budget refills after the window"
        );
        assert!(
            state.admit(
                addr("[::ffff:203.0.113.66]:1"),
                false,
                now + TARGET_IP_BUDGET_WINDOW
            ),
            "an IPv4-mapped form shares the IPv4 budget"
        );
    }

    #[test]
    fn loopback_exemption_applies_only_to_loopback() {
        let state = RelayPunchState::default();
        let now = Instant::now();
        for _ in 0..(TARGET_IP_OPENER_BUDGET * 2) {
            assert!(state.admit(addr("127.0.0.1:9000"), true, now));
        }
        let mut admitted = 0;
        for _ in 0..(TARGET_IP_OPENER_BUDGET * 2) {
            if state.admit(addr("203.0.113.66:443"), true, now) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, TARGET_IP_OPENER_BUDGET);
    }

    #[test]
    fn target_ip_budget_table_is_bounded() {
        let budget = TargetIpBudget::default();
        let now = Instant::now();
        for i in 0..(TARGET_IP_BUDGET_MAX_IPS as u32 + 100) {
            let ip = IpAddr::V4(Ipv4Addr::from(0xCB00_0000 | i));
            let _ = budget.try_take(ip, now);
        }
        assert!(budget.tracked_ips() <= TARGET_IP_BUDGET_MAX_IPS);
    }

    #[test]
    fn in_flight_is_bounded_globally_and_per_peer() {
        let state = Arc::new(RelayPunchState::default());
        let peer = PeerId([1; 32]);
        let first = state.enter(peer).expect("slot");
        let second = state.enter(peer).expect("slot");
        assert!(
            state.enter(peer).is_none(),
            "one peer holds at most two slots"
        );
        assert!(
            state.enter(PeerId([2; 32])).is_some(),
            "others still served"
        );
        drop(first);
        assert!(state.enter(peer).is_some());
        drop(second);

        let guards: Vec<_> = (0..MAX_IN_FLIGHT as u8)
            .map(|i| state.enter(PeerId([i + 10; 32])).expect("slot"))
            .collect();
        assert!(state.enter(PeerId([200; 32])).is_none());
        drop(guards);
        assert!(state.enter(PeerId([200; 32])).is_some());
        assert!(state.in_flight_per_peer.lock().is_empty());
    }

    #[test]
    fn ordered_candidates_keep_observation_order() {
        let out = ordered_candidates(
            [
                addr("203.0.113.9:40006"),
                addr("[2001:db8::1]:4000"),
                addr("203.0.113.9:40004"),
                addr("203.0.113.9:40006"),
            ],
            ReachabilityScope::Global,
        );
        assert_eq!(
            out,
            vec![
                addr("203.0.113.9:40006"),
                addr("[2001:db8::1]:4000"),
                addr("203.0.113.9:40004"),
            ]
        );
    }
}
