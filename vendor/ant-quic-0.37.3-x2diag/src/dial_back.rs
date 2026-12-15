// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.

//! Peer dial-back probes: a connected peer sends one unsolicited UDP datagram
//! from a fresh ephemeral port to our observed address, proving that inbound
//! traffic from an unfamiliar source reaches our endpoint.
//!
//! The request travels on an authenticated QUIC bidirectional stream tagged
//! with [`DIAL_BACK_STREAM_MAGIC`]; no QUIC frame or transport parameter is
//! involved. The probe datagram is intercepted on the physical receive path of
//! [`crate::high_level::MultiplexedUdpSocket`] before it reaches the QUIC
//! endpoint.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tracing::debug;

use crate::SocketSlotId;
use crate::host_addrs::LocalHostAddrs;
use crate::nat_traversal_api::PeerId;
use crate::reachability::{ReachabilityScope, socket_addr_scope};
use crate::shared::normalize_socket_addr;
use crate::socket_slot::is_synthetic_virtual_addr;

/// Stream magic for dial-back requests on a bidirectional stream.
pub(crate) const DIAL_BACK_STREAM_MAGIC: &[u8; 4] = b"AQDB";

/// Dial-back wire version.
pub(crate) const DIAL_BACK_VERSION: u8 = 1;

/// Probe datagram magic. The first byte has neither the QUIC long-header bit
/// (0x80) nor the fixed bit (0x40) set.
pub(crate) const DIAL_BACK_PROBE_MAGIC: [u8; 4] = [0x00, b'D', b'B', 0x01];

/// Exact probe datagram size: magic plus nonce. Smaller than the request, so a
/// responder never amplifies.
pub(crate) const DIAL_BACK_PROBE_LEN: usize = DIAL_BACK_PROBE_MAGIC.len() + 16;

/// Upper bound on any dial-back stream message.
pub(crate) const DIAL_BACK_MAX_MESSAGE_BYTES: usize = 256;

/// Maximum outstanding probe registrations per socket.
pub(crate) const DIAL_BACK_REGISTRY_CAP: usize = 32;

/// Lifetime of an outstanding probe registration.
pub(crate) const DIAL_BACK_REGISTRY_TTL: Duration = Duration::from_secs(5);

/// Requester budget for the response and the probe arrival together.
pub(crate) const DIAL_BACK_PROBE_TIMEOUT: Duration = Duration::from_millis(2500);

/// Responder probes per second across all peers.
pub(crate) const DIAL_BACK_GLOBAL_PER_SEC: u32 = 10;

/// Minimum spacing between probes for one peer.
pub(crate) const DIAL_BACK_PER_PEER_INTERVAL: Duration = Duration::from_secs(10);

/// Bound on per-peer rate-limit entries.
pub(crate) const DIAL_BACK_RATE_LIMIT_MAX_PEERS: usize = 1024;

/// Concurrent responder tasks per socket.
const DIAL_BACK_MAX_IN_FLIGHT: usize = 16;

/// Responder budget for reading the request and writing the response.
const DIAL_BACK_RESPONDER_IO_TIMEOUT: Duration = Duration::from_secs(2);

const REQUEST_LEN: usize = DIAL_BACK_STREAM_MAGIC.len() + 1 + 16 + 2;

const TAG_SENT: u8 = 0;
const TAG_REJECTED: u8 = 1;

/// Outcome of a requester-initiated dial-back probe round.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DialBackReport {
    /// IPv4 address at which an unsolicited probe was verified to arrive.
    pub ipv4_reachable: Option<SocketAddr>,
    /// IPv6 address at which an unsolicited probe was verified to arrive.
    pub ipv6_reachable: Option<SocketAddr>,
    /// Number of peers asked to probe.
    pub peers_probed: usize,
}

/// Request asking the peer to probe our observed address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DialBackRequest {
    pub(crate) nonce: [u8; 16],
    /// `0` means "the port you see me on".
    pub(crate) target_port: u16,
}

/// Why a responder declined to probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialBackRejection {
    RateLimited,
    UnsupportedAddress,
    SendFailed,
    InvalidRequest,
}

impl DialBackRejection {
    fn code(self) -> u8 {
        match self {
            Self::RateLimited => 0,
            Self::UnsupportedAddress => 1,
            Self::SendFailed => 2,
            Self::InvalidRequest => 3,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::RateLimited),
            1 => Some(Self::UnsupportedAddress),
            2 => Some(Self::SendFailed),
            3 => Some(Self::InvalidRequest),
            _ => None,
        }
    }
}

/// Responder answer on the dial-back stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialBackResponse {
    Sent {
        probe_source_port: u16,
        probed_addr: SocketAddr,
    },
    Rejected {
        reason: DialBackRejection,
    },
}

pub(crate) fn encode_request(request: &DialBackRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(REQUEST_LEN);
    out.extend_from_slice(DIAL_BACK_STREAM_MAGIC);
    out.push(DIAL_BACK_VERSION);
    out.extend_from_slice(&request.nonce);
    out.extend_from_slice(&request.target_port.to_be_bytes());
    out
}

pub(crate) fn decode_request(bytes: &[u8]) -> Option<DialBackRequest> {
    if bytes.len() != REQUEST_LEN {
        return None;
    }
    let body = strip_header(bytes)?;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(body.get(..16)?);
    let target_port = u16::from_be_bytes([*body.get(16)?, *body.get(17)?]);
    Some(DialBackRequest { nonce, target_port })
}

pub(crate) fn encode_response(response: &DialBackResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(DIAL_BACK_STREAM_MAGIC);
    out.push(DIAL_BACK_VERSION);
    match response {
        DialBackResponse::Sent {
            probe_source_port,
            probed_addr,
        } => {
            out.push(TAG_SENT);
            out.extend_from_slice(&probe_source_port.to_be_bytes());
            match probed_addr.ip() {
                IpAddr::V4(ip) => {
                    out.push(4);
                    out.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    out.push(6);
                    out.extend_from_slice(&ip.octets());
                }
            }
            out.extend_from_slice(&probed_addr.port().to_be_bytes());
        }
        DialBackResponse::Rejected { reason } => {
            out.push(TAG_REJECTED);
            out.push(reason.code());
        }
    }
    out
}

pub(crate) fn decode_response(bytes: &[u8]) -> Option<DialBackResponse> {
    if bytes.len() > DIAL_BACK_MAX_MESSAGE_BYTES {
        return None;
    }
    let body = strip_header(bytes)?;
    let (&tag, rest) = body.split_first()?;
    match tag {
        TAG_SENT => {
            let probe_source_port = u16::from_be_bytes([*rest.first()?, *rest.get(1)?]);
            let (&family, rest) = rest.get(2..)?.split_first()?;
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
            if rest.len() != 2 {
                return None;
            }
            let port = u16::from_be_bytes([rest[0], rest[1]]);
            Some(DialBackResponse::Sent {
                probe_source_port,
                probed_addr: SocketAddr::new(ip, port),
            })
        }
        TAG_REJECTED => {
            if rest.len() != 1 {
                return None;
            }
            Some(DialBackResponse::Rejected {
                reason: DialBackRejection::from_code(rest[0])?,
            })
        }
        _ => None,
    }
}

fn strip_header(bytes: &[u8]) -> Option<&[u8]> {
    let magic_len = DIAL_BACK_STREAM_MAGIC.len();
    if bytes.get(..magic_len)? != DIAL_BACK_STREAM_MAGIC
        || *bytes.get(magic_len)? != DIAL_BACK_VERSION
    {
        return None;
    }
    bytes.get(magic_len + 1..)
}

pub(crate) fn probe_datagram(nonce: &[u8; 16]) -> [u8; DIAL_BACK_PROBE_LEN] {
    let mut out = [0u8; DIAL_BACK_PROBE_LEN];
    out[..4].copy_from_slice(&DIAL_BACK_PROBE_MAGIC);
    out[4..].copy_from_slice(nonce);
    out
}

/// Where and on which physical slot a probe arrived.
pub(crate) type ProbeArrival = (SocketAddr, SocketSlotId);

#[derive(Debug)]
struct DialBackProbeWaiter {
    tx: oneshot::Sender<ProbeArrival>,
    expires_at: Instant,
}

/// Outstanding probe nonces awaiting their datagram.
#[derive(Debug, Default)]
pub(crate) struct DialBackProbeRegistry {
    waiters: Mutex<HashMap<[u8; 16], DialBackProbeWaiter>>,
}

/// Registration refused because the registry is full or the nonce is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DialBackRegistryFull;

impl DialBackProbeRegistry {
    pub(crate) fn register(
        &self,
        nonce: [u8; 16],
        now: Instant,
    ) -> Result<oneshot::Receiver<ProbeArrival>, DialBackRegistryFull> {
        let mut waiters = self.waiters.lock();
        waiters.retain(|_, waiter| waiter.expires_at > now && !waiter.tx.is_closed());
        if waiters.len() >= DIAL_BACK_REGISTRY_CAP || waiters.contains_key(&nonce) {
            return Err(DialBackRegistryFull);
        }
        let (tx, rx) = oneshot::channel();
        waiters.insert(
            nonce,
            DialBackProbeWaiter {
                tx,
                expires_at: now + DIAL_BACK_REGISTRY_TTL,
            },
        );
        Ok(rx)
    }

    pub(crate) fn cancel(&self, nonce: &[u8; 16]) {
        self.waiters.lock().remove(nonce);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.waiters.lock().len()
    }

    /// Consume `payload` when it is a probe for a live registration. Anything
    /// else (including unknown or expired nonces) is left for QUIC.
    pub(crate) fn try_intercept(
        &self,
        payload: &[u8],
        source: SocketAddr,
        slot: SocketSlotId,
    ) -> bool {
        self.try_intercept_at(payload, source, slot, Instant::now())
    }

    pub(crate) fn try_intercept_at(
        &self,
        payload: &[u8],
        source: SocketAddr,
        slot: SocketSlotId,
        now: Instant,
    ) -> bool {
        if payload.len() != DIAL_BACK_PROBE_LEN || payload[..4] != DIAL_BACK_PROBE_MAGIC {
            return false;
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&payload[4..]);
        let Some(waiter) = self.waiters.lock().remove(&nonce) else {
            return false;
        };
        if waiter.expires_at <= now {
            return false;
        }
        let _ = waiter.tx.send((normalize_socket_addr(source), slot));
        true
    }
}

#[derive(Debug, Default)]
struct RateState {
    window_start: Option<Instant>,
    window_count: u32,
    per_peer: HashMap<PeerId, Instant>,
}

/// Responder-side probe budget: a global per-second cap plus a per-peer
/// spacing, so a peer cannot turn us into a datagram source.
#[derive(Debug, Default)]
pub(crate) struct DialBackRateLimiter {
    state: Mutex<RateState>,
}

impl DialBackRateLimiter {
    pub(crate) fn try_acquire(&self, peer: PeerId, now: Instant) -> bool {
        let mut state = self.state.lock();
        let window_expired = state
            .window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= Duration::from_secs(1));
        if window_expired {
            state.window_start = Some(now);
            state.window_count = 0;
        }
        if state.window_count >= DIAL_BACK_GLOBAL_PER_SEC {
            return false;
        }
        if let Some(last) = state.per_peer.get(&peer) {
            if now.saturating_duration_since(*last) < DIAL_BACK_PER_PEER_INTERVAL {
                return false;
            }
        } else if state.per_peer.len() >= DIAL_BACK_RATE_LIMIT_MAX_PEERS {
            state.per_peer.retain(|_, last| {
                now.saturating_duration_since(*last) < DIAL_BACK_PER_PEER_INTERVAL
            });
            if state.per_peer.len() >= DIAL_BACK_RATE_LIMIT_MAX_PEERS {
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

/// Per-socket dial-back state shared by the receive path, the requester and
/// the responder.
#[derive(Debug, Default)]
pub(crate) struct DialBackState {
    pub(crate) probes: DialBackProbeRegistry,
    pub(crate) limiter: DialBackRateLimiter,
    in_flight: AtomicUsize,
    /// Test-only: answer `Sent` without emitting the datagram, as if a
    /// firewall dropped it.
    #[cfg(test)]
    pub(crate) drop_outbound_probes: std::sync::atomic::AtomicBool,
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl DialBackState {
    fn enter(&self) -> Option<InFlightGuard<'_>> {
        let previous = self.in_flight.fetch_add(1, Ordering::AcqRel);
        let guard = InFlightGuard(&self.in_flight);
        (previous < DIAL_BACK_MAX_IN_FLIGHT).then_some(guard)
    }
}

/// Whether a responder may send a probe to `target`.
pub(crate) fn is_probe_target_allowed(target: SocketAddr) -> bool {
    if target.port() == 0 || is_synthetic_virtual_addr(target) {
        return false;
    }
    match target.ip() {
        IpAddr::V4(ip) => !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()),
        IpAddr::V6(ip) => !(ip.is_unspecified() || ip.is_multicast()),
    }
}

/// Serve one inbound dial-back stream. `prefix` holds bytes the stream demux
/// already consumed.
pub(crate) async fn serve_dial_back_stream(
    state: std::sync::Arc<DialBackState>,
    peer_id: PeerId,
    connection_remote: SocketAddr,
    mut send: crate::high_level::SendStream,
    mut recv: crate::high_level::RecvStream,
    prefix: Vec<u8>,
) {
    let Some(_in_flight) = state.enter() else {
        let _ = send.reset(crate::VarInt::from_u32(0));
        return;
    };
    let limit = DIAL_BACK_MAX_MESSAGE_BYTES.saturating_sub(prefix.len());
    let request =
        match tokio::time::timeout(DIAL_BACK_RESPONDER_IO_TIMEOUT, recv.read_to_end(limit)).await {
            Ok(Ok(rest)) => {
                let mut bytes = prefix;
                bytes.extend_from_slice(&rest);
                decode_request(&bytes)
            }
            _ => None,
        };
    let response = match request {
        Some(request) => respond(&state, peer_id, connection_remote, request).await,
        None => DialBackResponse::Rejected {
            reason: DialBackRejection::InvalidRequest,
        },
    };
    debug!(?peer_id, ?response, "dial-back request served");
    let bytes = encode_response(&response);
    let _ = tokio::time::timeout(DIAL_BACK_RESPONDER_IO_TIMEOUT, async {
        if send.write_all(&bytes).await.is_ok() {
            let _ = send.finish();
        }
    })
    .await;
}

async fn respond(
    state: &DialBackState,
    peer_id: PeerId,
    connection_remote: SocketAddr,
    request: DialBackRequest,
) -> DialBackResponse {
    // Anti-spoofing: the target IP is always the authenticated connection's
    // remote, never anything carried in the request.
    let remote = normalize_socket_addr(connection_remote);
    let port = if request.target_port != 0 {
        request.target_port
    } else {
        remote.port()
    };
    let target = SocketAddr::new(remote.ip(), port);
    if !is_probe_target_allowed(target) {
        return DialBackResponse::Rejected {
            reason: DialBackRejection::UnsupportedAddress,
        };
    }
    if !state.limiter.try_acquire(peer_id, Instant::now()) {
        return DialBackResponse::Rejected {
            reason: DialBackRejection::RateLimited,
        };
    }
    #[cfg(test)]
    let drop_probe = state.drop_outbound_probes.load(Ordering::Relaxed);
    #[cfg(not(test))]
    let drop_probe = false;
    match send_probe(target, &request.nonce, drop_probe).await {
        Ok(probe_source_port) => DialBackResponse::Sent {
            probe_source_port,
            probed_addr: target,
        },
        Err(e) => {
            debug!(%target, error = %e, "dial-back probe send failed");
            DialBackResponse::Rejected {
                reason: DialBackRejection::SendFailed,
            }
        }
    }
}

async fn send_probe(target: SocketAddr, nonce: &[u8; 16], drop_probe: bool) -> io::Result<u16> {
    // A loopback target gets a loopback source (#305 boundary).
    let socket = match target.ip() {
        IpAddr::V4(ip) if ip.is_loopback() => {
            UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?
        }
        IpAddr::V4(_) => UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))).await?,
        IpAddr::V6(ip) if ip.is_loopback() => {
            UdpSocket::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await?
        }
        IpAddr::V6(_) => bind_ipv6_only_unspecified().await?,
    };
    let source_port = socket.local_addr()?.port();
    if !drop_probe {
        let sent = socket.send_to(&probe_datagram(nonce), target).await?;
        if sent != DIAL_BACK_PROBE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short dial-back probe send",
            ));
        }
    }
    Ok(source_port)
}

#[cfg(feature = "network-discovery")]
async fn bind_ipv6_only_unspecified() -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).into())?;
    UdpSocket::from_std(socket.into())
}

#[cfg(not(feature = "network-discovery"))]
async fn bind_ipv6_only_unspecified() -> io::Result<UdpSocket> {
    UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).await
}

/// A probe datagram that arrived from the responder's IP on an unfamiliar
/// port, aimed at the address we expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifiedProbe {
    pub(crate) probed_addr: SocketAddr,
    pub(crate) received_source: SocketAddr,
}

impl VerifiedProbe {
    /// Narrowest scope of the probed address and the probe source, capped
    /// so a same-host or on-link responder never proves global reachability.
    pub(crate) fn scope(&self, local: &LocalHostAddrs) -> Option<ReachabilityScope> {
        let probed = socket_addr_scope(self.probed_addr)?;
        let received = local.peer_scope(self.received_source.ip())?;
        Some(probed.min(received))
    }
}

/// What the requester knows independently of the responder's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProbeExpectation {
    /// Remote of the authenticated connection the request went over.
    connection_remote: SocketAddr,
    /// Our address as the responder observed it on that connection.
    observed: Option<SocketAddr>,
    /// Port the probe must target; `0` when unknown.
    target_port: u16,
}

impl ProbeExpectation {
    /// `requested_port` is the request's `target_port` (`0` = "the port you
    /// see me on", which is then taken from `observed`).
    pub(crate) fn new(
        connection_remote: SocketAddr,
        observed: Option<SocketAddr>,
        requested_port: u16,
    ) -> Self {
        let connection_remote = normalize_socket_addr(connection_remote);
        let observed = observed
            .map(normalize_socket_addr)
            .filter(|addr| addr.is_ipv4() == connection_remote.is_ipv4());
        let target_port = if requested_port != 0 {
            requested_port
        } else {
            observed.map_or(0, |addr| addr.port())
        };
        Self {
            connection_remote,
            observed,
            target_port,
        }
    }
}

/// Check a probe arrival against the responder's claimed `probed_addr` and
/// what we expected. The probe source port is not compared with the
/// responder's claim: a NAT in front of the responder may rewrite it. The
/// nonce match, the responder's IP and an unfamiliar source port are what
/// prove unsolicited inbound delivery.
pub(crate) fn verify_probe(
    expected: &ProbeExpectation,
    probed_addr: SocketAddr,
    received_source: SocketAddr,
) -> Option<VerifiedProbe> {
    let remote = expected.connection_remote;
    let received_source = normalize_socket_addr(received_source);
    let probed_addr = normalize_socket_addr(probed_addr);
    let same_family =
        received_source.is_ipv4() == remote.is_ipv4() && probed_addr.is_ipv4() == remote.is_ipv4();
    let from_responder = received_source.ip() == remote.ip();
    // A probe from the connection's own port could be explained by the
    // existing NAT mapping; only an unfamiliar source port proves inbound.
    let fresh_port = received_source.port() != remote.port();
    let probed_us = expected
        .observed
        .is_none_or(|observed| observed.ip() == probed_addr.ip());
    let probed_port = expected.target_port == 0 || probed_addr.port() == expected.target_port;
    (same_family && from_responder && fresh_port && probed_us && probed_port).then_some(
        VerifiedProbe {
            probed_addr,
            received_source,
        },
    )
}

/// Unregisters the nonce however the probe attempt ends.
struct RegistrationGuard<'a> {
    registry: &'a DialBackProbeRegistry,
    nonce: [u8; 16],
}

impl Drop for RegistrationGuard<'_> {
    fn drop(&mut self) {
        self.registry.cancel(&self.nonce);
    }
}

/// Ask the peer behind `connection` to probe us and wait for the datagram.
pub(crate) async fn probe_via_connection(
    state: &DialBackState,
    connection: &crate::high_level::Connection,
    target_port: u16,
) -> Option<VerifiedProbe> {
    let connection_remote = connection.remote_address();
    let remote_is_v4 = normalize_socket_addr(connection_remote).is_ipv4();
    let observed = connection
        .observed_address()
        .into_iter()
        .chain(connection.all_observed_addresses())
        .find(|addr| normalize_socket_addr(*addr).is_ipv4() == remote_is_v4);
    let expected = ProbeExpectation::new(connection_remote, observed, target_port);
    let nonce: [u8; 16] = rand::random();
    let arrival = state.probes.register(nonce, Instant::now()).ok()?;
    let _registration = RegistrationGuard {
        registry: &state.probes,
        nonce,
    };
    let attempt = async {
        let (mut send, mut recv) = connection.open_bi().await.ok()?;
        send.write_all(&encode_request(&DialBackRequest { nonce, target_port }))
            .await
            .ok()?;
        send.finish().ok()?;
        let bytes = recv.read_to_end(DIAL_BACK_MAX_MESSAGE_BYTES).await.ok()?;
        let probed_addr = match decode_response(&bytes)? {
            DialBackResponse::Sent { probed_addr, .. } => probed_addr,
            DialBackResponse::Rejected { reason } => {
                debug!(%connection_remote, ?reason, "dial-back request rejected");
                return None;
            }
        };
        let (received_source, _slot) = arrival.await.ok()?;
        let verified = verify_probe(&expected, probed_addr, received_source);
        if verified.is_none() {
            debug!(
                %connection_remote,
                %probed_addr,
                %received_source,
                "dial-back probe failed verification"
            );
        }
        verified
    };
    tokio::time::timeout(DIAL_BACK_PROBE_TIMEOUT, attempt)
        .await
        .ok()
        .flatten()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn request_roundtrip_and_size() {
        let request = DialBackRequest {
            nonce: [7u8; 16],
            target_port: 4242,
        };
        let bytes = encode_request(&request);
        assert_eq!(&bytes[..4], b"AQDB");
        assert_eq!(bytes.len(), REQUEST_LEN);
        assert!(DIAL_BACK_PROBE_LEN < bytes.len(), "probe must not amplify");
        assert_eq!(decode_request(&bytes), Some(request));
    }

    #[test]
    fn request_decode_rejects_malformed() {
        let mut bytes = encode_request(&DialBackRequest {
            nonce: [1u8; 16],
            target_port: 0,
        });
        assert!(decode_request(&bytes[..bytes.len() - 1]).is_none());
        let mut long = bytes.clone();
        long.push(0);
        assert!(decode_request(&long).is_none());
        bytes[4] = 2;
        assert!(decode_request(&bytes).is_none());
        bytes[4] = DIAL_BACK_VERSION;
        bytes[0] = b'X';
        assert!(decode_request(&bytes).is_none());
        assert!(decode_request(&[0u8; 300]).is_none());
    }

    #[test]
    fn response_roundtrip() {
        for response in [
            DialBackResponse::Sent {
                probe_source_port: 50_000,
                probed_addr: addr("203.0.113.9:9000"),
            },
            DialBackResponse::Sent {
                probe_source_port: 1,
                probed_addr: addr("[2001:db8::1]:443"),
            },
            DialBackResponse::Rejected {
                reason: DialBackRejection::RateLimited,
            },
            DialBackResponse::Rejected {
                reason: DialBackRejection::UnsupportedAddress,
            },
            DialBackResponse::Rejected {
                reason: DialBackRejection::SendFailed,
            },
            DialBackResponse::Rejected {
                reason: DialBackRejection::InvalidRequest,
            },
        ] {
            let bytes = encode_response(&response);
            assert!(bytes.len() <= DIAL_BACK_MAX_MESSAGE_BYTES);
            assert_eq!(decode_response(&bytes), Some(response));
        }
    }

    #[test]
    fn response_decode_rejects_malformed() {
        let bytes = encode_response(&DialBackResponse::Sent {
            probe_source_port: 9,
            probed_addr: addr("198.51.100.1:7"),
        });
        assert!(decode_response(&bytes[..bytes.len() - 1]).is_none());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_response(&trailing).is_none());
        let mut bad_family = bytes.clone();
        bad_family[8] = 5;
        assert!(decode_response(&bad_family).is_none());
        assert!(decode_response(b"AQDB\x01\x01\x09").is_none());
        assert!(decode_response(b"AQDB\x01\x07").is_none());
        assert!(decode_response(b"AQCC\x01\x01\x00").is_none());
    }

    #[test]
    fn probe_magic_is_not_quic() {
        let datagram = probe_datagram(&[0xAB; 16]);
        assert_eq!(datagram.len(), 20);
        assert_eq!(datagram[0] & 0xC0, 0, "no long-header or fixed bit");
        assert_eq!(&datagram[..4], &DIAL_BACK_PROBE_MAGIC);
    }

    #[test]
    fn registry_intercepts_only_registered_probes() {
        let registry = DialBackProbeRegistry::default();
        let now = Instant::now();
        let nonce = [3u8; 16];
        let mut rx = registry.register(nonce, now).unwrap();
        let source = addr("[::ffff:192.0.2.7]:5555");

        // Unknown nonce and wrong length pass through untouched.
        assert!(!registry.try_intercept_at(
            &probe_datagram(&[4u8; 16]),
            source,
            SocketSlotId::PRIMARY,
            now
        ));
        let mut short = probe_datagram(&nonce).to_vec();
        short.pop();
        assert!(!registry.try_intercept_at(&short, source, SocketSlotId::PRIMARY, now));
        let mut not_probe = probe_datagram(&nonce);
        not_probe[0] = 0x40;
        assert!(!registry.try_intercept_at(&not_probe, source, SocketSlotId::PRIMARY, now));
        assert!(rx.try_recv().is_err());

        assert!(registry.try_intercept_at(
            &probe_datagram(&nonce),
            source,
            SocketSlotId::PRIMARY,
            now
        ));
        let (got, slot) = rx.try_recv().unwrap();
        assert_eq!(got, addr("192.0.2.7:5555"), "source is normalized");
        assert_eq!(slot, SocketSlotId::PRIMARY);
        assert_eq!(registry.len(), 0);
        // A replay of the same nonce is no longer consumed.
        assert!(!registry.try_intercept_at(
            &probe_datagram(&nonce),
            source,
            SocketSlotId::PRIMARY,
            now
        ));
    }

    #[test]
    fn registry_ttl_expires_entries() {
        let registry = DialBackProbeRegistry::default();
        let now = Instant::now();
        let nonce = [9u8; 16];
        let _rx = registry.register(nonce, now).unwrap();
        let later = now + DIAL_BACK_REGISTRY_TTL;
        assert!(!registry.try_intercept_at(
            &probe_datagram(&nonce),
            addr("192.0.2.1:1"),
            SocketSlotId::PRIMARY,
            later
        ));
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn registry_cap_and_pruning() {
        let registry = DialBackProbeRegistry::default();
        let now = Instant::now();
        let mut receivers = Vec::new();
        for i in 0..DIAL_BACK_REGISTRY_CAP {
            let mut nonce = [0u8; 16];
            nonce[0] = i as u8;
            receivers.push(registry.register(nonce, now).unwrap());
        }
        assert_eq!(
            registry.register([0xFF; 16], now).unwrap_err(),
            DialBackRegistryFull
        );
        // Dropped receivers free their slot.
        receivers.pop();
        assert!(registry.register([0xFF; 16], now).is_ok());
        // Expired entries are pruned on the next registration.
        let later = now + DIAL_BACK_REGISTRY_TTL + Duration::from_millis(1);
        let _live = registry.register([0xFE; 16], later).unwrap();
        assert_eq!(registry.len(), 1);
        // Duplicate nonce refused while its waiter is live.
        assert!(registry.register([0xFE; 16], later).is_err());
    }

    #[test]
    fn rate_limiter_per_peer_spacing() {
        let limiter = DialBackRateLimiter::default();
        let now = Instant::now();
        let peer = PeerId([1; 32]);
        assert!(limiter.try_acquire(peer, now));
        assert!(!limiter.try_acquire(peer, now + Duration::from_secs(9)));
        assert!(limiter.try_acquire(peer, now + DIAL_BACK_PER_PEER_INTERVAL));
    }

    #[test]
    fn rate_limiter_global_cap() {
        let limiter = DialBackRateLimiter::default();
        let now = Instant::now();
        for i in 0..DIAL_BACK_GLOBAL_PER_SEC {
            assert!(limiter.try_acquire(PeerId([i as u8; 32]), now));
        }
        assert!(!limiter.try_acquire(PeerId([0xEE; 32]), now));
        assert!(limiter.try_acquire(PeerId([0xEE; 32]), now + Duration::from_secs(1)));
    }

    #[test]
    fn rate_limiter_full_map_refuses_until_entries_expire() {
        let limiter = DialBackRateLimiter::default();
        let start = Instant::now();
        {
            let mut state = limiter.state.lock();
            for i in 0..DIAL_BACK_RATE_LIMIT_MAX_PEERS as u32 {
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                state.per_peer.insert(PeerId(id), start);
            }
        }
        let newcomer = PeerId([0xAA; 32]);
        assert!(!limiter.try_acquire(newcomer, start + Duration::from_secs(1)));
        assert_eq!(limiter.tracked_peers(), DIAL_BACK_RATE_LIMIT_MAX_PEERS);
        assert!(limiter.try_acquire(newcomer, start + DIAL_BACK_PER_PEER_INTERVAL));
        assert_eq!(limiter.tracked_peers(), 1, "expired entries evicted");
    }

    #[test]
    fn probe_targets_are_filtered() {
        assert!(is_probe_target_allowed(addr("203.0.113.1:9000")));
        assert!(is_probe_target_allowed(addr("127.0.0.1:9000")));
        assert!(!is_probe_target_allowed(addr("203.0.113.1:0")));
        assert!(!is_probe_target_allowed(addr("0.0.0.0:9000")));
        assert!(!is_probe_target_allowed(addr("224.0.0.1:9000")));
        assert!(!is_probe_target_allowed(addr("255.255.255.255:9000")));
        assert!(!is_probe_target_allowed(addr("[::]:9000")));
        assert!(!is_probe_target_allowed(addr("[ff02::1]:9000")));
        let synthetic = crate::socket_slot::make_synthetic_virtual_addr(1, 1, 1, 9000);
        assert!(!is_probe_target_allowed(synthetic));
    }

    #[test]
    fn verify_probe_requires_responder_ip_and_fresh_port() {
        let remote = addr("[::ffff:203.0.113.5]:9000");
        let probed = addr("198.51.100.7:4000");
        let expected = ProbeExpectation::new(remote, Some(probed), 0);
        let ok = verify_probe(&expected, probed, addr("203.0.113.5:50000")).unwrap();
        assert_eq!(
            ok.scope(&LocalHostAddrs::default()),
            Some(ReachabilityScope::Global)
        );
        // Same port as the existing connection proves nothing.
        assert!(verify_probe(&expected, probed, addr("203.0.113.5:9000")).is_none());
        // A probe from any IP other than the responder's is rejected.
        assert!(verify_probe(&expected, probed, addr("203.0.113.6:50000")).is_none());
        // Cross-family arrival is rejected.
        assert!(verify_probe(&expected, probed, addr("[2001:db8::5]:50000")).is_none());
    }

    #[test]
    fn verify_probe_accepts_nat_rewritten_source_port() {
        let remote = addr("203.0.113.5:9000");
        let probed = addr("198.51.100.7:4000");
        let expected = ProbeExpectation::new(remote, Some(probed), 0);
        // The responder bound port 50000, but its NAT rewrote the source to
        // 61234: neither the claimed port nor the connection's port.
        let claimed_source_port = 50_000;
        let received = addr("203.0.113.5:61234");
        assert_ne!(received.port(), claimed_source_port);
        assert_ne!(received.port(), remote.port());
        let ok = verify_probe(&expected, probed, received).unwrap();
        assert_eq!(ok.received_source, received);
        assert_eq!(ok.probed_addr, probed);
    }

    #[test]
    fn verify_probe_rejects_forged_probed_addr() {
        let remote = addr("203.0.113.5:9000");
        let observed = addr("198.51.100.7:4000");
        let source = addr("203.0.113.5:50000");
        let expected = ProbeExpectation::new(remote, Some(observed), 0);
        assert!(verify_probe(&expected, observed, source).is_some());
        // Claimed probe of an IP that is not ours.
        assert!(verify_probe(&expected, addr("198.51.100.8:4000"), source).is_none());
        // Claimed probe of a port other than the one we asked for.
        assert!(verify_probe(&expected, addr("198.51.100.7:4001"), source).is_none());
        // Claimed probe in the other address family.
        assert!(verify_probe(&expected, addr("[2001:db8::7]:4000"), source).is_none());

        // An explicitly requested port (router mapping) wins over the observed one.
        let mapped = ProbeExpectation::new(remote, Some(observed), 7000);
        assert!(verify_probe(&mapped, addr("198.51.100.7:7000"), source).is_some());
        assert!(verify_probe(&mapped, observed, source).is_none());

        // Without an observation, only the requested port is checked.
        let blind = ProbeExpectation::new(remote, None, 7000);
        assert!(verify_probe(&blind, addr("198.51.100.99:7000"), source).is_some());
        assert!(verify_probe(&blind, addr("198.51.100.99:7001"), source).is_none());
    }

    #[test]
    fn verified_scope_is_global_only_when_both_ends_are() {
        let probe = |probed: &str, received: &str| VerifiedProbe {
            probed_addr: addr(probed),
            received_source: addr(received),
        };
        let none = LocalHostAddrs::default();
        assert_eq!(
            probe("203.0.113.1:1", "198.51.100.1:2").scope(&none),
            Some(ReachabilityScope::Global)
        );
        assert_eq!(
            probe("203.0.113.1:1", "192.168.1.1:2").scope(&none),
            Some(ReachabilityScope::LocalNetwork)
        );
        assert_eq!(
            probe("127.0.0.1:1", "127.0.0.1:2").scope(&none),
            Some(ReachabilityScope::Loopback)
        );
        assert_eq!(probe("0.0.0.0:1", "198.51.100.1:2").scope(&none), None);
    }

    #[test]
    fn same_prefix_ipv6_responder_cannot_prove_global() {
        let ours: IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let local = LocalHostAddrs::new([ours]);
        let probe = VerifiedProbe {
            probed_addr: SocketAddr::new(ours, 9000),
            received_source: addr("[2001:db8:1:2::99]:50000"),
        };
        assert_eq!(probe.scope(&local), Some(ReachabilityScope::LocalNetwork));
        let remote = VerifiedProbe {
            received_source: addr("[2001:db8:1:3::99]:50000"),
            ..probe
        };
        assert_eq!(remote.scope(&local), Some(ReachabilityScope::Global));
    }

    #[test]
    fn same_host_responder_on_our_global_ipv6_cannot_prove_global() {
        let ours: IpAddr = "2001:db8:1:2::10".parse().unwrap();
        let local = LocalHostAddrs::new([ours]);
        let probe = VerifiedProbe {
            probed_addr: SocketAddr::new(ours, 9000),
            received_source: SocketAddr::new(ours, 50000),
        };
        assert_eq!(probe.scope(&local), Some(ReachabilityScope::Loopback));
    }

    #[test]
    fn in_flight_is_bounded() {
        let state = DialBackState::default();
        let guards: Vec<_> = (0..DIAL_BACK_MAX_IN_FLIGHT)
            .map(|_| state.enter().unwrap())
            .collect();
        assert!(state.enter().is_none());
        drop(guards);
        assert!(state.enter().is_some());
    }
}
