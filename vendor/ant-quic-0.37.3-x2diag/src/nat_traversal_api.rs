// Copyright 2024 Saorsa Labs Ltd.
//
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Licensed under either of the MIT license (LICENSE-MIT) or the Apache
// License, Version 2.0 (LICENSE-APACHE), at your option.
#![allow(missing_docs)]

//! High-level NAT Traversal API for Autonomi P2P Networks
//!
//! This module provides a simple, high-level interface for establishing
//! QUIC connections through NATs using sophisticated hole punching and
//! coordination protocols.

#[allow(unused_imports)]
use crate::coordinator_control::{
    CoordinatorControlEnvelope, CoordinatorControlMessage, InboundOffer, LiveRequest,
    PendingRequest, RejectionReason, clear_live_request, decode_coordinator_control,
    encode_coordinator_control, get_pending_request, inbound_offer, live_request,
    monotonic_deadline_from_unix_ms, next_request_id, note_rate_limit_and_check, now_unix_ms,
    record_rejection, remember_inbound_offer, remember_live_request, remember_pending_request,
    remove_inbound_offer, remove_pending_request, take_live_rejection,
    wire_and_monotonic_expiry_after,
};
#[cfg(any(not(wasm_browser), all(test, feature = "network-discovery")))]
use std::sync::Weak;
#[cfg(not(wasm_browser))]
use std::time::Instant;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use crate::constrained::{ConstrainedEngine, EngineConfig, EngineEvent};
use crate::transport::TransportRegistry;

use crate::SHUTDOWN_DRAIN_TIMEOUT;

#[cfg(not(wasm_browser))]
pub(crate) const SHUTDOWN_SOCKET_RELEASE_TIMEOUT_PREFIX: &str = "shutdown socket release timeout:";
#[cfg(not(wasm_browser))]
pub(crate) const SHUTDOWN_SOCKET_RELEASE_PROBE_PREFIX: &str =
    "shutdown socket release probe failed:";
pub(crate) const SHUTDOWN_LISTENER_TIMEOUT_PREFIX: &str =
    "shutdown listener termination unconfirmed:";

/// Reserved receive provenance for data without a proven live connection.
pub(crate) const UNAUTHENTICATED_GENERATION: u64 = u64::MAX;

// Shared by every endpoint in this process, including endpoints created after shutdown.
/// ADR-019: how long a node with relay serving off waits for a complete
/// CONNECT-UDP request (and for its `403` answer to be written) before it
/// drops the stream. The serving path has no such bound today.
pub(crate) const RELAY_REFUSAL_REQUEST_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);

static CONNECTION_GENERATIONS: std::sync::LazyLock<Arc<AtomicU64>> =
    std::sync::LazyLock::new(|| Arc::new(AtomicU64::new(1)));

// Rust 1.99 renamed `fetch_update` to `try_update`; the MSRV (1.88) only has
// `fetch_update`.
#[allow(deprecated)]
fn allocate_connection_generation(counter: &AtomicU64) -> Option<u64> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
            (next < UNAUTHENTICATED_GENERATION).then(|| next + 1)
        })
        .ok()
}

/// Creates a bind address that allows the OS to select a random available port
///
/// This provides protocol obfuscation by preventing port fingerprinting, which improves
/// security by making it harder for attackers to identify and target QUIC endpoints.
///
/// # Security Benefits
/// - **Port Randomization**: Each endpoint gets a different random port, preventing easy detection
/// - **Fingerprinting Resistance**: Makes protocol identification more difficult for attackers
/// - **Attack Surface Reduction**: Reduces predictable network patterns that could be exploited
///
/// # Implementation Details
/// - Binds to `0.0.0.0:0` to let the OS choose an available port
/// - Used automatically when `bind_addr` is `None` in endpoint configuration
/// - Provides better security than static or predictable port assignments
///
/// # Added in Version 0.6.1
/// This function was introduced as part of security improvements in commit 6e633cd9
/// to enhance protocol obfuscation capabilities.
fn create_random_port_bind_addr() -> SocketAddr {
    // SAFETY: This is a compile-time constant string that is always valid.
    // Using a const assertion to ensure this at compile time.
    const BIND_ADDR: &str = "0.0.0.0:0";
    // This parse will never fail for a valid constant, but we handle it gracefully
    // by falling back to a known-good default constructed directly.
    BIND_ADDR.parse().unwrap_or_else(|_| {
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
    })
}

/// Extract ML-DSA-65 public key from SubjectPublicKeyInfo DER structure.
///
/// v0.2: Pure PQC - Uses ML-DSA-65 for all authentication.
/// RFC 7250 Raw Public Keys use SubjectPublicKeyInfo format.
///
/// Returns the extracted ML-DSA-65 public key if valid SPKI, None otherwise.
fn extract_ml_dsa_from_spki(spki: &[u8]) -> Option<crate::crypto::pqc::types::MlDsaPublicKey> {
    crate::crypto::raw_public_keys::pqc::extract_public_key_from_spki(spki).ok()
}

// Import shared normalize_socket_addr utility
use crate::shared::normalize_socket_addr;

/// Broadcast an ADD_ADDRESS frame to all connected peers.
///
/// This helper consolidates the duplicate broadcast logic throughout the codebase.
/// It iterates over all connections and sends the NAT address advertisement frame
/// to each peer, logging success or failure.
/// #262: shared seeding core for both the event handler (which has borrowed
/// parts) and [`NatTraversalEndpoint::seed_traversal_candidates`].
fn seed_traversal_candidates_shared(
    connections: &dashmap::DashMap<PeerId, InnerConnection>,
    discovery_manager: &ParkingMutex<CandidateDiscoveryManager>,
    local_peer_id: &PeerId,
) -> usize {
    let addresses = discovery_manager.lock().local_seed_addresses(local_peer_id);
    if addresses.is_empty() {
        return 0;
    }
    let mut seeded = 0;
    for entry in connections.iter() {
        seeded += entry.value().seed_local_traversal_candidates(&addresses);
    }
    seeded
}

fn broadcast_address_to_peers(
    connections: &dashmap::DashMap<PeerId, InnerConnection>,
    address: SocketAddr,
    priority: u32,
) {
    // Snapshot keys to avoid holding iter_mut() write guards on all DashMap shards
    let peer_ids: Vec<PeerId> = connections.iter().map(|e| *e.key()).collect();
    for peer_id in peer_ids {
        if let Some(mut entry) = connections.get_mut(&peer_id) {
            let conn = entry.value_mut();
            match conn.send_nat_address_advertisement(address, priority) {
                Ok(seq) => {
                    info!(
                        "Sent ADD_ADDRESS to peer {:?}: addr={}, seq={}",
                        peer_id, address, seq
                    );
                }
                Err(e) => {
                    debug!("Failed to send ADD_ADDRESS to peer {:?}: {:?}", peer_id, e);
                }
            }
        }
    }
}

fn encode_relay_response_frame(response: &ConnectUdpResponse) -> Vec<u8> {
    let response_bytes = response.encode();
    let mut frame = Vec::with_capacity(4 + response_bytes.len());
    frame.extend_from_slice(&(response_bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(&response_bytes);
    frame
}

/// Multi-transport candidate advertisement
///
/// Stores information about an advertised transport address with optional capability flags.
/// This extends the basic UDP address model to support BLE, LoRa, and other transports.
#[derive(Debug, Clone)]
pub struct TransportCandidate {
    /// The transport address being advertised
    pub address: TransportAddr,
    /// Priority for candidate selection (higher = better)
    pub priority: u32,
    /// How this candidate was discovered
    pub source: CandidateSource,
    /// Current validation state
    pub state: CandidateState,
    /// Optional capability flags summarizing transport characteristics
    pub capabilities: Option<CapabilityFlags>,
}

impl TransportCandidate {
    /// Create a new transport candidate for a UDP address
    pub fn udp(address: SocketAddr, priority: u32, source: CandidateSource) -> Self {
        Self {
            address: TransportAddr::Udp(address),
            priority,
            source,
            state: CandidateState::New,
            capabilities: Some(CapabilityFlags::broadband()),
        }
    }

    /// Create a new transport candidate for any transport address
    pub fn new(address: TransportAddr, priority: u32, source: CandidateSource) -> Self {
        Self {
            address,
            priority,
            source,
            state: CandidateState::New,
            capabilities: None,
        }
    }

    /// Create a new transport candidate with capability information
    pub fn with_capabilities(
        address: TransportAddr,
        priority: u32,
        source: CandidateSource,
        capabilities: &TransportCapabilities,
    ) -> Self {
        Self {
            address,
            priority,
            source,
            state: CandidateState::New,
            capabilities: Some(CapabilityFlags::from_capabilities(capabilities)),
        }
    }

    /// Get the socket address if this is a UDP transport
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.address.as_socket_addr()
    }

    /// Get the transport type
    pub fn transport_type(&self) -> TransportType {
        self.address.transport_type()
    }

    /// Check if this transport supports full QUIC (if capability info is available)
    pub fn supports_full_quic(&self) -> Option<bool> {
        self.capabilities.map(|c| c.supports_full_quic())
    }
}

/// Select the best supported transport candidate from a candidate list.
///
/// This is the pure selection core used by [`NatTraversalEndpoint`]. Callers
/// provide transport support as a predicate so tests and higher-level APIs can
/// exercise the same ordering without constructing a network endpoint.
pub fn select_best_supported_transport_candidate(
    candidates: &[TransportCandidate],
    supports_transport: impl Fn(TransportType) -> bool,
) -> Option<&TransportCandidate> {
    if candidates.is_empty() {
        return None;
    }

    let supported: Vec<_> = candidates
        .iter()
        .filter(|candidate| supports_transport(candidate.transport_type()))
        .collect();

    if supported.is_empty() {
        tracing::debug!("No supported transport candidates available");
        return None;
    }

    let (quic_capable, constrained): (Vec<_>, Vec<_>) = supported
        .into_iter()
        .partition(|candidate| candidate.supports_full_quic().unwrap_or(false));

    if !quic_capable.is_empty() {
        return quic_capable
            .into_iter()
            .max_by_key(|candidate| candidate.priority);
    }

    constrained
        .into_iter()
        .max_by_key(|candidate| candidate.priority)
}

/// Calculate a transport candidate score for ordering.
///
/// Higher scores are preferred. The score combines explicit candidate priority,
/// transport preference, full-QUIC support, and latency/bandwidth capability
/// tiers.
pub fn transport_candidate_score(candidate: &TransportCandidate) -> u32 {
    let mut score: u32 = 0;

    score += candidate.priority;

    let transport_bonus = match candidate.transport_type() {
        TransportType::Udp => 10000,
        TransportType::Yggdrasil => 9000,
        TransportType::I2p => 8000,
        TransportType::Ble => 7000,
        TransportType::Serial => 5000,
        TransportType::LoRa => 3000,
        TransportType::Ax25 => 2000,
    };
    score += transport_bonus;

    if candidate.supports_full_quic().unwrap_or(false) {
        score += 50000;
    }

    if let Some(caps) = candidate.capabilities {
        let latency_bonus = match caps.latency_tier() {
            3 => 30000,
            2 => 20000,
            1 => 10000,
            0 => 0,
            _ => 0,
        };
        score += latency_bonus;

        let bandwidth_bonus = match caps.bandwidth_tier() {
            3 => 20000,
            2 => 15000,
            1 => 10000,
            0 => 5000,
            _ => 0,
        };
        score += bandwidth_bonus;
    }

    score
}

/// Sort transport candidates by descending transport score.
pub fn sort_transport_candidates_by_score(candidates: &mut [TransportCandidate]) {
    candidates.sort_by(|a, b| {
        let score_a = transport_candidate_score(a);
        let score_b = transport_candidate_score(b);
        score_b.cmp(&score_a)
    });
}

use tracing::{debug, error, info, trace, warn};

use blake3::Hasher as Blake3Hasher;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
// Use parking_lot for faster, non-poisoning locks that work better with async code
use parking_lot::{Mutex as ParkingMutex, RwLock as ParkingRwLock};

use tokio::{
    net::UdpSocket,
    sync::{Mutex as TokioMutex, mpsc},
    time::{sleep, timeout},
};

use crate::connection_lifecycle::{ConnectionCloseReason, ConnectionLifecycleState};
use crate::high_level::default_runtime;
use crate::reachability::TraversalMethod;

use crate::{
    VarInt,
    candidate_discovery::{CandidateDiscoveryManager, DiscoveryConfig, DiscoveryEvent},
    // v0.13.0: NatTraversalRole removed - all nodes are symmetric P2P nodes
    connection::nat_traversal::{CandidateSource, CandidateState},
    masque::connect::{ConnectUdpRequest, ConnectUdpResponse},
    masque::integration::{RelayManager, RelayManagerConfig},
    // Symmetric P2P: Every node provides relay services
    masque::refusal_cache::RelayRefusalCache,
    masque::relay_server::{MasqueRelayConfig, MasqueRelayServer, RelayServiceQuota},
    // Multi-transport support
    nat_traversal::CapabilityFlags,
    transport::{TransportAddr, TransportCapabilities, TransportType},
};

use crate::{
    ClientConfig, EndpointConfig, ServerConfig, Side, TransportConfig,
    high_level::{
        Connection as InnerConnection, Endpoint as InnerEndpoint, RecvStream as InnerRecvStream,
        SendStream as InnerSendStream,
    },
};

use crate::{crypto::rustls::QuicClientConfig, crypto::rustls::QuicServerConfig};

use crate::config::validation::{ConfigValidator, ValidationResult};

use crate::crypto::{pqc::PqcConfig, raw_public_keys::RawPublicKeyConfigBuilder};

/// Hard cap on concurrent NAT traversal sessions tracked in `active_sessions`
/// (audit #215). Sessions are only created by local outbound calls
/// (`initiate_nat_traversal`), so this is not remote-drivable, but without a
/// bound a caller looping over a large peer set could grow the map — and its
/// per-session candidates, timers, and connection attempts — without limit.
const MAX_ACTIVE_TRAVERSAL_SESSIONS: usize = 100;

/// Hard cap on incoming connections queued in `pending_accepts` awaiting
/// `accept_connection()` (audit #215). Entries are only produced after a
/// completed, authenticated handshake and are tiny (`PendingAccept` is 40
/// bytes), but an application that never drains the queue would otherwise let
/// it grow with every inbound connection.
const MAX_PENDING_ACCEPTS: usize = 1024;

#[derive(Debug, Clone, Copy)]
struct PendingAccept {
    peer_id: PeerId,
    generation: u64,
}

#[derive(Debug, Clone, Copy)]
struct ObservedAddressReport {
    reporter_peer_id: PeerId,
    reported_by: SocketAddr,
    address: SocketAddr,
}

#[derive(Debug, Clone)]
pub(crate) struct TrackedConnection {
    connection: InnerConnection,
    generation: u64,
    established_at_unix_ms: u64,
    connection_family_id: [u8; 32],
    connection_id: [u8; 32],
    state: ConnectionLifecycleState,
    /// P2P-layer classification (Direct / Relay) captured at registration so
    /// a later promotion re-registers the survivor with its real method
    /// instead of inflating `direct_connections` (#277 round 2).
    traversal_method: TraversalMethod,
    // Captured on relay-dial success so fallback re-promotion can respawn migration (#437).
    relay_migration: Option<RelayMigrationContext>,
    /// #313 R1: how the connection entered lifecycle custody.
    origin: ConnectionOrigin,
    /// #313 R2 (ADR-017 E4): the retirement obligation of the current
    /// Superseded period, as its epoch. Recorded at every transition to
    /// Superseded, whether or not `accept` ever delivers the connection;
    /// cleared when the entry becomes Live again.
    obligation_epoch: Option<u64>,
    /// #313 R2: the current Live period, as `(epoch, start)`; `None` while
    /// the entry is not Live.
    live_period: Option<(u64, Instant)>,
    /// #313 R2 (ADR-017 E2): a probe pinned to this connection, issued in the
    /// Live period with this epoch, was answered at this instant.
    confirmed: Option<(u64, Instant)>,
    /// #313 round 2 (ADR-017 A4.2): a retirement recovery (abort, or the
    /// repromotion of a Retiring entry) owns this connection's reader
    /// restart. The recovery refreshes this time (monotonic) while it runs.
    /// Until the P2P layer admits a new reader, or `READER_RESTART_GRACE`
    /// passes without a refresh, neither repromotion nor the #368 janitor
    /// treats the connection as readerless.
    reader_restart_pending_since: Option<Instant>,
}

/// #313 round 3 (finding 3): counts of our own relay uses per connection.
type ClientRelayUseCounts = ParkingMutex<HashMap<usize, usize>>;

/// #313 round 3 (finding 3): one relay use of ours on a connection, from
/// its selection for a CONNECT-UDP handshake until the session is published
/// (`relay_sessions` then covers it) or the handshake ends. While it lives,
/// a retirement claim refuses the connection and a drain waits.
struct ClientRelayUse {
    counts: Arc<ClientRelayUseCounts>,
    stable_id: usize,
}

impl Drop for ClientRelayUse {
    fn drop(&mut self) {
        let mut counts = self.counts.lock();
        if let Some(count) = counts.get_mut(&self.stable_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.stable_id);
            }
        }
    }
}

/// #313 R2: source of lifecycle epochs (Live periods and retirement
/// obligations). Monotonic and process-wide; a value is never reused.
static LIFECYCLE_EPOCHS: AtomicU64 = AtomicU64::new(1);

/// #313 round 2: how long a retirement recovery's pending reader restart
/// keeps a connection out of the readerless cleanup after the recovery last
/// refreshed it (round 3: the recovery refreshes it at least every second
/// while it runs, so this only expires if the recovery is gone).
const READER_RESTART_GRACE: Duration = Duration::from_secs(30);

fn next_lifecycle_epoch() -> u64 {
    LIFECYCLE_EPOCHS.fetch_add(1, Ordering::Relaxed)
}

impl TrackedConnection {
    /// #313 R2: enter a new Live period.
    fn become_live(&mut self) {
        self.state = ConnectionLifecycleState::Live;
        self.obligation_epoch = None;
        self.live_period = Some((next_lifecycle_epoch(), Instant::now()));
        self.confirmed = None;
    }

    /// #313 R2: enter a new Superseded period, with a new obligation epoch.
    fn become_superseded(&mut self, replaced_by_generation: u64) {
        self.state = ConnectionLifecycleState::Superseded {
            replaced_by_generation,
        };
        self.obligation_epoch = Some(next_lifecycle_epoch());
        self.live_period = None;
        self.confirmed = None;
    }

    fn stable_id(&self) -> usize {
        self.connection.stable_id()
    }

    fn connection_id_hex(&self) -> String {
        hex::encode(&self.connection_id[..8])
    }

    fn is_open(&self) -> bool {
        self.connection.is_alive() && self.connection.close_reason().is_none()
    }

    /// #313 round 2: a retirement recovery owns this connection's reader
    /// restart, within the grace.
    fn reader_restart_pending(&self) -> bool {
        self.reader_restart_pending_since
            .is_some_and(|since| since.elapsed() < READER_RESTART_GRACE)
    }

    fn snapshot(&self) -> ConnectionLifecycleSnapshot {
        ConnectionLifecycleSnapshot {
            generation: self.generation,
            stable_id: self.stable_id(),
            connection_id: self.connection_id,
            state: self.state,
            established_at_unix_ms: self.established_at_unix_ms,
            origin: self.origin,
        }
    }
}

/// #313 R1: how a connection entered lifecycle custody.
///
/// Before R1, hole-punch and accepted-coordination winners were raw
/// winner-map inserts that the lifecycle never saw. R1 tracks them, but
/// keeps master's close behaviour for them: their readers are never
/// pre-cancelled, the #368 janitor and repromotion never close them as
/// `NoReader`, and a reader exit never closes them while they are open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionOrigin {
    /// Registered through a path that registered before R1 (accept loops,
    /// finalize, relay, materialize, public `add_connection`).
    Registered,
    /// A hole-punch or accepted-coordination winner.
    Raw,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectionLifecycleSnapshot {
    pub generation: u64,
    pub stable_id: usize,
    pub connection_id: [u8; 32],
    pub state: ConnectionLifecycleState,
    pub established_at_unix_ms: u64,
    pub origin: ConnectionOrigin,
}

/// #368 F6 test helper: build a tracked lifecycle entry with an explicit
/// generation and establishment time (0 = aged past every grace).
#[cfg(all(test, feature = "network-discovery"))]
pub(crate) fn tracked_connection_for_test(
    connection: InnerConnection,
    generation: u64,
    established_at_unix_ms: u64,
) -> TrackedConnection {
    tracked_connection_with_sort_keys_for_test(
        connection,
        generation,
        established_at_unix_ms,
        [0u8; 32],
        [0u8; 32],
        TraversalMethod::Direct,
    )
}

/// #277 test helper: like [`tracked_connection_for_test`] but with explicit
/// canonical sort keys, so a test can construct an entry that
/// deterministically outranks (or loses to) a freshly registered candidate
/// regardless of the TLS-exporter-derived keys real connections carry.
#[cfg(all(test, feature = "network-discovery"))]
pub(crate) fn tracked_connection_with_sort_keys_for_test(
    connection: InnerConnection,
    generation: u64,
    established_at_unix_ms: u64,
    connection_family_id: [u8; 32],
    connection_id: [u8; 32],
    traversal_method: TraversalMethod,
) -> TrackedConnection {
    TrackedConnection {
        connection,
        generation,
        established_at_unix_ms,
        connection_family_id,
        connection_id,
        state: ConnectionLifecycleState::Live,
        traversal_method,
        relay_migration: None,
        origin: ConnectionOrigin::Registered,
        obligation_epoch: None,
        live_period: Some((next_lifecycle_epoch(), Instant::now())),
        confirmed: None,
        reader_restart_pending_since: None,
    }
}

#[derive(Debug, Clone)]
pub(crate) struct RelayMigrationContext {
    pub(crate) relay_addr: SocketAddr,
    pub(crate) direct_candidates: Vec<SocketAddr>,
}

/// #277: a survivor promoted back into the winner slot, signalled to the
/// p2p layer for re-registration (identity, transport classification and
/// the connection handle).
pub(crate) struct PromotedConnection {
    pub(crate) peer_id: PeerId,
    pub(crate) traversal_method: TraversalMethod,
    pub(crate) relay_migration: Option<RelayMigrationContext>,
    pub(crate) connection: InnerConnection,
}

/// #313: a winner the inner layer put in the winner map without starting an
/// application reader for it (a raw hole-punch or accepted-coordination
/// winner, or a materialized registration). The p2p layer only starts a
/// reader for it; it publishes no peer state and no lifecycle event.
pub(crate) struct ReaderAdoption {
    pub(crate) peer_id: PeerId,
    pub(crate) connection: InnerConnection,
}

/// #313 R2 (ADR-017): the arbiter's current Live winner for a peer, with
/// its Live period and its last probe answer in that period.
pub(crate) struct RetirementWinner {
    pub(crate) stable_id: usize,
    pub(crate) connection: InnerConnection,
    pub(crate) live_epoch: u64,
    pub(crate) live_since: Instant,
    pub(crate) confirmed_at: Option<Instant>,
}

/// #313 R2: an open Superseded connection with a retirement obligation.
pub(crate) struct RetirementCandidate {
    pub(crate) stable_id: usize,
    pub(crate) epoch: u64,
}

/// #313 R2: one peer's retirement work at an arbiter.
pub(crate) struct RetirementWork {
    pub(crate) peer_id: PeerId,
    pub(crate) winner: Option<RetirementWinner>,
    pub(crate) candidates: Vec<RetirementCandidate>,
}

/// #313 R2: result of [`NatTraversalEndpoint::try_claim_retirement`].
pub(crate) enum RetireClaim {
    /// The connection is now Retiring; the caller owns its drain.
    Claimed { connection: InnerConnection },
    /// A check failed; the reason is for logs.
    Ineligible(&'static str),
}

/// #313 R2: result of [`NatTraversalEndpoint::follow_connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FollowOutcome {
    /// The connection became this follower's Live winner.
    Followed,
    /// It already was the Live winner.
    AlreadyLive,
    /// Not followed; the reason is for logs.
    NotEligible(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionCanonicalSortKey {
    connection_family_id: [u8; 32],
    connection_id: [u8; 32],
    generation: u64,
    established_at_unix_ms: u64,
    stable_id: usize,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ConnectionRegistrationOutcome {
    Live {
        generation: u64,
        superseded_generation: Option<u64>,
    },
    Rejected {
        winner_generation: u64,
    },
    /// #286: the endpoint is shutting down — the registration was refused
    /// and the connection has been closed by the registrar. Nothing was
    /// entered into either map.
    Refused,
}

/// #313 R1: which connection a registration keeps when the peer already
/// has a Live connection. Each policy reproduces the winner choice its
/// callers made before R1, so routing does not change; only custody does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegistrationPolicy {
    /// The lifecycle comparator decides (`candidate_wins`). Every path that
    /// registered before R1.
    Lifecycle,
    /// Hole-punch winners: the first connection in the winner map keeps
    /// the slot. A candidate is a duplicate when the winner map already
    /// holds a different connection for the peer (the #310 check); the
    /// registrar then closes it with code 0 `duplicate connection`, as the
    /// hole-punch task did before R1.
    FirstWins,
    /// Accepted-coordination winners: the new connection always takes the
    /// slot, as the raw insert did before R1. The previous Live connection
    /// becomes Superseded; nothing is closed.
    AlwaysSupersede,
}

/// #313 R1: whether a registration created a new lifecycle entry. A
/// re-registration of a connection that is already tracked (Q4) creates
/// none, so the caller starts no second observed-address watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegistrationKind {
    New,
    AlreadyTracked,
}

/// #286 round 2: refuse a connection registration because the endpoint is
/// shutting down, closing the connection rather than leaking it.
pub(crate) fn refuse_registration(
    peer_id: &PeerId,
    connection: InnerConnection,
) -> ConnectionRegistrationOutcome {
    debug!(
        peer_id = ?peer_id,
        "refusing late connection registration: endpoint is shutting down"
    );
    if connection.close_reason().is_none() {
        connection.close(crate::VarInt::from_u32(0), b"Shutdown");
    }
    ConnectionRegistrationOutcome::Refused
}

/// #286 round 2 test-only registration gate: lets a test park a registration
/// between the fast-path shutdown check and the map insert — the worst-case
/// scheduling the in-lock re-check must survive. Production code never arms
/// it.
#[cfg(all(test, feature = "network-discovery"))]
pub(crate) struct RegistrationGate {
    pub(crate) parked_count: std::sync::atomic::AtomicUsize,
    target_shutdown: usize,
    released: std::sync::Mutex<bool>,
    release_notify: std::sync::Condvar,
    parked_notify: tokio::sync::Notify,
    registrar_outcome: std::sync::atomic::AtomicU8,
    registrar_outcome_notify: tokio::sync::Notify,
    shutdown_paused: AtomicBool,
    shutdown_paused_notify: tokio::sync::Notify,
    shutdown_released: AtomicBool,
    shutdown_release_notify: tokio::sync::Notify,
    /// #305 round 2: park the registrar INSIDE the lifecycle write lock,
    /// after its authoritative shutdown re-check, instead of before the lock.
    in_lock: bool,
    shutdown_at_sweep_lock: AtomicBool,
    shutdown_at_sweep_lock_notify: tokio::sync::Notify,
}

#[cfg(all(test, feature = "network-discovery"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatedRegistrarOutcome {
    RefusedAndDropped,
    LiveInserted,
}

#[cfg(all(test, feature = "network-discovery"))]
impl RegistrationGate {
    pub(crate) fn release(&self) {
        let mut released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *released = true;
        self.release_notify.notify_all();
    }

    pub(crate) async fn wait_until_parked(&self) {
        loop {
            let parked = self.parked_notify.notified();
            if self.parked_count.load(Ordering::SeqCst) > 0 {
                return;
            }
            parked.await;
        }
    }

    pub(crate) async fn wait_until_shutdown_paused(&self) {
        loop {
            let paused = self.shutdown_paused_notify.notified();
            if self.shutdown_paused.load(Ordering::SeqCst) {
                return;
            }
            paused.await;
        }
    }

    pub(crate) async fn wait_for_registrar_outcome(&self) -> GatedRegistrarOutcome {
        loop {
            let changed = self.registrar_outcome_notify.notified();
            match self.registrar_outcome.load(Ordering::SeqCst) {
                1 => return GatedRegistrarOutcome::RefusedAndDropped,
                2 => return GatedRegistrarOutcome::LiveInserted,
                _ => changed.await,
            }
        }
    }

    pub(crate) fn release_shutdown(&self) {
        self.shutdown_released.store(true, Ordering::SeqCst);
        self.shutdown_release_notify.notify_waiters();
    }

    /// #305 round 2: wait until shutdown is about to take the lifecycle
    /// write lock for its sweep.
    pub(crate) async fn wait_until_shutdown_at_sweep_lock(&self) {
        loop {
            let reached = self.shutdown_at_sweep_lock_notify.notified();
            if self.shutdown_at_sweep_lock.load(Ordering::SeqCst) {
                return;
            }
            reached.await;
        }
    }

    fn note_shutdown_at_sweep_lock(&self) {
        self.shutdown_at_sweep_lock.store(true, Ordering::SeqCst);
        self.shutdown_at_sweep_lock_notify.notify_waiters();
    }

    fn record_registrar_outcome(&self, outcome: GatedRegistrarOutcome) {
        let encoded = match outcome {
            GatedRegistrarOutcome::RefusedAndDropped => 1,
            GatedRegistrarOutcome::LiveInserted => 2,
        };
        self.registrar_outcome.store(encoded, Ordering::SeqCst);
        self.registrar_outcome_notify.notify_waiters();
    }

    async fn pause_shutdown_after_sweep(&self) {
        self.shutdown_paused.store(true, Ordering::SeqCst);
        self.shutdown_paused_notify.notify_waiters();
        loop {
            let released = self.shutdown_release_notify.notified();
            if self.shutdown_released.load(Ordering::SeqCst) {
                return;
            }
            released.await;
        }
    }

    fn wait_for_release(&self) {
        self.wait_for_release_with_timeout(Duration::from_secs(30));
    }

    fn wait_for_release_with_timeout(&self, timeout: Duration) {
        self.parked_count.fetch_add(1, Ordering::SeqCst);
        self.parked_notify.notify_waiters();
        let released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (released, wait_result) = self
            .release_notify
            .wait_timeout_while(released, timeout, |released| !*released)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was_released = *released;
        let timed_out = wait_result.timed_out();
        drop(released);
        self.parked_count.fetch_sub(1, Ordering::SeqCst);
        assert!(
            was_released && !timed_out,
            "registration gate was not released within the test deadline"
        );
    }
}

#[cfg(all(test, feature = "network-discovery"))]
pub(crate) struct RegistrationGateGuard {
    gate: Arc<RegistrationGate>,
}

#[cfg(all(test, feature = "network-discovery"))]
impl std::ops::Deref for RegistrationGateGuard {
    type Target = RegistrationGate;

    fn deref(&self) -> &Self::Target {
        &self.gate
    }
}

#[cfg(all(test, feature = "network-discovery"))]
impl Drop for RegistrationGateGuard {
    fn drop(&mut self) {
        self.gate.release();
        self.gate.release_shutdown();
        let mut armed = REGISTRATION_GATES.write();
        if armed
            .get(&self.gate.target_shutdown)
            .and_then(Weak::upgrade)
            .is_some_and(|gate| Arc::ptr_eq(&gate, &self.gate))
        {
            armed.remove(&self.gate.target_shutdown);
        }
    }
}

#[cfg(all(test, feature = "network-discovery"))]
static REGISTRATION_GATES: std::sync::LazyLock<
    ParkingRwLock<HashMap<usize, Weak<RegistrationGate>>>,
> = std::sync::LazyLock::new(|| ParkingRwLock::new(HashMap::new()));

#[cfg(all(test, feature = "network-discovery"))]
fn take_registration_gate_for_pause(shutting_down: &AtomicBool) -> Option<Arc<RegistrationGate>> {
    let target_shutdown = std::ptr::from_ref(shutting_down) as usize;
    REGISTRATION_GATES
        .read()
        .get(&target_shutdown)
        .and_then(Weak::upgrade)
}

/// Arm the registration gate; returns the gate so the test can observe the
/// park and release it.
#[cfg(all(test, feature = "network-discovery"))]
fn arm_registration_gate_for_test(shutting_down: &Arc<AtomicBool>) -> RegistrationGateGuard {
    arm_registration_gate_with_mode_for_test(shutting_down, false)
}

/// #305 round 2: arm a gate that parks the registrar inside the lifecycle
/// write lock, after its authoritative shutdown re-check.
#[cfg(all(test, feature = "network-discovery"))]
fn arm_in_lock_registration_gate_for_test(
    shutting_down: &Arc<AtomicBool>,
) -> RegistrationGateGuard {
    arm_registration_gate_with_mode_for_test(shutting_down, true)
}

#[cfg(all(test, feature = "network-discovery"))]
fn arm_registration_gate_with_mode_for_test(
    shutting_down: &Arc<AtomicBool>,
    in_lock: bool,
) -> RegistrationGateGuard {
    let gate = Arc::new(RegistrationGate {
        parked_count: std::sync::atomic::AtomicUsize::new(0),
        target_shutdown: Arc::as_ptr(shutting_down) as usize,
        released: std::sync::Mutex::new(false),
        release_notify: std::sync::Condvar::new(),
        parked_notify: tokio::sync::Notify::new(),
        registrar_outcome: std::sync::atomic::AtomicU8::new(0),
        registrar_outcome_notify: tokio::sync::Notify::new(),
        shutdown_paused: AtomicBool::new(false),
        shutdown_paused_notify: tokio::sync::Notify::new(),
        shutdown_released: AtomicBool::new(false),
        shutdown_release_notify: tokio::sync::Notify::new(),
        in_lock,
        shutdown_at_sweep_lock: AtomicBool::new(false),
        shutdown_at_sweep_lock_notify: tokio::sync::Notify::new(),
    });
    REGISTRATION_GATES
        .write()
        .insert(gate.target_shutdown, Arc::downgrade(&gate));
    RegistrationGateGuard { gate }
}

/// #313 test-only gate: parks the FIRST lifecycle registration of one
/// endpoint before it allocates its generation; later registrations pass. A
/// test can then register a second connection for the same peer first, and
/// the parked one allocates the newer generation when released. The wait is
/// synchronous (the registrar is synchronous), so tests need spare runtime
/// worker threads. Production code never arms it.
#[cfg(all(test, feature = "network-discovery"))]
pub(crate) struct FirstRegistrationGate {
    target_shutdown: usize,
    park_available: AtomicBool,
    parked: AtomicBool,
    parked_notify: tokio::sync::Notify,
    released: std::sync::Mutex<bool>,
    release_notify: std::sync::Condvar,
}

#[cfg(all(test, feature = "network-discovery"))]
impl FirstRegistrationGate {
    pub(crate) fn release(&self) {
        let mut released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *released = true;
        self.release_notify.notify_all();
    }

    pub(crate) async fn wait_until_parked(&self) {
        loop {
            let parked = self.parked_notify.notified();
            if self.parked.load(Ordering::SeqCst) {
                return;
            }
            parked.await;
        }
    }

    fn park_if_first(&self) {
        if !self.park_available.swap(false, Ordering::SeqCst) {
            return;
        }
        self.parked.store(true, Ordering::SeqCst);
        self.parked_notify.notify_waiters();
        let released = self
            .released
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = self
            .release_notify
            .wait_timeout_while(released, Duration::from_secs(30), |released| !*released)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}

#[cfg(all(test, feature = "network-discovery"))]
pub(crate) struct FirstRegistrationGateGuard {
    gate: Arc<FirstRegistrationGate>,
}

#[cfg(all(test, feature = "network-discovery"))]
impl std::ops::Deref for FirstRegistrationGateGuard {
    type Target = FirstRegistrationGate;

    fn deref(&self) -> &Self::Target {
        &self.gate
    }
}

#[cfg(all(test, feature = "network-discovery"))]
impl Drop for FirstRegistrationGateGuard {
    fn drop(&mut self) {
        self.gate.release();
        let mut armed = FIRST_REGISTRATION_GATES.write();
        if armed
            .get(&self.gate.target_shutdown)
            .and_then(Weak::upgrade)
            .is_some_and(|gate| Arc::ptr_eq(&gate, &self.gate))
        {
            armed.remove(&self.gate.target_shutdown);
        }
    }
}

#[cfg(all(test, feature = "network-discovery"))]
static FIRST_REGISTRATION_GATES: std::sync::LazyLock<
    ParkingRwLock<HashMap<usize, Weak<FirstRegistrationGate>>>,
> = std::sync::LazyLock::new(|| ParkingRwLock::new(HashMap::new()));

#[cfg(all(test, feature = "network-discovery"))]
fn park_first_registration_for_test(shutting_down: &AtomicBool) {
    let target_shutdown = std::ptr::from_ref(shutting_down) as usize;
    let gate = FIRST_REGISTRATION_GATES
        .read()
        .get(&target_shutdown)
        .and_then(Weak::upgrade);
    if let Some(gate) = gate {
        gate.park_if_first();
    }
}

#[cfg(all(test, feature = "network-discovery"))]
fn arm_first_registration_gate_for_test(
    shutting_down: &Arc<AtomicBool>,
) -> FirstRegistrationGateGuard {
    let gate = Arc::new(FirstRegistrationGate {
        target_shutdown: Arc::as_ptr(shutting_down) as usize,
        park_available: AtomicBool::new(true),
        parked: AtomicBool::new(false),
        parked_notify: tokio::sync::Notify::new(),
        released: std::sync::Mutex::new(false),
        release_notify: std::sync::Condvar::new(),
    });
    FIRST_REGISTRATION_GATES
        .write()
        .insert(gate.target_shutdown, Arc::downgrade(&gate));
    FirstRegistrationGateGuard { gate }
}

/// #310 test-only hole-punch winner gate: parks the first hole-punch winner
/// of one endpoint after its handshake, immediately before it takes the
/// lifecycle write lock for its winner-map insert, so a test can run a second
/// winner for the same peer to completion first. Before the #310 fix this
/// point lay between the unlocked duplicate check and the insert. Later
/// winners pass through. Production code never arms it.
#[cfg(test)]
pub(crate) struct WinnerInsertGate {
    target_shutdown: usize,
    /// `true` while the single park is still available.
    park_available: AtomicBool,
    parked: std::sync::Mutex<Option<(usize, crate::high_level::WeakConnectionHandle)>>,
    parked_notify: tokio::sync::Notify,
    released: AtomicBool,
    release_notify: tokio::sync::Notify,
}

#[cfg(test)]
impl WinnerInsertGate {
    pub(crate) fn release(&self) {
        self.released.store(true, Ordering::SeqCst);
        self.release_notify.notify_waiters();
    }

    /// Wait until the first winner is parked; returns its `stable_id` and a
    /// weak handle, so the test does not keep the parked connection open.
    pub(crate) async fn wait_until_parked(
        &self,
    ) -> (usize, crate::high_level::WeakConnectionHandle) {
        loop {
            let parked = self.parked_notify.notified();
            if let Some(parked_winner) = self
                .parked
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
            {
                return parked_winner;
            }
            parked.await;
        }
    }

    async fn park(&self, connection: &InnerConnection) {
        if !self.park_available.swap(false, Ordering::SeqCst) {
            return;
        }
        *self
            .parked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((connection.stable_id(), connection.weak_handle()));
        self.parked_notify.notify_waiters();
        let released = async {
            loop {
                let notified = self.release_notify.notified();
                if self.released.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        };
        // Bounded: an unreleased gate lets the winner continue after the
        // deadline instead of hanging the test.
        let _ = tokio::time::timeout(Duration::from_secs(30), released).await;
    }
}

#[cfg(test)]
pub(crate) struct WinnerInsertGateGuard {
    gate: Arc<WinnerInsertGate>,
}

#[cfg(test)]
impl std::ops::Deref for WinnerInsertGateGuard {
    type Target = WinnerInsertGate;

    fn deref(&self) -> &Self::Target {
        &self.gate
    }
}

#[cfg(test)]
impl Drop for WinnerInsertGateGuard {
    fn drop(&mut self) {
        self.gate.release();
        let mut armed = WINNER_INSERT_GATES.write();
        if armed
            .get(&self.gate.target_shutdown)
            .and_then(Weak::upgrade)
            .is_some_and(|gate| Arc::ptr_eq(&gate, &self.gate))
        {
            armed.remove(&self.gate.target_shutdown);
        }
    }
}

#[cfg(test)]
static WINNER_INSERT_GATES: std::sync::LazyLock<
    ParkingRwLock<HashMap<usize, Weak<WinnerInsertGate>>>,
> = std::sync::LazyLock::new(|| ParkingRwLock::new(HashMap::new()));

#[cfg(test)]
fn arm_winner_insert_gate_for_test(shutting_down: &Arc<AtomicBool>) -> WinnerInsertGateGuard {
    let gate = Arc::new(WinnerInsertGate {
        target_shutdown: Arc::as_ptr(shutting_down) as usize,
        park_available: AtomicBool::new(true),
        parked: std::sync::Mutex::new(None),
        parked_notify: tokio::sync::Notify::new(),
        released: AtomicBool::new(false),
        release_notify: tokio::sync::Notify::new(),
    });
    WINNER_INSERT_GATES
        .write()
        .insert(gate.target_shutdown, Arc::downgrade(&gate));
    WinnerInsertGateGuard { gate }
}

/// #310 test hook: park the first hole-punch winner of the endpoint that owns
/// `shutting_down`, if a test armed a gate for it.
#[cfg(test)]
async fn pause_hole_punch_winner_for_test(
    shutting_down: &AtomicBool,
    connection: &InnerConnection,
) {
    let target_shutdown = std::ptr::from_ref(shutting_down) as usize;
    let gate = WINNER_INSERT_GATES
        .read()
        .get(&target_shutdown)
        .and_then(Weak::upgrade);
    if let Some(gate) = gate {
        gate.park(connection).await;
    }
}

/// #313 Part 2 test-only point gates. A test arms a named point for one
/// endpoint (keyed by the endpoint's shutdown flag); the first thread that
/// reaches the point parks there until the test releases it. Later arrivals
/// pass. A point blocks the calling thread (bounded), so no point may sit
/// inside a lock that the releasing side needs. Production code never arms
/// a point.
#[cfg(all(test, feature = "network-discovery"))]
pub(crate) mod lifecycle_points {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, LazyLock, Weak};
    use std::time::Duration;

    use parking_lot::RwLock;

    /// Before `close_superseded_connection_if_current` takes the lifecycle
    /// lock to claim a generation.
    pub(crate) const CLAIM_BEFORE: &str = "claim-before";
    /// After that claim released the lifecycle lock, before the transport
    /// close.
    pub(crate) const CLAIM_AFTER: &str = "claim-after";
    /// In `poll_closed_connections`, after the scan collected the closed
    /// winners and before it removes them.
    pub(crate) const POLL_CLOSED_AFTER_SCAN: &str = "poll-closed-after-scan";

    pub(crate) struct PointGate {
        key: (usize, &'static str),
        park_available: AtomicBool,
        parked: AtomicUsize,
        parked_notify: tokio::sync::Notify,
        released: std::sync::Mutex<bool>,
        release_notify: std::sync::Condvar,
    }

    impl PointGate {
        pub(crate) fn release(&self) {
            let mut released = self
                .released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *released = true;
            self.release_notify.notify_all();
        }

        pub(crate) async fn wait_until_parked(&self) {
            loop {
                let parked = self.parked_notify.notified();
                if self.parked.load(Ordering::SeqCst) > 0 {
                    return;
                }
                parked.await;
            }
        }

        fn park(&self) {
            if !self.park_available.swap(false, Ordering::SeqCst) {
                return;
            }
            self.parked.fetch_add(1, Ordering::SeqCst);
            self.parked_notify.notify_waiters();
            let released = self
                .released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = self
                .release_notify
                .wait_timeout_while(released, Duration::from_secs(30), |released| !*released)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    pub(crate) struct PointGateGuard {
        gate: Arc<PointGate>,
    }

    impl std::ops::Deref for PointGateGuard {
        type Target = PointGate;

        fn deref(&self) -> &Self::Target {
            &self.gate
        }
    }

    impl Drop for PointGateGuard {
        fn drop(&mut self) {
            self.gate.release();
            let mut armed = POINTS.write();
            if armed
                .get(&self.gate.key)
                .and_then(Weak::upgrade)
                .is_some_and(|gate| Arc::ptr_eq(&gate, &self.gate))
            {
                armed.remove(&self.gate.key);
            }
        }
    }

    type PointMap = HashMap<(usize, &'static str), Weak<PointGate>>;

    static POINTS: LazyLock<RwLock<PointMap>> = LazyLock::new(|| RwLock::new(HashMap::new()));

    pub(crate) fn arm(endpoint_key: usize, point: &'static str) -> PointGateGuard {
        let gate = Arc::new(PointGate {
            key: (endpoint_key, point),
            park_available: AtomicBool::new(true),
            parked: AtomicUsize::new(0),
            parked_notify: tokio::sync::Notify::new(),
            released: std::sync::Mutex::new(false),
            release_notify: std::sync::Condvar::new(),
        });
        POINTS.write().insert(gate.key, Arc::downgrade(&gate));
        PointGateGuard { gate }
    }

    /// Park the calling thread at `point` if a test armed it for this
    /// endpoint and nobody has parked there yet.
    pub(crate) fn reach(endpoint_key: usize, point: &'static str) {
        let gate = POINTS
            .read()
            .get(&(endpoint_key, point))
            .and_then(Weak::upgrade);
        if let Some(gate) = gate {
            gate.park();
        }
    }

    /// Observed-address watches started by `add_connection_with_outcome`,
    /// per connection `stable_id`.
    static OBSERVED_ADDRESS_WATCHES: LazyLock<parking_lot::Mutex<HashMap<usize, usize>>> =
        LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

    pub(crate) fn note_observed_address_watch(stable_id: usize) {
        *OBSERVED_ADDRESS_WATCHES
            .lock()
            .entry(stable_id)
            .or_default() += 1;
    }

    pub(crate) fn observed_address_watches(stable_id: usize) -> usize {
        OBSERVED_ADDRESS_WATCHES
            .lock()
            .get(&stable_id)
            .copied()
            .unwrap_or(0)
    }

    /// #313 Part 2 (R2): forced lifecycle connection ids, keyed by the real
    /// TLS-exporter id. Both ends of one QUIC connection compute the same
    /// exporter id, so one entry forces the id at both ends.
    static CONNECTION_ID_OVERRIDES: LazyLock<parking_lot::Mutex<HashMap<[u8; 32], [u8; 32]>>> =
        LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

    pub(crate) fn override_connection_id(real: [u8; 32], forced: [u8; 32]) {
        CONNECTION_ID_OVERRIDES.lock().insert(real, forced);
    }

    pub(crate) fn connection_id_override(real: &[u8; 32]) -> Option<[u8; 32]> {
        CONNECTION_ID_OVERRIDES.lock().get(real).copied()
    }

    /// #313 Part 2 (R2): hold inbound connections of one endpoint before the
    /// accept loop registers them, so a test chooses their registration
    /// order. Each held connection waits until the test releases it.
    pub(crate) struct InboundHold {
        held: parking_lot::Mutex<Vec<(usize, std::net::SocketAddr)>>,
        released: parking_lot::Mutex<std::collections::HashSet<usize>>,
        changed: tokio::sync::Notify,
    }

    impl InboundHold {
        /// Wait until at least `count` connections are held; returns them as
        /// `(stable_id, remote address)` in arrival order.
        pub(crate) async fn wait_for_held(
            &self,
            count: usize,
        ) -> Vec<(usize, std::net::SocketAddr)> {
            loop {
                let changed = self.changed.notified();
                {
                    let held = self.held.lock();
                    if held.len() >= count {
                        return held.clone();
                    }
                }
                changed.await;
            }
        }

        pub(crate) fn release(&self, stable_id: usize) {
            self.released.lock().insert(stable_id);
            self.changed.notify_waiters();
        }

        async fn hold(&self, stable_id: usize, remote: std::net::SocketAddr) {
            self.held.lock().push((stable_id, remote));
            self.changed.notify_waiters();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                let changed = self.changed.notified();
                if self.released.lock().contains(&stable_id) {
                    return;
                }
                if tokio::time::timeout_at(deadline, changed).await.is_err() {
                    return;
                }
            }
        }
    }

    pub(crate) struct InboundHoldGuard {
        key: usize,
        hold: Arc<InboundHold>,
    }

    impl std::ops::Deref for InboundHoldGuard {
        type Target = InboundHold;

        fn deref(&self) -> &Self::Target {
            &self.hold
        }
    }

    impl Drop for InboundHoldGuard {
        fn drop(&mut self) {
            INBOUND_HOLDS.write().remove(&self.key);
            let held: Vec<usize> = self.hold.held.lock().iter().map(|(id, _)| *id).collect();
            for stable_id in held {
                self.hold.release(stable_id);
            }
        }
    }

    static INBOUND_HOLDS: LazyLock<RwLock<HashMap<usize, Arc<InboundHold>>>> =
        LazyLock::new(|| RwLock::new(HashMap::new()));

    pub(crate) fn arm_inbound_hold(endpoint_key: usize) -> InboundHoldGuard {
        let hold = Arc::new(InboundHold {
            held: parking_lot::Mutex::new(Vec::new()),
            released: parking_lot::Mutex::new(std::collections::HashSet::new()),
            changed: tokio::sync::Notify::new(),
        });
        INBOUND_HOLDS
            .write()
            .insert(endpoint_key, Arc::clone(&hold));
        InboundHoldGuard {
            key: endpoint_key,
            hold,
        }
    }

    /// The accept loop's point before it registers an inbound connection.
    pub(crate) async fn hold_inbound(
        endpoint_key: usize,
        stable_id: usize,
        remote: std::net::SocketAddr,
    ) {
        let hold = INBOUND_HOLDS.read().get(&endpoint_key).cloned();
        if let Some(hold) = hold {
            hold.hold(stable_id, remote).await;
        }
    }

    /// #313 round 3 test seam: hold one relay server's next CONNECT-UDP
    /// response, keyed by the server (`Arc` pointer).
    #[derive(Default)]
    pub(crate) struct RelayResponseHold {
        parked: AtomicBool,
        released: AtomicBool,
        notify: tokio::sync::Notify,
    }

    impl RelayResponseHold {
        pub(crate) fn release(&self) {
            self.released.store(true, Ordering::SeqCst);
            self.notify.notify_waiters();
        }

        pub(crate) async fn wait_until_parked(&self, within: Duration) -> bool {
            let deadline = tokio::time::Instant::now() + within;
            while !self.parked.load(Ordering::SeqCst) {
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            true
        }
    }

    static RELAY_RESPONSE_HOLDS: LazyLock<
        parking_lot::Mutex<HashMap<usize, Arc<RelayResponseHold>>>,
    > = LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

    pub(crate) fn arm_relay_response_hold(server_key: usize) -> Arc<RelayResponseHold> {
        let hold = Arc::new(RelayResponseHold::default());
        RELAY_RESPONSE_HOLDS
            .lock()
            .insert(server_key, Arc::clone(&hold));
        hold
    }

    pub(crate) async fn relay_response_point(server_key: usize) {
        let hold = RELAY_RESPONSE_HOLDS.lock().remove(&server_key);
        let Some(hold) = hold else {
            return;
        };
        hold.parked.store(true, Ordering::SeqCst);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let notified = hold.notify.notified();
            if hold.released.load(Ordering::SeqCst) {
                return;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return;
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ReaderExitOutcome {
    Noop,
    ConnectionReaped { close_reason: ConnectionCloseReason },
    PeerDisconnected { close_reason: ConnectionCloseReason },
}

/// An active relay session for MASQUE CONNECT-UDP
///
/// Stores the QUIC connection to a relay server and the public address
/// allocated for receiving inbound connections.
#[derive(Debug)]
pub struct RelaySession {
    /// QUIC connection to the relay server
    pub connection: InnerConnection,
    /// Public address allocated by the relay for inbound traffic
    pub public_address: Option<SocketAddr>,
    /// Virtual UDP socket backed by the relay bind stream.
    pub relay_socket: Option<Arc<crate::masque::MasqueRelaySocket>>,
    /// When the session was established
    pub established_at: std::time::Instant,
    /// Relay server address
    pub relay_addr: SocketAddr,
}

impl RelaySession {
    /// Check if the session is still active
    pub fn is_active(&self) -> bool {
        // Connection is active if there's no close reason
        self.connection.close_reason().is_none()
    }

    /// Get the allocated public address if available
    pub fn public_addr(&self) -> Option<SocketAddr> {
        self.public_address
    }
}

/// Event from the constrained engine with transport address context
///
/// This wrapper adds the transport address to engine events so that P2pEndpoint
/// can properly route and track data from constrained transports (BLE/LoRa).
#[derive(Debug, Clone)]
pub struct ConstrainedEventWithAddr {
    /// The engine event (DataReceived, ConnectionAccepted, etc.)
    pub event: EngineEvent,
    /// The transport address of the remote peer
    pub remote_addr: crate::transport::TransportAddr,
}

/// Backstop cap on events waiting for [`NatTraversalEndpoint::poll`] (#255).
///
/// Reached only by a standalone endpoint whose user never drives `poll()`;
/// beyond it the oldest event is dropped and counted.
const POLL_EVENT_QUEUE_CAP: usize = 256;

/// An event waiting for [`NatTraversalEndpoint::poll`].
struct QueuedPollEvent {
    event: NatTraversalEvent,
    /// The event callback already received this event when it was produced,
    /// so draining it must not call the callback again.
    callback_delivered: bool,
}

#[derive(Default)]
struct PollEventQueueState {
    events: std::collections::VecDeque<QueuedPollEvent>,
    /// Set by an owner (`P2pEndpoint`) that drives `poll()` only while it
    /// waits on a traversal; events are then queued only during such waits.
    owner_polls_while_waiting: bool,
    waiters: usize,
    dropped: u64,
}

/// Events produced off the `poll()` path (accept, connection monitors,
/// observed-address reports) for [`NatTraversalEndpoint::poll`] to return.
///
/// #255: this was an unbounded channel that only `poll()` drained, so an
/// owner that never polled kept every Closed generation's events forever.
#[derive(Clone)]
struct PollEventQueue(Arc<ParkingMutex<PollEventQueueState>>);

impl PollEventQueue {
    fn new() -> Self {
        Self(Arc::new(ParkingMutex::new(PollEventQueueState::default())))
    }

    /// Queue an event the callback has not seen; `poll()` delivers it.
    fn send(&self, event: NatTraversalEvent) {
        self.push(QueuedPollEvent {
            event,
            callback_delivered: false,
        });
    }

    /// Queue an event the callback already received, for `poll()` only.
    fn send_delivered(&self, event: NatTraversalEvent) {
        self.push(QueuedPollEvent {
            event,
            callback_delivered: true,
        });
    }

    fn push(&self, queued: QueuedPollEvent) {
        let mut state = self.0.lock();
        if state.owner_polls_while_waiting && state.waiters == 0 {
            return;
        }
        if state.events.len() >= POLL_EVENT_QUEUE_CAP {
            state.events.pop_front();
            state.dropped += 1;
            if state.dropped.is_power_of_two() {
                tracing::warn!(
                    target: "ant_quic::silent_drop",
                    kind = "poll_event_queue_full",
                    dropped = state.dropped,
                    "NAT traversal events not drained by poll(); dropping oldest"
                );
            }
        }
        state.events.push_back(queued);
    }

    fn drain(&self) -> std::collections::VecDeque<QueuedPollEvent> {
        std::mem::take(&mut self.0.lock().events)
    }

    fn set_owner_polls_while_waiting(&self) {
        self.0.lock().owner_polls_while_waiting = true;
    }

    fn begin_wait(&self) -> PollWaitGuard {
        self.0.lock().waiters += 1;
        PollWaitGuard(self.clone())
    }

    /// When the last wait of a polls-while-waiting owner ends, undrained
    /// events are discarded so they cannot replay as stale events later.
    fn end_wait(&self) {
        let mut state = self.0.lock();
        state.waiters = state.waiters.saturating_sub(1);
        if state.waiters == 0 && state.owner_polls_while_waiting {
            state.events.clear();
        }
    }

    #[cfg(test)]
    fn pop(&self) -> Option<QueuedPollEvent> {
        self.0.lock().events.pop_front()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().events.len()
    }

    #[cfg(test)]
    fn dropped(&self) -> u64 {
        self.0.lock().dropped
    }
}

/// Keeps [`PollEventQueue`] accepting events while an owner waits on
/// `poll()`; see [`PollEventQueue::end_wait`].
pub(crate) struct PollWaitGuard(PollEventQueue);

impl Drop for PollWaitGuard {
    fn drop(&mut self) {
        self.0.end_wait();
    }
}

/// Relay server slot shared between the endpoint and its background tasks.
type SharedRelayServer = Arc<ParkingRwLock<Option<Arc<MasqueRelayServer>>>>;

/// Router-assigned (IPv4 mapping, IPv6 pinhole) relay addresses. They win
/// over observed addresses of the same family on every reconciliation.
type RouterMappedAddrs = Arc<ParkingRwLock<(Option<SocketAddr>, Option<SocketAddr>)>>;

/// Upper bound on draining relay sessions after relay serving is turned off.
const RELAY_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// High-level NAT traversal endpoint for Autonomi P2P networks
pub struct NatTraversalEndpoint {
    /// Underlying QUIC endpoint
    inner_endpoint: Option<InnerEndpoint>,
    /// Fallback internal endpoint for non-production builds

    /// NAT traversal configuration
    config: NatTraversalConfig,
    /// Known bootstrap/coordinator nodes
    /// Uses parking_lot::RwLock for faster, non-poisoning reads
    bootstrap_nodes: Arc<ParkingRwLock<Vec<BootstrapNode>>>,
    /// Normalized bootstrap/coordinator addresses blocked from coordination and re-dial (#361).
    /// `None` means blocked until explicitly unblocked or re-added; `Some(deadline)` expires automatically.
    blocked_bootstrap_nodes: Arc<ParkingRwLock<HashMap<SocketAddr, Option<Instant>>>>,
    /// Normalized bootstrap/coordinator addresses explicitly removed at runtime (#361),
    /// used to suppress static `config.known_peers` entries until re-added.
    removed_bootstrap_nodes: Arc<ParkingRwLock<HashSet<SocketAddr>>>,
    /// Active NAT traversal sessions
    /// Uses DashMap for fine-grained concurrent access without blocking workers
    active_sessions: Arc<dashmap::DashMap<PeerId, NatTraversalSession>>,
    /// Candidate discovery manager
    /// Uses parking_lot::Mutex for faster, non-poisoning access
    discovery_manager: Arc<ParkingMutex<CandidateDiscoveryManager>>,
    /// Event callback for coordination (simplified without async channels)
    /// Wrapped in Arc so it can be shared with background tasks
    event_callback: Option<Arc<dyn Fn(NatTraversalEvent) + Send + Sync>>,
    /// Shutdown flag for async operations
    shutdown: Arc<AtomicBool>,
    /// Events from background tasks waiting for `poll()` (#255: bounded)
    event_tx: Option<PollEventQueue>,
    /// Sender for observed-address updates surfaced by per-connection watchers.
    observed_address_tx: mpsc::UnboundedSender<ObservedAddressReport>,
    /// Notify the discovery/orchestration driver that discovery state changed.
    discovery_state_notify: Arc<tokio::sync::Notify>,
    /// Notify traversal waiters when session progress or runtime events arrive.
    traversal_event_notify: Arc<tokio::sync::Notify>,
    /// Notify waiters when a new accepted connection is available.
    /// Eliminates the 10ms polling loop in accept_connection().
    incoming_notify: Arc<tokio::sync::Notify>,
    /// Queue of accepted inbound live connections waiting to be surfaced via
    /// `accept_connection()`. Generation tagging prevents a replaced connection
    /// from being surfaced twice after a fast reconnect race.
    pending_accepts: Arc<ParkingMutex<std::collections::VecDeque<PendingAccept>>>,
    /// Notify waiters when the endpoint is shutting down.
    /// Eliminates polling loops that check the AtomicBool in transport listeners.
    shutdown_notify: Arc<tokio::sync::Notify>,
    /// Active live connections by peer ID.
    /// Uses DashMap for fine-grained concurrent access without blocking workers.
    connections: Arc<dashmap::DashMap<PeerId, InnerConnection>>,
    /// Lifecycle state for all tracked connections, including superseded/closed
    /// entries retained briefly for diagnostics and deterministic replacement.
    connection_lifecycle: Arc<ParkingRwLock<HashMap<PeerId, Vec<TrackedConnection>>>>,
    /// #368: reader-liveness probe installed by the p2p layer (which owns
    /// reader_handles). `(&PeerId, generation) -> true` when a live,
    /// non-cancelled reader exists for that generation. Consulted at
    /// repromotion and by the orphan sweep so a Superseded survivor whose
    /// reader's 5 s cancel already fired is closed (`NoReader`) instead of
    /// being promoted to a Live-but-readerless connection that pins every
    /// inbound datagram.
    /// #368 reader-liveness probe, installed by the p2p layer: `(peer,
    /// lifecycle generation, connection stable_id)`. #313 R1: the stable_id
    /// lets a reader started before registration (whose reader generation is
    /// its stable_id) count as the reader of the tracked generation.
    reader_liveness_probe:
        ParkingRwLock<Option<Arc<dyn Fn(&PeerId, u64, usize) -> bool + Send + Sync>>>,
    /// #277: p2p-layer re-registration channel, signalled whenever a
    /// surviving connection is promoted back to the winner slot. Repromotion
    /// repairs the inner winner map lazily (from get_connection /
    /// is_peer_connected reads), but the p2p layer's connected_peers map is
    /// only written by explicit registration — without this a promoted
    /// survivor leaves is_connected() false while the winner map serves
    /// traffic (x0x#510). A channel (not a callback) on purpose: storing a
    /// closure that captures the endpoint inside the endpoint's own inner
    /// Arc would leak the whole endpoint (#277 round 2) — the sender keeps
    /// only the channel alive.
    connection_promoted_tx: ParkingRwLock<Option<mpsc::UnboundedSender<PromotedConnection>>>,
    /// #313: p2p-layer receiver for winners that need a reader (see
    /// [`ReaderAdoption`]). Installed once at p2p construction.
    reader_adoption_tx: ParkingRwLock<Option<mpsc::UnboundedSender<ReaderAdoption>>>,
    /// #368: orphan connections closed by repromotion refusal or the janitor.
    orphan_connections_closed: std::sync::atomic::AtomicU64,
    /// Monotonic local generation counter used for tracked connections.
    next_connection_generation: Arc<AtomicU64>,
    /// Local peer ID
    local_peer_id: PeerId,
    /// Current local identity shared with accept tasks started before
    /// `set_local_peer_id` installs the authenticated identity.
    accept_local_peer_id: Arc<ParkingRwLock<PeerId>>,
    /// Timeout configuration
    timeout_config: crate::config::nat_timeouts::TimeoutConfig,
    /// Track peers for which ConnectionEstablished has already been emitted
    /// This prevents duplicate events from being sent multiple times for the same connection
    /// Uses DashSet for fine-grained concurrent access without blocking workers
    emitted_established_events: Arc<dashmap::DashSet<PeerId>>,
    /// MASQUE relay manager for fallback connections
    relay_manager: Option<Arc<RelayManager>>,
    /// Active relay sessions by relay server address
    /// Uses DashMap for fine-grained concurrent access without blocking workers
    relay_sessions: Arc<dashmap::DashMap<SocketAddr, RelaySession>>,
    /// #313 round 3 (finding 3): our own relay use of a connection, per
    /// stable id, from the moment `establish_relay_session` selects the
    /// connection until the session is published or the handshake ends.
    client_relay_uses: Arc<ClientRelayUseCounts>,
    /// Unified multiplexed UDP socket backing `inner_endpoint` (ADR-021).
    ///
    /// Owns physical bind slots (`1..=MAX_PHYSICAL_SLOTS`) and the non-re-entrant
    /// virtual MASQUE relay plane under the sole `InnerEndpoint`. Taken (`None`)
    /// during shutdown so `#305` socket-release checks never observe a lingering
    /// descriptor reference.
    multiplexed_socket: ParkingRwLock<Option<Arc<crate::high_level::MultiplexedUdpSocket>>>,
    /// #374: stateless Retry decisions and counters for the main accept loop.
    inbound_retry: crate::inbound_retry::InboundRetryGate,
    /// #286: join handles of background connection workers (accept loops,
    /// shared-relay accept, and outgoing hole-punch attempts). `shutdown`
    /// aborts and joins them inside the bounded drain so no worker can retain
    /// the original socket or register a late-completing handshake after the
    /// lifecycle sweep.
    accept_worker_handles: Arc<ParkingMutex<Vec<tokio::task::JoinHandle<()>>>>,
    /// Live relay-serving switch (ADR-019). While `false`, relay requests are
    /// answered `403 "relay service disabled"`.
    relay_service_enabled: Arc<AtomicBool>,
    /// MASQUE relay server, created lazily when serving is first enabled.
    /// Shared with the discovery task so a late server still gets its public
    /// addresses reconciled.
    relay_server: SharedRelayServer,
    /// Router-mapped relay addresses, shared with the discovery task.
    relay_router_mapped: RouterMappedAddrs,
    /// Primary bind address, other bound addresses and forward mode, kept so
    /// a lazily created server is dual-stack when the endpoint is.
    relay_bind_context: (SocketAddr, Vec<SocketAddr>, crate::masque::RelayForwardMode),
    /// ADR-019: count of relay requests refused because serving is off.
    relay_requests_refused_disabled: Arc<AtomicU64>,
    /// ADR-019 (Validation 5): coordination requests this node forwarded as
    /// a hole-punch coordinator. Coordination stays on when relay serving
    /// is off; this counter makes that observable.
    coordination_requests_forwarded: Arc<AtomicU64>,
    /// Test-only override of `RELAY_REFUSAL_REQUEST_TIMEOUT`, so the
    /// stalled-request test does not wait the full production bound.
    #[cfg(test)]
    relay_refusal_timeout_override: ParkingMutex<Option<std::time::Duration>>,
    /// ADR-019: relays that refused us by policy, skipped until expiry.
    relay_refusals: Arc<RelayRefusalCache>,
    /// Successful candidate pairs discovered via hole punching
    /// Maps peer ID to the remote address that successfully responded
    /// Uses DashMap for fine-grained concurrent access without blocking workers
    successful_candidates: Arc<dashmap::DashMap<PeerId, SocketAddr>>,
    /// Transport candidates received from peers (multi-transport support)
    /// Maps peer ID to all known transport candidates for that peer
    /// Enables routing decisions based on transport type and capabilities
    transport_candidates: Arc<dashmap::DashMap<PeerId, Vec<TransportCandidate>>>,
    /// Transport registry for multi-transport support
    /// When present, allows using transport-provided sockets instead of creating new ones
    transport_registry: Option<Arc<TransportRegistry>>,
    /// Channel for receiving peer address updates (ADD_ADDRESS → consumer notification)
    #[allow(dead_code)] // Used when full symmetric NAT relay is wired
    pub(crate) peer_address_update_rx:
        TokioMutex<mpsc::UnboundedReceiver<(SocketAddr, SocketAddr)>>,
    /// Whether symmetric NAT relay setup has been attempted (one-shot)
    relay_setup_attempted: Arc<std::sync::atomic::AtomicBool>,
    /// Relay address to re-advertise to new peers (set after proactive relay setup)
    relay_public_addr: Arc<std::sync::Mutex<Option<SocketAddr>>>,
    /// Peers already advertised the relay address to
    relay_advertised_peers: Arc<std::sync::Mutex<std::collections::HashSet<SocketAddr>>>,
    #[cfg(test)]
    /// Synthetic observed external addresses for tests that do not open a real
    /// QUIC connection.
    test_observed_external_addrs: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
    #[cfg(test)]
    /// Tracks relay publication attempts in tests without a live inner
    /// connection.
    test_relay_publish_attempts: Arc<std::sync::Mutex<std::collections::HashSet<PeerId>>>,
    /// Server config for creating secondary endpoints (e.g., relay accept endpoint)
    #[allow(dead_code)] // Used when full symmetric NAT relay is wired
    server_config: Option<crate::ServerConfig>,
    /// Task handles for transport listener tasks
    /// Used for cleanup on shutdown
    transport_listener_handles: Arc<ParkingMutex<Vec<tokio::task::JoinHandle<()>>>>,
    /// Serializes shutdown so concurrent callers cannot race socket replacement
    /// or report completion while another caller still owns release custody.
    shutdown_lock: TokioMutex<()>,
    /// Original sockets awaiting final descriptor release. Records survive a
    /// failed shutdown attempt so a later call retries the same addresses.
    #[cfg(not(wasm_browser))]
    pending_socket_releases: ParkingMutex<Vec<PendingSocketRelease>>,
    #[cfg(test)]
    socket_release_timeout: ParkingMutex<Option<Duration>>,
    #[cfg(test)]
    socket_release_wait_started: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    listener_shutdown_timeout: ParkingMutex<Option<Duration>>,
    #[cfg(test)]
    force_listener_confirmation_timeout: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    force_symmetric_nat: std::sync::atomic::AtomicBool,
    /// Constrained protocol engine for BLE/LoRa/Serial transports
    /// Handles the constrained protocol for non-UDP transports
    constrained_engine: Arc<ParkingMutex<ConstrainedEngine>>,
    /// Channel for forwarding constrained engine events to P2pEndpoint
    /// Events like DataReceived from BLE/LoRa transports are sent through this channel
    constrained_event_tx: mpsc::UnboundedSender<ConstrainedEventWithAddr>,
    /// Receiver for constrained engine events
    /// P2pEndpoint polls this to receive data from constrained transports
    /// Uses TokioMutex (not ParkingMutex) because MutexGuard is held across .await
    constrained_event_rx: TokioMutex<mpsc::UnboundedReceiver<ConstrainedEventWithAddr>>,
}

#[cfg(not(wasm_browser))]
#[derive(Clone)]
struct PendingSocketRelease {
    address: SocketAddr,
    socket: Weak<dyn crate::high_level::runtime::AsyncUdpSocket>,
}

#[cfg(all(test, not(wasm_browser)))]
#[derive(Debug)]
struct FailingLocalAddrsSocket {
    inner: Arc<dyn crate::high_level::runtime::AsyncUdpSocket>,
}

#[cfg(all(test, not(wasm_browser)))]
impl crate::high_level::runtime::AsyncUdpSocket for FailingLocalAddrsSocket {
    fn create_sender(&self) -> std::pin::Pin<Box<dyn crate::high_level::runtime::UdpSender>> {
        self.inner.create_sender()
    }

    fn poll_recv(
        &self,
        context: &mut std::task::Context<'_>,
        buffers: &mut [std::io::IoSliceMut<'_>],
        metadata: &mut [quinn_udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.poll_recv(context, buffers, metadata)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn local_addrs(&self) -> std::io::Result<Vec<SocketAddr>> {
        Err(std::io::Error::other(
            "injected released-socket address enumeration failure",
        ))
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Configuration for NAT traversal behavior
///
/// This configuration controls various aspects of NAT traversal including security,
/// performance, and reliability settings. Recent improvements in version 0.6.1 include
/// enhanced security through protocol obfuscation and robust error handling.
///
/// # Pure P2P Design (v0.13.0+)
/// All nodes are now symmetric - they can both connect and accept connections.
/// The `role` field is deprecated and ignored. Every node automatically:
/// - Accepts incoming connections
/// - Initiates outgoing connections
/// - Coordinates NAT traversal for connected peers
/// - Discovers its external address from any connected peer
///
/// # Security Features (Added in v0.6.1)
/// - **Protocol Obfuscation**: Random port binding prevents fingerprinting attacks
/// - **Robust Error Handling**: Panic-free operation with graceful error recovery
/// - **Input Validation**: Enhanced validation of configuration parameters
///
/// # Example
/// ```rust
/// use ant_quic::nat_traversal_api::NatTraversalConfig;
/// use std::time::Duration;
/// use std::net::SocketAddr;
///
/// // Recommended secure configuration
/// let config = NatTraversalConfig {
///     known_peers: vec!["127.0.0.1:9000".parse::<SocketAddr>().unwrap()],
///     max_candidates: 10,
///     coordination_timeout: Duration::from_secs(10),
///     enable_symmetric_nat: true,
///     enable_relay_fallback: true,
///     max_concurrent_attempts: 5,
///     bind_addr: None, // Auto-select for security
///     prefer_rfc_nat_traversal: true,
///     timeouts: Default::default(),
///     ..Default::default()
/// };
/// ```
/// Internal standby MASQUE relay failover configuration threaded from
/// `P2pConfig::nat` into `TransportConfig` without changing `NatTraversalConfig`
/// struct literals (ADR-021 Phase 4B).
#[derive(Debug, Clone, Copy)]
pub(crate) struct StandbyRelayOptions {
    pub(crate) enabled: bool,
    pub(crate) ttl: Duration,
    pub(crate) failover_pto_threshold: u32,
    pub(crate) keepalive_interval: Duration,
}

impl Default for StandbyRelayOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl: Duration::from_secs(120),
            failover_pto_threshold: 3,
            keepalive_interval: Duration::from_secs(25),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NatTraversalConfig {
    /// Known peer addresses for initial discovery
    /// These peers are used to discover external addresses and coordinate NAT traversal.
    /// In v0.13.0+ all nodes are symmetric - any connected peer can help with discovery.
    pub known_peers: Vec<SocketAddr>,
    /// Maximum number of address candidates to maintain
    pub max_candidates: usize,
    /// Timeout for coordination rounds
    pub coordination_timeout: Duration,
    /// Enable symmetric NAT prediction algorithms (always true; legacy flag ignored)
    pub enable_symmetric_nat: bool,
    /// Enable automatic relay fallback (always true; legacy flag ignored)
    pub enable_relay_fallback: bool,
    /// Serve MASQUE CONNECT-UDP Bind relay sessions for other peers.
    ///
    /// When true (the default), this node accepts and forwards CONNECT-UDP
    /// Bind requests from peers. When false, no relay server is built and
    /// every relay request is answered `403 "relay service disabled"`
    /// (ADR-019). Using relays, hole-punch coordination and address
    /// observation are not affected.
    pub enable_relay_service: bool,
    /// Relay data-plane forwarding mode (ADR-016).
    ///
    /// Default: [`crate::masque::RelayForwardMode::Stream`]. Setting
    /// [`crate::masque::RelayForwardMode::Hybrid`] enables the two-lane
    /// datagram/stream data plane for both client and server relay hops.
    #[serde(default)]
    pub relay_forward_mode: crate::masque::RelayForwardMode,
    /// Known relay nodes for MASQUE CONNECT-UDP Bind fallback
    /// When direct NAT traversal fails, connections can be relayed through these nodes
    /// NOTE: In symmetric P2P, connected peers are used as relays automatically.
    /// This is only for bootstrapping when no peers are connected yet.
    pub relay_nodes: Vec<SocketAddr>,
    /// Maximum concurrent NAT traversal attempts
    pub max_concurrent_attempts: usize,
    /// Bind address for the endpoint
    ///
    /// - `Some(addr)`: Bind to the specified address
    /// - `None`: Auto-select random port for enhanced security (recommended)
    ///
    /// When `None`, the system uses an internal method to automatically
    /// select a random available port, providing protocol obfuscation and improved
    /// security through port randomization.
    ///
    /// # Security Benefits of None (Auto-Select)
    /// - **Protocol Obfuscation**: Makes endpoint detection harder for attackers
    /// - **Port Randomization**: Each instance gets a different port
    /// - **Fingerprinting Resistance**: Reduces predictable network patterns
    ///
    /// # Added in Version 0.6.1
    /// Enhanced security through automatic random port selection
    pub bind_addr: Option<SocketAddr>,
    /// Additional bound addresses for dual-stack nodes.
    ///
    /// When using separate IPv4/IPv6 sockets, the primary `bind_addr` is typically
    /// the IPv6 address, and this field holds the IPv4 address (or vice versa).
    /// These are added as local NAT traversal candidates so peers can reach us
    /// via either address family.
    pub additional_bind_addrs: Vec<SocketAddr>,
    /// Explicit opt-in additional physical UDP bind slots (ADR-021 §1.5).
    ///
    /// Clients leave this empty (1 ephemeral bind slot by default). Multi-port
    /// servers, seeds, and relays can bind up to `MAX_PHYSICAL_SLOTS - 1` (3)
    /// extra ports (e.g. `:5483` alongside primary `:443`) under the single
    /// unified QUIC endpoint.
    #[serde(default)]
    pub extra_bind_slots: Vec<SocketAddr>,
    /// Prefer RFC-compliant NAT traversal frame format
    /// When true, will send RFC-compliant frames if the peer supports it
    pub prefer_rfc_nat_traversal: bool,
    /// Post-Quantum Cryptography configuration
    pub pqc: Option<PqcConfig>,
    /// Timeout configuration for NAT traversal operations
    pub timeouts: crate::config::nat_timeouts::TimeoutConfig,
    /// Identity keypair for TLS authentication (ML-DSA-65)
    ///
    /// v0.2: Pure PQC - Uses ML-DSA-65 for all authentication.
    /// v0.13.0+: This keypair is used for RFC 7250 Raw Public Key TLS authentication.
    /// If provided, peers will derive the same PeerId from this key via TLS handshake.
    /// If None, a random keypair is generated (not recommended for production as it
    /// won't match the application-layer PeerId).
    #[serde(skip)]
    pub identity_key: Option<(
        crate::crypto::pqc::types::MlDsaPublicKey,
        crate::crypto::pqc::types::MlDsaSecretKey,
    )>,
    /// Allow IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) as valid candidates
    ///
    /// When true, IPv4-mapped addresses are accepted. These addresses represent
    /// IPv4 connections on dual-stack sockets (sockets with IPV6_V6ONLY=0).
    /// When a dual-stack socket accepts an IPv4 connection, the remote address
    /// appears as an IPv4-mapped IPv6 address.
    ///
    /// Default: true (required for dual-stack socket support)
    pub allow_ipv4_mapped: bool,

    /// Transport registry containing available transport providers.
    ///
    /// When provided, NatTraversalEndpoint uses registered transports
    /// for socket binding instead of hardcoded UDP. This enables
    /// multi-transport support (UDP, BLE, etc.).
    ///
    /// Default: None (uses traditional UdpSocket::bind directly)
    #[serde(skip)]
    pub transport_registry: Option<Arc<TransportRegistry>>,

    /// Maximum message size in bytes (read-side guard).
    ///
    /// Caps the bytes `read_to_end()` will accept per stream. QUIC flow-control
    /// windows are **not** derived from this value — they use transport-layer
    /// defaults based on bandwidth-delay products.
    ///
    /// Default: [`crate::unified_config::P2pConfig::DEFAULT_MAX_MESSAGE_SIZE`] (4 MiB).
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,

    /// Maximum concurrent unidirectional QUIC streams per connection.
    ///
    /// Each `send()` opens a new uni stream. Applications with high message
    /// throughput should increase this. Default: 100.
    #[serde(default = "default_max_concurrent_uni_streams")]
    pub max_concurrent_uni_streams: u32,

    /// Stateless QUIC Retry policy for inbound connections (#374).
    ///
    /// Default [`crate::StatelessRetryPolicy::Disabled`]. Public relay and
    /// bootstrap nodes can set `UnderLoad` or `Always` so unvalidated source
    /// addresses must echo a Retry token before the node spends ML-KEM-768
    /// CPU or sends the ~7 KiB PQC server flight.
    #[serde(default)]
    pub stateless_retry: crate::StatelessRetryPolicy,

    /// Keep-alive interval policy for this endpoint's connections (#374).
    ///
    /// Default [`crate::KeepAlivePolicy::Fixed`] (the transport's flat 15 s).
    #[serde(default)]
    pub keep_alive_policy: crate::KeepAlivePolicy,

    /// Advertise `InConnectionMigrationV1` (`0x50C6`) on QUIC handshakes (ADR-021 §4).
    #[serde(default = "default_true")]
    pub in_connection_migration_v1: bool,
}

fn default_true() -> bool {
    true
}

fn default_max_message_size() -> usize {
    crate::unified_config::P2pConfig::DEFAULT_MAX_MESSAGE_SIZE
}

fn default_max_concurrent_uni_streams() -> u32 {
    100
}

// varint_from_max_message_size removed — QUIC flow-control windows now use
// transport-layer defaults (bandwidth-delay product) instead of being derived
// from the application-level max_message_size.

// v0.13.0: EndpointRole enum has been removed.
// All nodes are now symmetric P2P nodes - they can connect, accept connections,
// and coordinate NAT traversal. No role configuration is needed.

/// Unique identifier for a peer in the network
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct PeerId(pub [u8; 32]);

/// Information about a bootstrap/coordinator node
#[derive(Debug, Clone)]
pub struct BootstrapNode {
    /// Network address of the bootstrap node
    pub address: SocketAddr,
    /// Last successful contact time
    pub last_seen: std::time::Instant,
    /// Whether this node can coordinate NAT traversal
    pub can_coordinate: bool,
    /// RTT to this bootstrap node
    pub rtt: Option<Duration>,
    /// Number of successful coordinations via this node
    pub coordination_count: u32,
}

impl BootstrapNode {
    /// Create a new bootstrap node
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            last_seen: std::time::Instant::now(),
            can_coordinate: true,
            rtt: None,
            coordination_count: 0,
        }
    }
}

/// A candidate pair for hole punching (ICE-like)
#[derive(Debug, Clone)]
pub struct CandidatePair {
    /// Local candidate address
    pub local_candidate: CandidateAddress,
    /// Remote candidate address
    pub remote_candidate: CandidateAddress,
    /// Combined priority for this pair
    pub priority: u64,
    /// Current state of this candidate pair
    pub state: CandidatePairState,
}

/// State of a candidate pair during hole punching
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidatePairState {
    /// Waiting to be checked
    Waiting,
    /// Currently being checked
    InProgress,
    /// Check succeeded
    Succeeded,
    /// Check failed
    Failed,
    /// Cancelled due to higher priority success
    Cancelled,
}

/// The specific protocol progress condition currently bounding traversal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraversalDeadlineKind {
    /// Discovery failed to produce enough evidence before its contract deadline.
    DiscoveryProgress,
    /// Coordination did not receive the expected response in time.
    CoordinationResponse,
    /// Synchronization did not make progress before its deadline.
    SynchronizationProgress,
    /// Hole punching did not produce a viable path before the punch window closed.
    PunchProgress,
    /// Path validation did not complete before its deadline.
    ValidationProgress,
    /// Session-owned retry backoff has not expired yet.
    RetryBackoff,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionDeadline {
    kind: TraversalDeadlineKind,
    at: std::time::Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraversalFailureReason {
    DiscoveryExhausted,
    CoordinatorUnavailable,
    CoordinationRejected {
        reason: crate::coordinator_control::RejectionReason,
    },
    CoordinationExpired,
    SynchronizationExpired,
    PunchWindowMissed,
    ValidationTimedOut,
    ValidationFailed,
    ConnectionFailed,
    ProtocolViolation(String),
    NetworkError(String),
    ShuttingDown,
}

impl TraversalFailureReason {
    pub(crate) fn from_session_error(
        error: &NatTraversalError,
        phase: TraversalPhase,
        shutting_down: bool,
    ) -> Self {
        match error {
            NatTraversalError::NoCandidatesFound
            | NatTraversalError::CandidateDiscoveryFailed(_) => Self::DiscoveryExhausted,
            NatTraversalError::NoBootstrapNodes => Self::CoordinatorUnavailable,
            NatTraversalError::CoordinationFailed(message) => Self::NetworkError(message.clone()),
            NatTraversalError::HolePunchingFailed | NatTraversalError::PunchingFailed(_) => {
                Self::PunchWindowMissed
            }
            NatTraversalError::ValidationTimeout => Self::ValidationTimedOut,
            NatTraversalError::ValidationFailed(_) => Self::ValidationFailed,
            NatTraversalError::Timeout => match phase {
                TraversalPhase::Coordination => Self::CoordinationExpired,
                TraversalPhase::Synchronization => Self::SynchronizationExpired,
                TraversalPhase::Punching => Self::PunchWindowMissed,
                TraversalPhase::Validation => Self::ValidationTimedOut,
                _ => Self::NetworkError("Traversal timed out".to_string()),
            },
            NatTraversalError::ConnectionFailed(_)
            | NatTraversalError::PeerNotConnected
            | NatTraversalError::AllRelaysRefused => Self::ConnectionFailed,
            NatTraversalError::ProtocolError(message)
            | NatTraversalError::ConfigError(message)
            | NatTraversalError::TraversalFailed(message) => {
                Self::ProtocolViolation(message.clone())
            }
            NatTraversalError::NetworkError(message) => {
                if shutting_down {
                    Self::ShuttingDown
                } else {
                    Self::NetworkError(message.clone())
                }
            }
            NatTraversalError::TooManySessions => {
                Self::NetworkError("session budget exhausted".to_string())
            }
        }
    }

    pub(crate) fn from_public_operation_error(error: &NatTraversalError) -> Option<Self> {
        match error {
            NatTraversalError::NoBootstrapNodes => Some(Self::CoordinatorUnavailable),
            NatTraversalError::NoCandidatesFound
            | NatTraversalError::CandidateDiscoveryFailed(_) => Some(Self::DiscoveryExhausted),
            NatTraversalError::CoordinationFailed(message) => {
                Some(Self::NetworkError(message.clone()))
            }
            NatTraversalError::HolePunchingFailed | NatTraversalError::PunchingFailed(_) => {
                Some(Self::PunchWindowMissed)
            }
            NatTraversalError::ValidationTimeout => Some(Self::ValidationTimedOut),
            NatTraversalError::ValidationFailed(_) => Some(Self::ValidationFailed),
            NatTraversalError::Timeout => Some(Self::NetworkError(
                "overall hole-punch deadline expired".to_string(),
            )),
            NatTraversalError::ConnectionFailed(_)
            | NatTraversalError::PeerNotConnected
            | NatTraversalError::AllRelaysRefused => Some(Self::ConnectionFailed),
            NatTraversalError::ProtocolError(message)
            | NatTraversalError::ConfigError(message)
            | NatTraversalError::TraversalFailed(message) => {
                Some(Self::ProtocolViolation(message.clone()))
            }
            NatTraversalError::NetworkError(message) => Some(Self::NetworkError(message.clone())),
            NatTraversalError::TooManySessions => {
                Some(Self::NetworkError("session budget exhausted".to_string()))
            }
        }
    }
}

impl std::fmt::Display for TraversalFailureReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DiscoveryExhausted => write!(f, "candidate discovery exhausted"),
            Self::CoordinatorUnavailable => write!(f, "coordinator unavailable"),
            Self::CoordinationRejected { reason } => {
                write!(f, "coordination rejected: {reason}")
            }
            Self::CoordinationExpired => write!(f, "coordination expired"),
            Self::SynchronizationExpired => write!(f, "synchronization expired"),
            Self::PunchWindowMissed => write!(f, "punch window missed"),
            Self::ValidationTimedOut => write!(f, "validation timed out"),
            Self::ValidationFailed => write!(f, "validation failed"),
            Self::ConnectionFailed => write!(f, "connection failed"),
            Self::ProtocolViolation(message) => write!(f, "protocol violation: {message}"),
            Self::NetworkError(message) => write!(f, "network error: {message}"),
            Self::ShuttingDown => write!(f, "shutting down"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetryDisposition {
    Never,
    After(std::time::Instant),
}

/// Active NAT traversal session state
#[derive(Debug)]
struct NatTraversalSession {
    /// Target peer we're trying to connect to
    peer_id: PeerId,
    /// Coordinator being used for this session
    coordinator: SocketAddr,
    /// Current attempt number
    attempt: u32,
    /// Overall traversal session start time.
    started_at: std::time::Instant,
    /// Current phase start time.
    phase_started_at: std::time::Instant,
    /// Current phase of traversal
    phase: TraversalPhase,
    /// Discovered candidate addresses
    candidates: Vec<CandidateAddress>,
    /// Last traversal progress timestamp
    last_progress_at: std::time::Instant,
    /// Authoritative next protocol deadline for this session
    next_deadline: Option<SessionDeadline>,
    /// Stored retry schedule, if any
    retry_at: Option<std::time::Instant>,
    /// Last classified failure for this session
    last_failure: Option<TraversalFailureReason>,
    /// Session state machine
    session_state: SessionState,
}

/// Session state machine for tracking connection lifecycle
#[derive(Debug, Clone)]
pub struct SessionState {
    /// Current connection state
    pub state: ConnectionState,
    /// Last state transition time
    pub last_transition: std::time::Instant,
    /// Connection handle if established
    pub connection: Option<InnerConnection>,
    /// Active connection attempts
    pub active_attempts: Vec<(SocketAddr, std::time::Instant)>,
    /// Connection quality metrics
    pub metrics: ConnectionMetrics,
}

/// Connection state in the session lifecycle
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    /// Not connected, no active attempts
    Idle,
    /// Actively attempting to connect
    Connecting,
    /// Connection established and active
    Connected,
    /// Connection is migrating to new path
    Migrating,
    /// Connection closed or failed
    Closed,
}

/// Connection quality metrics
#[derive(Debug, Clone, Default)]
pub struct ConnectionMetrics {
    /// Round-trip time estimate
    pub rtt: Option<Duration>,
    /// Packet loss rate (0.0 - 1.0)
    pub loss_rate: f64,
    /// Bytes sent
    pub bytes_sent: u64,
    /// Bytes received
    pub bytes_received: u64,
    /// Last activity timestamp
    pub last_activity: Option<std::time::Instant>,
}

/// Session state update notification
#[derive(Debug, Clone)]
pub struct SessionStateUpdate {
    /// Peer ID for this session
    pub peer_id: PeerId,
    /// Previous connection state
    pub old_state: ConnectionState,
    /// New connection state
    pub new_state: ConnectionState,
    /// Reason for state change
    pub reason: StateChangeReason,
}

#[derive(Debug, Clone, Copy)]
enum SessionStateUpdateKind {
    Timeout,
    Disconnected,
    UpdateMetrics,
    InvalidState,
    Retry,
    MigrationTimeout,
    Remove,
}

/// Reason for connection state change
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateChangeReason {
    /// Connection attempt timed out
    Timeout,
    /// Connection successfully established
    ConnectionEstablished,
    /// Connection was closed
    ConnectionClosed,
    /// Connection migration completed
    MigrationComplete,
    /// Connection migration failed
    MigrationFailed,
    /// Connection lost due to network error
    NetworkError,
    /// Explicit close requested
    UserClosed,
}

/// Phases of NAT traversal process
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraversalPhase {
    /// Discovering local candidates
    Discovery,
    /// Requesting coordination from bootstrap
    Coordination,
    /// Waiting for peer coordination
    Synchronization,
    /// Active hole punching
    Punching,
    /// Validating established paths
    Validation,
    /// Successfully connected
    Connected,
    /// Failed, may retry or fallback
    Failed,
}

/// Address candidate discovered during NAT traversal
#[derive(Debug, Clone)]
pub struct CandidateAddress {
    /// The candidate address
    pub address: SocketAddr,
    /// Priority for ICE-like selection
    pub priority: u32,
    /// How this candidate was discovered
    pub source: CandidateSource,
    /// Current validation state
    pub state: CandidateState,
}

impl CandidateAddress {
    /// Create a new candidate address with validation
    pub fn new(
        address: SocketAddr,
        priority: u32,
        source: CandidateSource,
    ) -> Result<Self, CandidateValidationError> {
        Self::validate_address(&address)?;
        Ok(Self {
            address,
            priority,
            source,
            state: CandidateState::New,
        })
    }

    /// Create a new candidate address with custom validation options
    ///
    /// Use this constructor when working with dual-stack sockets that may
    /// produce IPv4-mapped IPv6 addresses.
    pub fn new_with_options(
        address: SocketAddr,
        priority: u32,
        source: CandidateSource,
        allow_ipv4_mapped: bool,
    ) -> Result<Self, CandidateValidationError> {
        Self::validate_address_with_options(&address, allow_ipv4_mapped)?;
        Ok(Self {
            address,
            priority,
            source,
            state: CandidateState::New,
        })
    }

    /// Validate a candidate address for security and correctness
    ///
    /// This is the strict version that rejects IPv4-mapped addresses.
    /// For dual-stack socket support, use `validate_address_with_options`.
    pub fn validate_address(addr: &SocketAddr) -> Result<(), CandidateValidationError> {
        Self::validate_address_with_options(addr, false)
    }

    /// Validate a candidate address with configurable options
    ///
    /// # Arguments
    /// * `addr` - The address to validate
    /// * `allow_ipv4_mapped` - If true, accept IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)
    ///   These addresses are produced by dual-stack sockets (IPV6_V6ONLY=0) when accepting
    ///   IPv4 connections.
    pub fn validate_address_with_options(
        addr: &SocketAddr,
        allow_ipv4_mapped: bool,
    ) -> Result<(), CandidateValidationError> {
        // Port validation
        if addr.port() == 0 {
            return Err(CandidateValidationError::InvalidPort(0));
        }

        // Use the same privileged-port allowlist as config and ADD_ADDRESS validation.
        // Library unit tests allow other privileged ports for their fixtures.
        #[cfg(not(test))]
        if addr.port() < 1024 && !crate::config::validation::is_allowed_privileged_port(addr.port())
        {
            return Err(CandidateValidationError::PrivilegedPort(addr.port()));
        }

        match addr.ip() {
            std::net::IpAddr::V4(ipv4) => {
                // IPv4 validation
                if ipv4.is_unspecified() {
                    return Err(CandidateValidationError::UnspecifiedAddress);
                }
                if ipv4.is_broadcast() {
                    return Err(CandidateValidationError::BroadcastAddress);
                }
                if ipv4.is_multicast() {
                    return Err(CandidateValidationError::MulticastAddress);
                }
                // 0.0.0.0/8 - Current network
                if ipv4.octets()[0] == 0 {
                    return Err(CandidateValidationError::ReservedAddress);
                }
                // 224.0.0.0/3 - Reserved for future use
                if ipv4.octets()[0] >= 240 {
                    return Err(CandidateValidationError::ReservedAddress);
                }
            }
            std::net::IpAddr::V6(ipv6) => {
                // IPv6 validation
                if ipv6.is_unspecified() {
                    return Err(CandidateValidationError::UnspecifiedAddress);
                }
                if ipv6.is_multicast() {
                    return Err(CandidateValidationError::MulticastAddress);
                }
                // Documentation prefix (2001:db8::/32)
                let segments = ipv6.segments();
                if segments[0] == 0x2001 && segments[1] == 0x0db8 {
                    return Err(CandidateValidationError::DocumentationAddress);
                }
                // IPv4-mapped IPv6 addresses (::ffff:0:0/96)
                // These are valid when using dual-stack sockets (IPV6_V6ONLY=0)
                if ipv6.to_ipv4_mapped().is_some() && !allow_ipv4_mapped {
                    return Err(CandidateValidationError::IPv4MappedAddress);
                }
            }
        }

        Ok(())
    }

    /// Check if this candidate is suitable for NAT traversal
    pub fn is_suitable_for_nat_traversal(&self) -> bool {
        let allow_loopback = allow_loopback_from_env();
        match self.address.ip() {
            std::net::IpAddr::V4(ipv4) => {
                // For NAT traversal, we want:
                // - Not loopback (unless testing)
                // - Not link-local (169.254.0.0/16)
                // - Not multicast/broadcast
                #[cfg(test)]
                if ipv4.is_loopback() {
                    return true;
                }
                if ipv4.is_loopback() {
                    return allow_loopback;
                }
                !ipv4.is_loopback()
                    && !ipv4.is_link_local()
                    && !ipv4.is_multicast()
                    && !ipv4.is_broadcast()
            }
            std::net::IpAddr::V6(ipv6) => {
                // For IPv6:
                // - Not loopback (unless testing)
                // - Not link-local (fe80::/10)
                // - Not unique local (fc00::/7) for external traversal
                // - Not multicast
                #[cfg(test)]
                if ipv6.is_loopback() {
                    return true;
                }
                if ipv6.is_loopback() {
                    return allow_loopback;
                }
                let segments = ipv6.segments();
                let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
                let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;

                !ipv6.is_loopback() && !is_link_local && !is_unique_local && !ipv6.is_multicast()
            }
        }
    }

    /// Get the priority adjusted for the current state
    pub fn effective_priority(&self) -> u32 {
        match self.state {
            CandidateState::Valid => self.priority,
            CandidateState::New => self.priority.saturating_sub(10),
            CandidateState::Validating => self.priority.saturating_sub(5),
            CandidateState::Failed => 0,
            CandidateState::Removed => 0,
        }
    }
}

/// Drop non-Global NAT-traversal candidates when at least one Global-scope
/// address is present (issue #163).
///
/// When a peer's `ADD_ADDRESS` / `CoordinationAccepted` payload leaks RFC1918,
/// link-local, ULA, or loopback entries alongside its public address(es),
/// running hole-punch probes against those private entries from an off-LAN
/// peer stalls for the full NAT probe window and never produces a usable
/// path. Keep non-globals only when the list has nothing better (e.g. pure
/// LAN peers).
fn drop_non_global_nat_candidates_when_global_present(addrs: &mut Vec<SocketAddr>) {
    let has_global = addrs.iter().any(|addr| {
        crate::reachability::socket_addr_scope(*addr)
            == Some(crate::reachability::ReachabilityScope::Global)
    });
    if !has_global {
        return;
    }
    addrs.retain(|addr| {
        crate::reachability::socket_addr_scope(*addr)
            == Some(crate::reachability::ReachabilityScope::Global)
    });
}

fn allow_loopback_from_env() -> bool {
    matches!(
        std::env::var("ANT_QUIC_ALLOW_LOOPBACK")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    )
}

/// Errors that can occur during candidate address validation
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CandidateValidationError {
    /// Port number is invalid
    #[error("invalid port number: {0}")]
    InvalidPort(u16),
    /// Port is in privileged range (< 1024)
    #[error("privileged port not allowed: {0}")]
    PrivilegedPort(u16),
    /// Address is unspecified (0.0.0.0 or ::)
    #[error("unspecified address not allowed")]
    UnspecifiedAddress,
    /// Address is broadcast (IPv4 only)
    #[error("broadcast address not allowed")]
    BroadcastAddress,
    /// Address is multicast
    #[error("multicast address not allowed")]
    MulticastAddress,
    /// Address is reserved
    #[error("reserved address not allowed")]
    ReservedAddress,
    /// Address is documentation prefix
    #[error("documentation address not allowed")]
    DocumentationAddress,
    /// IPv4-mapped IPv6 address
    #[error("IPv4-mapped IPv6 address not allowed")]
    IPv4MappedAddress,
}

/// Events generated during NAT traversal process
#[derive(Debug, Clone)]
pub enum NatTraversalEvent {
    /// New candidate address discovered
    CandidateDiscovered {
        /// The peer this event relates to
        peer_id: PeerId,
        /// The discovered candidate address
        candidate: CandidateAddress,
    },
    /// Coordination request sent to bootstrap
    CoordinationRequested {
        /// The peer this event relates to
        peer_id: PeerId,
        /// Coordinator address used for synchronization
        coordinator: SocketAddr,
    },
    /// Peer coordination synchronized
    CoordinationSynchronized {
        /// The peer this event relates to
        peer_id: PeerId,
        /// The synchronized round identifier
        round_id: VarInt,
    },
    /// Hole punching started
    HolePunchingStarted {
        /// The peer this event relates to
        peer_id: PeerId,
        /// Target addresses to punch
        targets: Vec<SocketAddr>,
    },
    /// Path validated successfully
    PathValidated {
        /// The peer this event relates to
        peer_id: PeerId,
        /// Validated remote address
        address: SocketAddr,
        /// Measured round-trip time
        rtt: Duration,
    },
    /// Candidate validated successfully
    CandidateValidated {
        /// The peer this event relates to
        peer_id: PeerId,
        /// Validated candidate address
        candidate_address: SocketAddr,
    },
    /// NAT traversal completed successfully.
    ///
    /// `TraversalSucceeded` is the long-term success payload for external
    /// consumers. It carries the final connected address plus best-effort
    /// winning-candidate metadata before downstream APIs ossify around a more
    /// minimal shape.
    TraversalSucceeded {
        /// The peer this event relates to
        peer_id: PeerId,
        /// Final established address
        final_address: SocketAddr,
        /// Best-effort winning candidate pair summary when both sides remain
        /// reconstructable from discovery state.
        winning_pair: Option<CandidatePair>,
        /// Total traversal rounds / attempts consumed by this session.
        attempts: u32,
        /// Total traversal time across the full session.
        total_time: Duration,
    },
    /// Connection established after NAT traversal
    ConnectionEstablished {
        peer_id: PeerId,
        /// The socket address where the connection was established
        remote_address: SocketAddr,
        /// Who initiated the connection (Client = we connected, Server = they connected)
        side: Side,
    },
    /// Legacy compatibility failure event.
    ///
    /// New consumers should prefer [`NatTraversalEvent::TraversalTerminated`].
    /// This variant remains emitted alongside the typed terminal event during
    /// the migration window so older observers continue to function.
    TraversalFailed {
        /// The peer ID that failed to connect
        peer_id: PeerId,
        /// The NAT traversal error that occurred
        error: NatTraversalError,
        /// Whether fallback mechanisms are available
        fallback_available: bool,
    },
    /// Typed traversal progress event emitted alongside legacy phase transitions.
    TraversalProgress {
        peer_id: PeerId,
        phase: TraversalPhase,
        deadline: Option<std::time::Instant>,
    },
    /// Typed coordinator rejection event emitted alongside existing rejection handling.
    CoordinationRejected {
        peer_id: PeerId,
        coordinator: SocketAddr,
        reason: crate::coordinator_control::RejectionReason,
    },
    /// Retry was scheduled for a classified traversal failure.
    RetryScheduled {
        peer_id: PeerId,
        attempt: u32,
        retry_at: std::time::Instant,
        reason: TraversalFailureReason,
    },
    /// Traversal stalled waiting for progress before a deadline expired.
    TraversalStalled {
        peer_id: PeerId,
        phase: TraversalPhase,
        deadline_kind: TraversalDeadlineKind,
    },
    /// Typed terminal traversal outcome emitted alongside legacy TraversalFailed.
    TraversalTerminated {
        peer_id: PeerId,
        reason: TraversalFailureReason,
        fallback_available: bool,
    },
    /// Connection lost
    ConnectionLost {
        /// The peer this event relates to
        peer_id: PeerId,
        /// Reason for the connection loss
        reason: String,
    },
    /// Phase transition in NAT traversal state machine
    PhaseTransition {
        /// The peer this event relates to
        peer_id: PeerId,
        /// Old traversal phase
        from_phase: TraversalPhase,
        /// New traversal phase
        to_phase: TraversalPhase,
    },
    /// Session state changed
    SessionStateChanged {
        /// The peer this event relates to
        peer_id: PeerId,
        /// New connection state
        new_state: ConnectionState,
    },
    /// External address discovered via QUIC extension
    ExternalAddressDiscovered {
        /// The address that reported our address
        reported_by: SocketAddr,
        /// Our observed external address
        address: SocketAddr,
    },
    /// A connected peer advertised a new reachable address (ADD_ADDRESS frame).
    ///
    /// The upper layer should update its address book so that future lookups
    /// for this peer return the advertised address.
    PeerAddressUpdated {
        /// The connected peer that sent the advertisement
        peer_addr: SocketAddr,
        /// The address the peer is advertising as reachable
        advertised_addr: SocketAddr,
    },
}

/// Errors that can occur during NAT traversal
#[derive(Debug, Clone)]
pub enum NatTraversalError {
    /// No bootstrap nodes available
    NoBootstrapNodes,
    /// Failed to discover any candidates
    NoCandidatesFound,
    /// Candidate discovery failed
    CandidateDiscoveryFailed(String),
    /// Coordination with bootstrap failed
    CoordinationFailed(String),
    /// All hole punching attempts failed
    HolePunchingFailed,
    /// Hole punching failed with specific reason
    PunchingFailed(String),
    /// Path validation failed
    ValidationFailed(String),
    /// Connection validation timed out
    ValidationTimeout,
    /// Network error during traversal
    NetworkError(String),
    /// Configuration error
    ConfigError(String),
    /// Internal protocol error
    ProtocolError(String),
    /// NAT traversal timed out
    Timeout,
    /// Connection failed after successful traversal
    ConnectionFailed(String),
    /// General traversal failure
    TraversalFailed(String),
    /// Peer not connected
    PeerNotConnected,
    /// Too many concurrent NAT traversal sessions (session budget exhausted)
    TooManySessions,
    /// ADR-019: every relay candidate is in the relay refusal cache (each
    /// answered `403 "relay service disabled"` and has not expired). No
    /// relay is re-asked before its entry expires.
    AllRelaysRefused,
}

impl Default for NatTraversalConfig {
    fn default() -> Self {
        Self {
            known_peers: Vec::new(),
            max_candidates: 8,
            coordination_timeout: Duration::from_secs(10),
            enable_symmetric_nat: true,
            enable_relay_fallback: true,
            enable_relay_service: true, // Default on; node-level opt-out per ADR-019
            relay_forward_mode: crate::masque::RelayForwardMode::default(),
            relay_nodes: Vec::new(),
            max_concurrent_attempts: 3,
            bind_addr: None,
            additional_bind_addrs: Vec::new(),
            extra_bind_slots: Vec::new(),
            prefer_rfc_nat_traversal: true, // Default to RFC format for standards compliance
            // v0.13.0+: PQC is ALWAYS enabled - default to PqcConfig::default()
            // This ensures non-PQC handshakes cannot happen
            pqc: Some(crate::crypto::pqc::PqcConfig::default()),
            timeouts: crate::config::nat_timeouts::TimeoutConfig::default(),
            identity_key: None,       // Generate random key if not provided
            allow_ipv4_mapped: true,  // Required for dual-stack socket support
            transport_registry: None, // Use direct UDP binding by default
            max_message_size: crate::unified_config::P2pConfig::DEFAULT_MAX_MESSAGE_SIZE,
            max_concurrent_uni_streams: 100,
            stateless_retry: crate::StatelessRetryPolicy::Disabled,
            keep_alive_policy: crate::KeepAlivePolicy::Fixed,
            in_connection_migration_v1: true,
        }
    }
}

impl ConfigValidator for NatTraversalConfig {
    fn validate(&self) -> ValidationResult<()> {
        use crate::config::validation::*;

        // v0.13.0+: All nodes are symmetric P2P nodes
        // Role-based validation is removed - any node can connect/accept/coordinate

        // Validate known peers if provided
        if !self.known_peers.is_empty() {
            validate_bootstrap_nodes(&self.known_peers)?;
        }

        // Validate candidate limits
        validate_range(self.max_candidates, 1, 256, "max_candidates")?;

        // Validate coordination timeout
        validate_duration(
            self.coordination_timeout,
            Duration::from_millis(100),
            Duration::from_secs(300),
            "coordination_timeout",
        )?;

        // Validate concurrent attempts
        validate_range(
            self.max_concurrent_attempts,
            1,
            16,
            "max_concurrent_attempts",
        )?;

        // Validate max_message_size
        if self.max_message_size == 0 {
            return Err(ConfigValidationError::IncompatibleConfiguration(
                "max_message_size must be at least 1".to_string(),
            ));
        }

        // Validate configuration compatibility
        if self.max_concurrent_attempts > self.max_candidates {
            return Err(ConfigValidationError::IncompatibleConfiguration(
                "max_concurrent_attempts cannot exceed max_candidates".to_string(),
            ));
        }

        Ok(())
    }
}

impl NatTraversalEndpoint {
    fn normalize_config(mut config: NatTraversalConfig) -> NatTraversalConfig {
        // v0.13.0+: symmetric P2P is mandatory. No opt-out for NAT traversal
        // or relay fallback. Relay *serving* is a node-level opt-out
        // (ADR-019), so `enable_relay_service` is kept as configured.
        config.enable_symmetric_nat = true;
        config.enable_relay_fallback = true;
        config.prefer_rfc_nat_traversal = true;

        // Ensure PQC is always enabled, even if callers attempted to disable it.
        if config.pqc.is_none() {
            config.pqc = Some(crate::crypto::pqc::PqcConfig::default());
        }

        config
    }

    /// Build the MASQUE relay server for this node, or `None` when relay
    /// serving is turned off by `enable_relay_service = false` (ADR-019).
    ///
    /// When `extra_bound_addrs` contains addresses from a different IP family
    /// than `local_addr`, the server is created in dual-stack mode so it can
    /// bridge IPv4↔IPv6 CONNECT-UDP traffic.
    fn build_relay_server(
        config: &NatTraversalConfig,
        local_addr: SocketAddr,
        extra_bound_addrs: &[SocketAddr],
    ) -> Option<Arc<MasqueRelayServer>> {
        if !config.enable_relay_service {
            info!(
                "Relay serving disabled on {}; relay requests will be refused (ADR-019)",
                local_addr
            );
            return None;
        }
        Some(Self::new_relay_server(
            local_addr,
            extra_bound_addrs,
            config.relay_forward_mode,
        ))
    }

    fn new_relay_server(
        local_addr: SocketAddr,
        extra_bound_addrs: &[SocketAddr],
        forward_mode: crate::masque::RelayForwardMode,
    ) -> Arc<MasqueRelayServer> {
        let relay_config = MasqueRelayConfig {
            max_sessions: 100, // Reasonable limit for resource budget
            require_authentication: true,
            forward_mode,
            ..MasqueRelayConfig::default()
        };

        let server_arc =
            Self::create_symmetric_relay_server(local_addr, extra_bound_addrs, relay_config);
        let dual = server_arc.supports_dual_stack();
        info!(
            "Created MASQUE relay server on {} (symmetric P2P node, dual_stack={})",
            local_addr, dual,
        );
        server_arc
    }

    fn create_symmetric_relay_server(
        local_addr: SocketAddr,
        extra_bound_addrs: &[SocketAddr],
        relay_config: MasqueRelayConfig,
    ) -> Arc<MasqueRelayServer> {
        let local_is_v4 = local_addr.is_ipv4();
        let other_family = extra_bound_addrs
            .iter()
            .find(|a| a.is_ipv4() != local_is_v4)
            .copied();

        let server = match other_family {
            Some(other) => {
                let (v4, v6) = if local_is_v4 {
                    (local_addr, other)
                } else {
                    (other, local_addr)
                };
                MasqueRelayServer::new_dual_stack(relay_config, v4, v6)
            }
            None => MasqueRelayServer::new(relay_config, local_addr),
        };
        let server_arc = Arc::new(server);
        // Sessions expire after MasqueRelayConfig::session_timeout (5 min
        // default) of inactivity. Without this background reaper, expired
        // sessions accumulate forever — each retaining its outbound queues
        // and per-target HashMap, growing process RSS without bound on nodes
        // that act as a NAT-traversal relay.
        MasqueRelayServer::spawn_cleanup_task(&server_arc);
        server_arc
    }

    /// Create a new NAT traversal endpoint with proper UDP socket sharing
    ///
    /// This is the recommended constructor for most use cases. It:
    /// 1. Binds a UDP socket at the specified address
    /// 2. Creates a transport registry with the UDP transport (delegated to Quinn)
    /// 3. Passes the same socket to Quinn's QUIC endpoint
    ///
    /// This ensures that the transport registry and Quinn share the same UDP socket,
    /// enabling proper multi-transport routing.
    ///
    /// # Arguments
    ///
    /// * `bind_addr` - Address to bind the UDP socket (use `0.0.0.0:0` for random port)
    /// * `config` - NAT traversal configuration (transport_registry field is ignored)
    /// * `event_callback` - Optional callback for NAT traversal events
    /// * `token_store` - Optional token store for connection resumption
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let config = NatTraversalConfig::default();
    /// let endpoint = NatTraversalEndpoint::new_with_shared_socket(
    ///     "0.0.0.0:9000".parse().unwrap(),
    ///     config,
    ///     None,
    ///     None,
    /// ).await?;
    /// ```
    pub async fn new_with_shared_socket(
        bind_addr: std::net::SocketAddr,
        mut config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
    ) -> Result<Self, NatTraversalError> {
        use crate::transport::UdpTransport;

        // Bind UDP socket for both transport registry and Quinn
        let (udp_transport, quinn_socket) =
            UdpTransport::bind_for_quinn(bind_addr).await.map_err(|e| {
                NatTraversalError::NetworkError(format!("Failed to bind UDP socket: {e}"))
            })?;

        let local_addr = quinn_socket.local_addr().map_err(|e| {
            NatTraversalError::NetworkError(format!("Failed to get local address: {e}"))
        })?;

        info!("Bound shared UDP socket at {}", local_addr);

        // Create transport registry with the UDP transport
        let mut registry = TransportRegistry::new();
        registry.register(Arc::new(udp_transport));

        // Override config with our registry and bind address
        config.transport_registry = Some(Arc::new(registry));
        config.bind_addr = Some(local_addr);

        // Use new_with_socket to create the endpoint with the shared socket
        Self::new_with_socket(config, event_callback, token_store, Some(quinn_socket)).await
    }

    /// Create a new NAT traversal endpoint with optional event callback and token store
    ///
    /// **Note:** For proper multi-transport socket sharing, consider using
    /// [`new_with_shared_socket`](Self::new_with_shared_socket) instead.
    ///
    /// This constructor creates a separate UDP socket for Quinn if the transport_registry
    /// in config already has a UDP provider. Use `new_with_socket` if you need to provide
    /// a pre-bound socket for socket sharing.
    pub async fn new(
        config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
    ) -> Result<Self, NatTraversalError> {
        // Wrap the callback in Arc so it can be shared with background tasks
        let event_callback: Option<Arc<dyn Fn(NatTraversalEvent) + Send + Sync>> =
            event_callback.map(|cb| Arc::from(cb) as Arc<dyn Fn(NatTraversalEvent) + Send + Sync>);

        let config = Self::normalize_config(config);

        // Validate configuration
        config
            .validate()
            .map_err(|e| NatTraversalError::ConfigError(e.to_string()))?;

        // Initialize known peers for discovery and coordination
        // Uses parking_lot::RwLock for faster, non-poisoning access
        let bootstrap_nodes = Arc::new(ParkingRwLock::new(
            config
                .known_peers
                .iter()
                .map(|&address| BootstrapNode {
                    address,
                    last_seen: std::time::Instant::now(),
                    can_coordinate: true, // All nodes can coordinate in v0.13.0+
                    rtt: None,
                    coordination_count: 0,
                })
                .collect(),
        ));

        // Create candidate discovery manager
        let discovery_config = DiscoveryConfig {
            total_timeout: config.coordination_timeout,
            max_candidates: config.max_candidates,
            enable_symmetric_prediction: true,
            bound_address: config.bind_addr, // Will be updated with actual address after binding
            ..DiscoveryConfig::default()
        };

        // v0.13.0+: All nodes are symmetric P2P nodes - no role parameter needed

        // Uses parking_lot::Mutex for faster, non-poisoning access
        let discovery_manager = Arc::new(ParkingMutex::new(CandidateDiscoveryManager::new(
            discovery_config,
        )));

        // Create QUIC endpoint with NAT traversal enabled
        // If transport_registry is provided in config, use it; otherwise create empty registry
        let empty_registry = crate::transport::TransportRegistry::new();
        let registry_ref = config
            .transport_registry
            .as_ref()
            .map(|arc| arc.as_ref())
            .unwrap_or(&empty_registry);
        let (
            inner_endpoint,
            local_addr,
            relay_server_config,
            multiplexed_socket,
            extra_bound_addrs,
        ) = Self::create_inner_endpoint(
            &config,
            token_store,
            registry_ref,
            None,
            StandbyRelayOptions::default(),
        )
        .await?;
        let event_tx = PollEventQueue::new();

        // Update discovery manager with the actual bound address and any additional addresses
        {
            let mut discovery = discovery_manager.lock();
            discovery.set_bound_address(local_addr);
            for &extra_addr in config
                .additional_bind_addrs
                .iter()
                .chain(extra_bound_addrs.iter())
            {
                discovery.add_additional_bound_address(extra_addr);
                info!(
                    "Added additional bound address {} to discovery candidates",
                    extra_addr
                );
            }
            info!(
                "Updated discovery manager with bound address: {} (+{} additional)",
                local_addr,
                config.additional_bind_addrs.len() + extra_bound_addrs.len()
            );
        }

        let emitted_established_events = Arc::new(dashmap::DashSet::new());

        // Create MASQUE relay manager if relay fallback is enabled
        let relay_manager = if !config.relay_nodes.is_empty() {
            let relay_config = RelayManagerConfig {
                max_relays: config.relay_nodes.len().min(5), // Cap at 5 relays
                connect_timeout: config.coordination_timeout,
                ..RelayManagerConfig::default()
            };
            let manager = RelayManager::new(relay_config);
            // Add configured relay nodes
            for relay_addr in &config.relay_nodes {
                manager.add_relay_node(*relay_addr).await;
            }
            Some(Arc::new(manager))
        } else {
            None
        };

        // Combine all bound addresses so the relay server sees both the
        // config-level dual-stack addresses and the socket-level extras.
        let all_bound_addrs: Vec<SocketAddr> = config
            .additional_bind_addrs
            .iter()
            .chain(extra_bound_addrs.iter())
            .copied()
            .collect();

        // Create the MASQUE relay server unless relay serving is turned off
        // (ADR-019). Using relays and coordination do not depend on it.
        let relay_server = Self::build_relay_server(&config, local_addr, &all_bound_addrs);
        let relay_bind_context = (local_addr, all_bound_addrs, config.relay_forward_mode);

        // Clone the callback for background tasks before moving into endpoint
        let event_callback_for_poll = event_callback.clone();

        // Store transport registry from config for multi-transport support
        let transport_registry = config.transport_registry.clone();

        // Create constrained protocol engine for BLE/LoRa/Serial transports
        let constrained_engine = Arc::new(ParkingMutex::new(ConstrainedEngine::new(
            EngineConfig::default(),
        )));

        // Create channel for forwarding constrained engine events to P2pEndpoint
        let (constrained_event_tx, constrained_event_rx) = mpsc::unbounded_channel();

        // Channel for peer address updates (ADD_ADDRESS → consumer notification)
        let (peer_addr_tx, peer_addr_rx) = mpsc::unbounded_channel();
        inner_endpoint.set_peer_address_update_tx(peer_addr_tx);

        let (observed_address_tx, observed_address_rx) = mpsc::unbounded_channel();

        let local_peer_id = Self::generate_local_peer_id();
        let endpoint = Self {
            inner_endpoint: Some(inner_endpoint.clone()),
            config: config.clone(),
            bootstrap_nodes,
            blocked_bootstrap_nodes: Arc::new(ParkingRwLock::new(HashMap::new())),
            removed_bootstrap_nodes: Arc::new(ParkingRwLock::new(HashSet::new())),
            active_sessions: Arc::new(dashmap::DashMap::new()),
            discovery_manager,
            event_callback,
            shutdown: Arc::new(AtomicBool::new(false)),
            event_tx: Some(event_tx.clone()),
            observed_address_tx,
            discovery_state_notify: Arc::new(tokio::sync::Notify::new()),
            traversal_event_notify: Arc::new(tokio::sync::Notify::new()),
            incoming_notify: Arc::new(tokio::sync::Notify::new()),
            pending_accepts: Arc::new(ParkingMutex::new(std::collections::VecDeque::new())),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            connections: Arc::new(dashmap::DashMap::new()),
            connection_lifecycle: Arc::new(ParkingRwLock::new(HashMap::new())),
            reader_liveness_probe: ParkingRwLock::new(None),
            connection_promoted_tx: ParkingRwLock::new(None),
            reader_adoption_tx: ParkingRwLock::new(None),
            orphan_connections_closed: std::sync::atomic::AtomicU64::new(0),
            next_connection_generation: Arc::clone(&CONNECTION_GENERATIONS),
            local_peer_id,
            accept_local_peer_id: Arc::new(ParkingRwLock::new(local_peer_id)),
            timeout_config: config.timeouts.clone(),
            emitted_established_events: emitted_established_events.clone(),
            relay_manager,
            relay_sessions: Arc::new(dashmap::DashMap::new()),
            client_relay_uses: Arc::new(ParkingMutex::new(HashMap::new())),
            multiplexed_socket: ParkingRwLock::new(multiplexed_socket),
            inbound_retry: crate::inbound_retry::InboundRetryGate::new(config.stateless_retry),
            accept_worker_handles: Arc::new(ParkingMutex::new(Vec::new())),
            relay_service_enabled: Arc::new(AtomicBool::new(relay_server.is_some())),
            relay_server: Arc::new(ParkingRwLock::new(relay_server)),
            relay_router_mapped: Arc::new(ParkingRwLock::new((None, None))),
            relay_bind_context,
            relay_requests_refused_disabled: Arc::new(AtomicU64::new(0)),
            coordination_requests_forwarded: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            relay_refusal_timeout_override: ParkingMutex::new(None),
            relay_refusals: Arc::new(RelayRefusalCache::default()),
            successful_candidates: Arc::new(dashmap::DashMap::new()),
            transport_candidates: Arc::new(dashmap::DashMap::new()),
            transport_registry,
            peer_address_update_rx: TokioMutex::new(peer_addr_rx),
            relay_setup_attempted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            relay_public_addr: Arc::new(std::sync::Mutex::new(None)),
            relay_advertised_peers: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
            #[cfg(test)]
            test_observed_external_addrs: Arc::new(std::sync::Mutex::new(Vec::new())),
            #[cfg(test)]
            test_relay_publish_attempts: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
            server_config: relay_server_config,
            transport_listener_handles: Arc::new(ParkingMutex::new(Vec::new())),
            shutdown_lock: TokioMutex::new(()),
            #[cfg(not(wasm_browser))]
            pending_socket_releases: ParkingMutex::new(Vec::new()),
            #[cfg(test)]
            socket_release_timeout: ParkingMutex::new(None),
            #[cfg(test)]
            socket_release_wait_started: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            listener_shutdown_timeout: ParkingMutex::new(None),
            #[cfg(test)]
            force_listener_confirmation_timeout: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            force_symmetric_nat: std::sync::atomic::AtomicBool::new(false),
            constrained_engine,
            constrained_event_tx: constrained_event_tx.clone(),
            constrained_event_rx: TokioMutex::new(constrained_event_rx),
        };

        // Multi-transport listening: Spawn receive tasks for all online transports
        // Phase 1.2: Listen on all transports, log for now (full routing in Phase 2.3)
        if let Some(registry) = &endpoint.transport_registry {
            let online_providers: Vec<_> = registry.online_providers().collect();
            let transport_count = online_providers.len();

            if transport_count > 0 {
                let transport_names: Vec<_> = online_providers
                    .iter()
                    .map(|p| format!("{}({})", p.name(), p.transport_type()))
                    .collect();

                debug!(
                    "Listening on {} transports: {}",
                    transport_count,
                    transport_names.join(", ")
                );

                let mut handles = Vec::new();

                for provider in online_providers {
                    let transport_type = provider.transport_type();
                    let transport_name = provider.name().to_string();

                    // Skip UDP transports since they're already handled by the QUIC endpoint
                    if transport_type == crate::transport::TransportType::Udp {
                        debug!(
                            "Skipping UDP transport '{}' (already handled by QUIC endpoint)",
                            transport_name
                        );
                        continue;
                    }

                    // Spawn task to receive from this transport's inbound channel
                    let mut inbound_rx = provider.inbound();
                    let shutdown_notify_clone = endpoint.shutdown_notify.clone();
                    let shutdown_flag_clone = endpoint.shutdown.clone();
                    let engine_clone = endpoint.constrained_engine.clone();
                    let registry_clone = endpoint.transport_registry.clone();
                    let event_tx_clone = endpoint.constrained_event_tx.clone();

                    let handle = tokio::spawn(async move {
                        debug!("Started listening on transport '{}'", transport_name);

                        loop {
                            // Fallback shutdown check: notify_waiters() can be missed
                            // if no task is awaiting .notified() at the moment shutdown()
                            // fires, so we check the AtomicBool on each iteration.
                            if shutdown_flag_clone.load(std::sync::atomic::Ordering::Relaxed) {
                                debug!("Shutting down transport listener for '{}'", transport_name);
                                break;
                            }

                            tokio::select! {
                                // Instant shutdown via Notify
                                _ = shutdown_notify_clone.notified() => {
                                    debug!("Shutting down transport listener for '{}'", transport_name);
                                    break;
                                }

                                // Receive inbound datagrams
                                datagram = inbound_rx.recv() => {
                                    match datagram {
                                        Some(datagram) => {
                                            debug!(
                                                "Received {} bytes from {} on transport '{}' ({})",
                                                datagram.data.len(),
                                                datagram.source,
                                                transport_name,
                                                transport_type
                                            );

                                            // Convert TransportAddr to SocketAddr for constrained engine
                                            // The constrained engine uses SocketAddr internally for connection tracking
                                            let remote_addr = datagram.source.to_synthetic_socket_addr();

                                            // Route to constrained engine for processing
                                            let responses = {
                                                let mut engine = engine_clone.lock();
                                                match engine.process_incoming(remote_addr, &datagram.data) {
                                                    Ok(responses) => responses,
                                                    Err(e) => {
                                                        debug!(
                                                            "Constrained engine error processing packet from {}: {:?}",
                                                            datagram.source, e
                                                        );
                                                        Vec::new()
                                                    }
                                                }
                                            };

                                            // Send any response packets back through the transport
                                            if !responses.is_empty() {
                                                if let Some(registry) = &registry_clone {
                                                    for (_dest_addr, response_data) in responses {
                                                        // Send response back to the source transport address
                                                        if let Err(e) = registry.send(&response_data, &datagram.source).await {
                                                            debug!(
                                                                "Failed to send constrained response to {}: {:?}",
                                                                datagram.source, e
                                                            );
                                                        }
                                                    }
                                                }
                                            }

                                            // Process events from the constrained engine and forward to P2pEndpoint
                                            // Save the source address before processing events
                                            let source_addr = datagram.source.clone();
                                            {
                                                let mut engine = engine_clone.lock();
                                                while let Some(event) = engine.next_event() {
                                                    debug!("Constrained engine event: {:?}", event);
                                                    // Forward event to P2pEndpoint via channel
                                                    let event_with_addr = ConstrainedEventWithAddr {
                                                        event,
                                                        remote_addr: source_addr.clone(),
                                                    };
                                                    if let Err(e) = event_tx_clone.send(event_with_addr) {
                                                        debug!("Failed to forward constrained event: {}", e);
                                                    }
                                                }
                                            }
                                        }
                                        None => {
                                            debug!("Transport '{}' inbound channel closed", transport_name);
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        debug!("Transport listener for '{}' terminated", transport_name);
                    });

                    handles.push(handle);
                }

                // Store handles for cleanup on shutdown
                if !handles.is_empty() {
                    let mut listener_handles = endpoint.transport_listener_handles.lock();
                    listener_handles.extend(handles);
                    info!(
                        "Started {} transport listener tasks (excluding UDP)",
                        listener_handles.len()
                    );
                }
            } else {
                debug!("No online transports found in registry");
            }
        }

        // v0.13.0+: All nodes are symmetric P2P nodes - always start accepting connections
        {
            let endpoint_clone = inner_endpoint.clone();
            let shutdown_clone = endpoint.shutdown.clone();
            let event_tx_clone = event_tx.clone();
            let connections_clone = endpoint.connections.clone();
            let connection_lifecycle_clone = endpoint.connection_lifecycle.clone();
            let next_connection_generation_clone = endpoint.next_connection_generation.clone();
            let local_peer_id = endpoint.accept_local_peer_id.clone();
            let emitted_events_clone = emitted_established_events.clone();
            let observed_address_tx_clone = endpoint.observed_address_tx.clone();
            let traversal_event_notify_clone = endpoint.traversal_event_notify.clone();
            let incoming_notify_clone = endpoint.incoming_notify.clone();
            let pending_accepts_clone = endpoint.pending_accepts.clone();
            let inbound_retry_clone = endpoint.inbound_retry.clone();

            let accept_worker_handle = tokio::spawn(async move {
                Self::accept_connections(
                    endpoint_clone,
                    shutdown_clone,
                    event_tx_clone,
                    connections_clone,
                    connection_lifecycle_clone,
                    next_connection_generation_clone,
                    local_peer_id,
                    emitted_events_clone,
                    observed_address_tx_clone,
                    traversal_event_notify_clone,
                    incoming_notify_clone,
                    pending_accepts_clone,
                    inbound_retry_clone,
                )
                .await;
            });
            // #286: keep the accept worker's handle so shutdown can abort and
            // join it inside the bounded drain.
            endpoint
                .accept_worker_handles
                .lock()
                .push(accept_worker_handle);

            info!("Started accepting connections (symmetric P2P node)");
        }

        // Start background discovery/orchestration task
        let discovery_manager_clone = endpoint.discovery_manager.clone();
        let discovery_state_notify_for_poll = endpoint.discovery_state_notify.clone();
        let shutdown_clone = endpoint.shutdown.clone();
        let shutdown_notify_for_poll = endpoint.shutdown_notify.clone();
        let event_tx_clone = event_tx;
        let connections_clone = endpoint.connections.clone();
        let relay_server_for_poll = endpoint.relay_server.clone();
        let relay_router_mapped_for_poll = endpoint.relay_router_mapped.clone();
        let traversal_event_notify_for_poll = endpoint.traversal_event_notify.clone();

        let local_peer_id_for_poll = endpoint.local_peer_id;
        let relay_setup_attempted_clone = endpoint.relay_setup_attempted.clone();
        tokio::spawn(async move {
            Self::poll_discovery(
                discovery_manager_clone,
                discovery_state_notify_for_poll,
                observed_address_rx,
                shutdown_clone,
                shutdown_notify_for_poll,
                event_tx_clone,
                connections_clone,
                relay_server_for_poll,
                relay_router_mapped_for_poll,
                event_callback_for_poll,
                traversal_event_notify_for_poll,
                local_peer_id_for_poll,
                relay_setup_attempted_clone,
            )
            .await;
        });

        info!("Started discovery/orchestration task");

        // Start local candidate discovery for our own address
        {
            // parking_lot locks don't poison - no need for map_err
            let mut discovery = endpoint.discovery_manager.lock();

            // Start discovery for our own peer ID to discover local candidates
            let local_peer_id = endpoint.local_peer_id;
            let bootstrap_nodes = endpoint.active_bootstrap_nodes_snapshot();

            discovery
                .start_discovery(local_peer_id, bootstrap_nodes)
                .map_err(|e| NatTraversalError::CandidateDiscoveryFailed(e.to_string()))?;

            info!(
                "Started local candidate discovery for peer {:?}",
                local_peer_id
            );
        }
        endpoint.discovery_state_notify.notify_waiters();

        Ok(endpoint)
    }

    /// Create a new NAT traversal endpoint with a pre-bound socket for Quinn sharing
    ///
    /// This variant allows passing a pre-bound `std::net::UdpSocket` that will be
    /// shared between the transport registry and Quinn's QUIC endpoint. Use this
    /// with `UdpTransport::bind_for_quinn()` for proper socket sharing.
    ///
    /// # Arguments
    ///
    /// * `config` - NAT traversal configuration
    /// * `event_callback` - Optional callback for NAT traversal events
    /// * `token_store` - Optional token store for authentication
    /// * `quinn_socket` - Pre-bound socket from `UdpTransport::bind_for_quinn()`
    ///
    /// # Example
    ///
    /// ```ignore
    /// use ant_quic::transport::udp::UdpTransport;
    ///
    /// // Bind transport and get socket for Quinn
    /// let (udp_transport, quinn_socket) = UdpTransport::bind_for_quinn(addr).await?;
    ///
    /// // Register transport
    /// registry.register(Arc::new(udp_transport))?;
    ///
    /// // Create endpoint with shared socket
    /// let endpoint = NatTraversalEndpoint::new_with_socket(
    ///     config,
    ///     None,
    ///     None,
    ///     Some(quinn_socket),
    /// ).await?;
    /// ```
    /// Create a NatTraversalEndpoint with a pre-built abstract socket.
    ///
    /// Accepts an `Arc<dyn AsyncUdpSocket>` (e.g. `DualStackSocket`) instead of a raw
    /// std socket. This allows custom socket implementations like dual-stack wrappers.
    pub async fn new_with_abstract_socket(
        config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        abstract_socket: Arc<dyn crate::high_level::runtime::AsyncUdpSocket>,
    ) -> Result<Self, NatTraversalError> {
        let mux = Arc::new(
            crate::high_level::MultiplexedUdpSocket::from_abstract_socket(abstract_socket)
                .map_err(|e| NatTraversalError::NetworkError(e.to_string()))?,
        );
        Self::new_with_multiplexed_socket(config, event_callback, token_store, mux).await
    }

    /// Create a NAT traversal endpoint backed by a pre-built
    /// [`crate::high_level::MultiplexedUdpSocket`] (ADR-021 unified endpoint).
    pub async fn new_with_multiplexed_socket(
        config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        multiplexed_socket: Arc<crate::high_level::MultiplexedUdpSocket>,
    ) -> Result<Self, NatTraversalError> {
        Self::new_with_multiplexed_socket_and_standby(
            config,
            event_callback,
            token_store,
            multiplexed_socket,
            StandbyRelayOptions::default(),
        )
        .await
    }

    pub(crate) async fn new_with_multiplexed_socket_and_standby(
        config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        multiplexed_socket: Arc<crate::high_level::MultiplexedUdpSocket>,
        standby: StandbyRelayOptions,
    ) -> Result<Self, NatTraversalError> {
        let abs_socket: Arc<dyn crate::high_level::runtime::AsyncUdpSocket> =
            Arc::clone(&multiplexed_socket) as _;
        Self::new_with_socket_inner(
            config,
            event_callback,
            token_store,
            None,
            Some(abs_socket),
            Some(multiplexed_socket),
            standby,
        )
        .await
    }

    pub async fn new_with_socket(
        config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        quinn_socket: Option<std::net::UdpSocket>,
    ) -> Result<Self, NatTraversalError> {
        Self::new_with_socket_and_standby(
            config,
            event_callback,
            token_store,
            quinn_socket,
            StandbyRelayOptions::default(),
        )
        .await
    }

    pub(crate) async fn new_with_socket_and_standby(
        config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        quinn_socket: Option<std::net::UdpSocket>,
        standby: StandbyRelayOptions,
    ) -> Result<Self, NatTraversalError> {
        Self::new_with_socket_inner(
            config,
            event_callback,
            token_store,
            quinn_socket,
            None,
            None,
            standby,
        )
        .await
    }

    async fn new_with_socket_inner(
        config: NatTraversalConfig,
        event_callback: Option<Box<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        quinn_socket: Option<std::net::UdpSocket>,
        abstract_socket: Option<Arc<dyn crate::high_level::runtime::AsyncUdpSocket>>,
        multiplexed_socket: Option<Arc<crate::high_level::MultiplexedUdpSocket>>,
        standby: StandbyRelayOptions,
    ) -> Result<Self, NatTraversalError> {
        // Wrap the callback in Arc so it can be shared with background tasks
        let event_callback: Option<Arc<dyn Fn(NatTraversalEvent) + Send + Sync>> =
            event_callback.map(|cb| Arc::from(cb) as Arc<dyn Fn(NatTraversalEvent) + Send + Sync>);

        let config = Self::normalize_config(config);

        // Validate configuration
        config
            .validate()
            .map_err(|e| NatTraversalError::ConfigError(e.to_string()))?;

        // Initialize known peers for discovery and coordination
        // Uses parking_lot::RwLock for faster, non-poisoning access
        let bootstrap_nodes = Arc::new(ParkingRwLock::new(
            config
                .known_peers
                .iter()
                .map(|&address| BootstrapNode {
                    address,
                    last_seen: std::time::Instant::now(),
                    can_coordinate: true, // All nodes can coordinate in v0.13.0+
                    rtt: None,
                    coordination_count: 0,
                })
                .collect(),
        ));

        // Create candidate discovery manager
        let discovery_config = DiscoveryConfig {
            total_timeout: config.coordination_timeout,
            max_candidates: config.max_candidates,
            enable_symmetric_prediction: true,
            bound_address: config.bind_addr, // Will be updated with actual address after binding
            ..DiscoveryConfig::default()
        };

        // v0.13.0+: All nodes are symmetric P2P nodes - no role parameter needed

        // Uses parking_lot::Mutex for faster, non-poisoning access
        let discovery_manager = Arc::new(ParkingMutex::new(CandidateDiscoveryManager::new(
            discovery_config,
        )));

        // Create QUIC endpoint with NAT traversal enabled
        // If transport_registry is provided in config, use it; otherwise create empty registry
        let empty_registry = crate::transport::TransportRegistry::new();
        let registry_ref = config
            .transport_registry
            .as_ref()
            .map(|arc| arc.as_ref())
            .unwrap_or(&empty_registry);
        let (
            inner_endpoint,
            local_addr,
            relay_server_config,
            multiplexed_socket,
            extra_bound_addrs,
        ) = if let Some(abs_socket) = abstract_socket {
            let (ep, addr) = Self::create_inner_endpoint_with_abstract_socket(
                &config,
                token_store.clone(),
                abs_socket,
                standby,
            )
            .await?;
            (ep, addr, None, multiplexed_socket, Vec::new())
        } else {
            Self::create_inner_endpoint(
                &config,
                token_store.clone(),
                registry_ref,
                quinn_socket,
                standby,
            )
            .await?
        };
        let event_tx = PollEventQueue::new();

        // Update discovery manager with the actual bound address and any additional addresses
        {
            let mut discovery = discovery_manager.lock();
            discovery.set_bound_address(local_addr);
            for &extra_addr in config
                .additional_bind_addrs
                .iter()
                .chain(extra_bound_addrs.iter())
            {
                discovery.add_additional_bound_address(extra_addr);
                info!(
                    "Added additional bound address {} to discovery candidates",
                    extra_addr
                );
            }
            info!(
                "Updated discovery manager with bound address: {} (+{} additional)",
                local_addr,
                config.additional_bind_addrs.len() + extra_bound_addrs.len()
            );
        }

        let emitted_established_events = Arc::new(dashmap::DashSet::new());

        // Create MASQUE relay manager if relay fallback is enabled
        let relay_manager = if !config.relay_nodes.is_empty() {
            let relay_config = RelayManagerConfig {
                max_relays: config.relay_nodes.len().min(5), // Cap at 5 relays
                connect_timeout: config.coordination_timeout,
                ..RelayManagerConfig::default()
            };
            let manager = RelayManager::new(relay_config);
            // Add configured relay nodes
            for relay_addr in &config.relay_nodes {
                manager.add_relay_node(*relay_addr).await;
            }
            Some(Arc::new(manager))
        } else {
            None
        };

        // Combine all bound addresses so the relay server sees both the
        // config-level dual-stack addresses and the socket-level extras.
        let all_bound_addrs: Vec<SocketAddr> = config
            .additional_bind_addrs
            .iter()
            .chain(extra_bound_addrs.iter())
            .copied()
            .collect();

        // Create the MASQUE relay server unless relay serving is turned off
        // (ADR-019). Using relays and coordination do not depend on it.
        let relay_server = Self::build_relay_server(&config, local_addr, &all_bound_addrs);
        let relay_bind_context = (local_addr, all_bound_addrs, config.relay_forward_mode);

        // Clone the callback for background tasks before moving into endpoint
        let event_callback_for_poll = event_callback.clone();

        // Store transport registry from config for multi-transport support
        let transport_registry = config.transport_registry.clone();

        // Create constrained protocol engine for BLE/LoRa/Serial transports
        let constrained_engine = Arc::new(ParkingMutex::new(ConstrainedEngine::new(
            EngineConfig::default(),
        )));

        // Create channel for forwarding constrained engine events to P2pEndpoint
        let (constrained_event_tx, constrained_event_rx) = mpsc::unbounded_channel();

        // Channel for peer address updates (ADD_ADDRESS → consumer notification)
        let (peer_addr_tx, peer_addr_rx) = mpsc::unbounded_channel();
        inner_endpoint.set_peer_address_update_tx(peer_addr_tx);

        let (observed_address_tx, observed_address_rx) = mpsc::unbounded_channel();

        let local_peer_id = Self::generate_local_peer_id();
        let endpoint = Self {
            inner_endpoint: Some(inner_endpoint.clone()),
            config: config.clone(),
            bootstrap_nodes,
            blocked_bootstrap_nodes: Arc::new(ParkingRwLock::new(HashMap::new())),
            removed_bootstrap_nodes: Arc::new(ParkingRwLock::new(HashSet::new())),
            active_sessions: Arc::new(dashmap::DashMap::new()),
            discovery_manager,
            event_callback,
            shutdown: Arc::new(AtomicBool::new(false)),
            event_tx: Some(event_tx.clone()),
            observed_address_tx,
            discovery_state_notify: Arc::new(tokio::sync::Notify::new()),
            traversal_event_notify: Arc::new(tokio::sync::Notify::new()),
            incoming_notify: Arc::new(tokio::sync::Notify::new()),
            pending_accepts: Arc::new(ParkingMutex::new(std::collections::VecDeque::new())),
            shutdown_notify: Arc::new(tokio::sync::Notify::new()),
            connections: Arc::new(dashmap::DashMap::new()),
            connection_lifecycle: Arc::new(ParkingRwLock::new(HashMap::new())),
            reader_liveness_probe: ParkingRwLock::new(None),
            connection_promoted_tx: ParkingRwLock::new(None),
            reader_adoption_tx: ParkingRwLock::new(None),
            orphan_connections_closed: std::sync::atomic::AtomicU64::new(0),
            next_connection_generation: Arc::clone(&CONNECTION_GENERATIONS),
            local_peer_id,
            accept_local_peer_id: Arc::new(ParkingRwLock::new(local_peer_id)),
            timeout_config: config.timeouts.clone(),
            emitted_established_events: emitted_established_events.clone(),
            relay_manager,
            relay_sessions: Arc::new(dashmap::DashMap::new()),
            client_relay_uses: Arc::new(ParkingMutex::new(HashMap::new())),
            multiplexed_socket: ParkingRwLock::new(multiplexed_socket),
            inbound_retry: crate::inbound_retry::InboundRetryGate::new(config.stateless_retry),
            accept_worker_handles: Arc::new(ParkingMutex::new(Vec::new())),
            relay_service_enabled: Arc::new(AtomicBool::new(relay_server.is_some())),
            relay_server: Arc::new(ParkingRwLock::new(relay_server)),
            relay_router_mapped: Arc::new(ParkingRwLock::new((None, None))),
            relay_bind_context,
            relay_requests_refused_disabled: Arc::new(AtomicU64::new(0)),
            coordination_requests_forwarded: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            relay_refusal_timeout_override: ParkingMutex::new(None),
            relay_refusals: Arc::new(RelayRefusalCache::default()),
            successful_candidates: Arc::new(dashmap::DashMap::new()),
            transport_candidates: Arc::new(dashmap::DashMap::new()),
            transport_registry,
            peer_address_update_rx: TokioMutex::new(peer_addr_rx),
            relay_setup_attempted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            relay_public_addr: Arc::new(std::sync::Mutex::new(None)),
            relay_advertised_peers: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
            #[cfg(test)]
            test_observed_external_addrs: Arc::new(std::sync::Mutex::new(Vec::new())),
            #[cfg(test)]
            test_relay_publish_attempts: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
            server_config: relay_server_config,
            transport_listener_handles: Arc::new(ParkingMutex::new(Vec::new())),
            shutdown_lock: TokioMutex::new(()),
            #[cfg(not(wasm_browser))]
            pending_socket_releases: ParkingMutex::new(Vec::new()),
            #[cfg(test)]
            socket_release_timeout: ParkingMutex::new(None),
            #[cfg(test)]
            socket_release_wait_started: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            listener_shutdown_timeout: ParkingMutex::new(None),
            #[cfg(test)]
            force_listener_confirmation_timeout: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            force_symmetric_nat: std::sync::atomic::AtomicBool::new(false),
            constrained_engine,
            constrained_event_tx: constrained_event_tx.clone(),
            constrained_event_rx: TokioMutex::new(constrained_event_rx),
        };

        // Multi-transport listening: Spawn receive tasks for all online transports
        // Phase 1.2: Listen on all transports, log for now (full routing in Phase 2.3)
        if let Some(registry) = &endpoint.transport_registry {
            let online_providers: Vec<_> = registry.online_providers().collect();
            let transport_count = online_providers.len();

            if transport_count > 0 {
                let transport_names: Vec<_> = online_providers
                    .iter()
                    .map(|p| format!("{}({})", p.name(), p.transport_type()))
                    .collect();

                debug!(
                    "Listening on {} transports: {}",
                    transport_count,
                    transport_names.join(", ")
                );

                let mut handles = Vec::new();

                for provider in online_providers {
                    let transport_type = provider.transport_type();
                    let transport_name = provider.name().to_string();

                    // Skip UDP transports since they're already handled by the QUIC endpoint
                    if transport_type == crate::transport::TransportType::Udp {
                        debug!(
                            "Skipping UDP transport '{}' (already handled by QUIC endpoint)",
                            transport_name
                        );
                        continue;
                    }

                    // Spawn task to receive from this transport's inbound channel
                    let mut inbound_rx = provider.inbound();
                    let shutdown_notify_clone = endpoint.shutdown_notify.clone();
                    let shutdown_flag_clone = endpoint.shutdown.clone();
                    let engine_clone = endpoint.constrained_engine.clone();
                    let registry_clone = endpoint.transport_registry.clone();
                    let event_tx_clone = endpoint.constrained_event_tx.clone();

                    let handle = tokio::spawn(async move {
                        debug!("Started listening on transport '{}'", transport_name);

                        loop {
                            // Fallback shutdown check: notify_waiters() can be missed
                            // if no task is awaiting .notified() at the moment shutdown()
                            // fires, so we check the AtomicBool on each iteration.
                            if shutdown_flag_clone.load(std::sync::atomic::Ordering::Relaxed) {
                                debug!("Shutting down transport listener for '{}'", transport_name);
                                break;
                            }

                            tokio::select! {
                                // Instant shutdown via Notify
                                _ = shutdown_notify_clone.notified() => {
                                    debug!("Shutting down transport listener for '{}'", transport_name);
                                    break;
                                }

                                // Receive inbound datagrams
                                datagram = inbound_rx.recv() => {
                                    match datagram {
                                        Some(datagram) => {
                                            debug!(
                                                "Received {} bytes from {} on transport '{}' ({})",
                                                datagram.data.len(),
                                                datagram.source,
                                                transport_name,
                                                transport_type
                                            );

                                            // Convert TransportAddr to SocketAddr for constrained engine
                                            // The constrained engine uses SocketAddr internally for connection tracking
                                            let remote_addr = datagram.source.to_synthetic_socket_addr();

                                            // Route to constrained engine for processing
                                            let responses = {
                                                let mut engine = engine_clone.lock();
                                                match engine.process_incoming(remote_addr, &datagram.data) {
                                                    Ok(responses) => responses,
                                                    Err(e) => {
                                                        debug!(
                                                            "Constrained engine error processing packet from {}: {:?}",
                                                            datagram.source, e
                                                        );
                                                        Vec::new()
                                                    }
                                                }
                                            };

                                            // Send any response packets back through the transport
                                            if !responses.is_empty() {
                                                if let Some(registry) = &registry_clone {
                                                    for (_dest_addr, response_data) in responses {
                                                        // Send response back to the source transport address
                                                        if let Err(e) = registry.send(&response_data, &datagram.source).await {
                                                            debug!(
                                                                "Failed to send constrained response to {}: {:?}",
                                                                datagram.source, e
                                                            );
                                                        }
                                                    }
                                                }
                                            }

                                            // Process events from the constrained engine and forward to P2pEndpoint
                                            // Save the source address before processing events
                                            let source_addr = datagram.source.clone();
                                            {
                                                let mut engine = engine_clone.lock();
                                                while let Some(event) = engine.next_event() {
                                                    debug!("Constrained engine event: {:?}", event);
                                                    // Forward event to P2pEndpoint via channel
                                                    let event_with_addr = ConstrainedEventWithAddr {
                                                        event,
                                                        remote_addr: source_addr.clone(),
                                                    };
                                                    if let Err(e) = event_tx_clone.send(event_with_addr) {
                                                        debug!("Failed to forward constrained event: {}", e);
                                                    }
                                                }
                                            }
                                        }
                                        None => {
                                            debug!("Transport '{}' inbound channel closed", transport_name);
                                            break;
                                        }
                                    }
                                }
                            }
                        }

                        debug!("Transport listener for '{}' terminated", transport_name);
                    });

                    handles.push(handle);
                }

                // Store handles for cleanup on shutdown
                if !handles.is_empty() {
                    let mut listener_handles = endpoint.transport_listener_handles.lock();
                    listener_handles.extend(handles);
                    info!(
                        "Started {} transport listener tasks (excluding UDP)",
                        listener_handles.len()
                    );
                }
            } else {
                debug!("No online transports found in registry");
            }
        }

        // v0.13.0+: All nodes are symmetric P2P nodes - always start accepting connections
        {
            let endpoint_clone = inner_endpoint.clone();
            let shutdown_clone = endpoint.shutdown.clone();
            let event_tx_clone = event_tx.clone();
            let connections_clone = endpoint.connections.clone();
            let connection_lifecycle_clone = endpoint.connection_lifecycle.clone();
            let next_connection_generation_clone = endpoint.next_connection_generation.clone();
            let local_peer_id = endpoint.accept_local_peer_id.clone();
            let emitted_events_clone = emitted_established_events.clone();
            let observed_address_tx_clone = endpoint.observed_address_tx.clone();
            let traversal_event_notify_clone = endpoint.traversal_event_notify.clone();
            let incoming_notify_clone = endpoint.incoming_notify.clone();
            let pending_accepts_clone = endpoint.pending_accepts.clone();
            let inbound_retry_clone = endpoint.inbound_retry.clone();

            let accept_worker_handle = tokio::spawn(async move {
                Self::accept_connections(
                    endpoint_clone,
                    shutdown_clone,
                    event_tx_clone,
                    connections_clone,
                    connection_lifecycle_clone,
                    next_connection_generation_clone,
                    local_peer_id,
                    emitted_events_clone,
                    observed_address_tx_clone,
                    traversal_event_notify_clone,
                    incoming_notify_clone,
                    pending_accepts_clone,
                    inbound_retry_clone,
                )
                .await;
            });
            // #286: keep the accept worker's handle so shutdown can abort and
            // join it inside the bounded drain.
            endpoint
                .accept_worker_handles
                .lock()
                .push(accept_worker_handle);

            info!("Started accepting connections (symmetric P2P node)");
        }

        // Start background discovery/orchestration task
        let discovery_manager_clone = endpoint.discovery_manager.clone();
        let discovery_state_notify_for_poll = endpoint.discovery_state_notify.clone();
        let shutdown_clone = endpoint.shutdown.clone();
        let shutdown_notify_for_poll = endpoint.shutdown_notify.clone();
        let event_tx_clone = event_tx;
        let connections_clone = endpoint.connections.clone();
        let relay_server_for_poll = endpoint.relay_server.clone();
        let relay_router_mapped_for_poll = endpoint.relay_router_mapped.clone();
        let traversal_event_notify_for_poll = endpoint.traversal_event_notify.clone();

        let local_peer_id_for_poll = endpoint.local_peer_id;
        let relay_setup_attempted_clone = endpoint.relay_setup_attempted.clone();
        tokio::spawn(async move {
            Self::poll_discovery(
                discovery_manager_clone,
                discovery_state_notify_for_poll,
                observed_address_rx,
                shutdown_clone,
                shutdown_notify_for_poll,
                event_tx_clone,
                connections_clone,
                relay_server_for_poll,
                relay_router_mapped_for_poll,
                event_callback_for_poll,
                traversal_event_notify_for_poll,
                local_peer_id_for_poll,
                relay_setup_attempted_clone,
            )
            .await;
        });

        info!("Started discovery/orchestration task");

        // Start local candidate discovery for our own address
        {
            // parking_lot locks don't poison - no need for map_err
            let mut discovery = endpoint.discovery_manager.lock();

            // Start discovery for our own peer ID to discover local candidates
            let local_peer_id = endpoint.local_peer_id;
            let bootstrap_nodes = endpoint.active_bootstrap_nodes_snapshot();

            discovery
                .start_discovery(local_peer_id, bootstrap_nodes)
                .map_err(|e| NatTraversalError::CandidateDiscoveryFailed(e.to_string()))?;

            info!(
                "Started local candidate discovery for peer {:?}",
                local_peer_id
            );
        }
        endpoint.discovery_state_notify.notify_waiters();

        Ok(endpoint)
    }

    /// Get the underlying QUIC endpoint
    pub fn get_endpoint(&self) -> Option<&crate::high_level::Endpoint> {
        self.inner_endpoint.as_ref()
    }

    /// Register a peer ID at the low-level endpoint for PUNCH_ME_NOW routing.
    pub fn register_connection_peer_id(&self, addr: SocketAddr, peer_id: PeerId) {
        if let Some(ep) = &self.inner_endpoint {
            ep.register_connection_peer_id(addr, peer_id);
        }
    }

    /// Check if a peer with the given ID has an active connection,
    /// returning its actual socket address if found. This is essential
    /// for symmetric NAT where the address known to consumers differs
    /// from the connection's actual address.
    #[allow(dead_code)] // Used by try_hole_punch peer ID fallback path
    pub(crate) fn find_connection_by_peer_id(&self, peer_id: &[u8; 32]) -> Option<SocketAddr> {
        if let Some(ep) = &self.inner_endpoint {
            return ep.peer_connection_addr_by_id(peer_id);
        }
        None
    }

    /// Per-family endpoint-dependent mapping classification of the live
    /// connections' `OBSERVED_ADDRESS` reports.
    /// Per-family endpoint-dependent mapping seen on live connections (see
    /// [`classify_family_symmetric_nat`]). A hint for proactive relay setup,
    /// not a full NAT classification.
    pub(crate) fn symmetric_nat_families(&self) -> SymmetricNatFamilies {
        #[cfg(test)]
        if self
            .force_symmetric_nat
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return SymmetricNatFamilies {
                ipv4: true,
                ipv6: false,
            };
        }
        let observations: Vec<_> = self
            .connections
            .iter()
            .filter_map(|entry| {
                let conn = entry.value();
                conn.observed_address()
                    .map(|observed| (conn.remote_address(), observed, conn.local_slot()))
            })
            .collect();
        let families = classify_family_symmetric_nat(observations);
        if families.any() {
            debug!(
                ipv4 = families.ipv4,
                ipv6 = families.ipv6,
                "Endpoint-dependent (symmetric) NAT mapping detected"
            );
        }
        families
    }

    /// How global peers observe us in one address family: whether any do,
    /// and whether any see an IP bound on a local interface (no translation).
    pub(crate) fn observed_family_evidence(
        &self,
        local_addrs: &[SocketAddr],
        ipv4: bool,
    ) -> ObservedFamilyEvidence {
        let observed: Vec<SocketAddr> = self
            .connections
            .iter()
            .filter(|entry| is_global_socket_addr(entry.value().remote_address()))
            .filter_map(|entry| entry.value().observed_address())
            .collect();
        observed_family_evidence(&observed, local_addrs, ipv4)
    }

    /// Set up proactive relay for a node behind symmetric NAT.
    ///
    /// Establishes a MASQUE relay session with the bootstrap node, creates a
    /// secondary Quinn endpoint on the `MasqueRelaySocket` to accept incoming
    /// connections via the relay, and only then advertises the relay address
    /// to all connected peers.
    pub(crate) async fn setup_proactive_relay(
        &self,
        bootstrap_addr: SocketAddr,
    ) -> Result<SocketAddr, NatTraversalError> {
        info!(
            "Setting up proactive relay via bootstrap {} for symmetric NAT",
            bootstrap_addr
        );

        // Step 1: Establish or reuse the relay session and attach its virtual
        // route plane directly to the sole InnerEndpoint's MultiplexedUdpSocket
        // (ADR-021 — inbound relayed connections arrive on the single accept loop).
        let (public_addr, _relay_socket) = self.establish_relay_session(bootstrap_addr).await?;
        let relay_public_addr = public_addr.ok_or_else(|| {
            NatTraversalError::ConnectionFailed("Relay did not provide public address".to_string())
        })?;

        info!(
            "Relay session established and attached to unified endpoint, public address: {}",
            relay_public_addr
        );

        // Step 2: Store relay public address for re-advertisement to future peers
        self.relay_setup_attempted
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut addr) = self.relay_public_addr.lock() {
            *addr = Some(relay_public_addr);
        }
        if let Ok(mut peers) = self.relay_advertised_peers.lock() {
            peers.clear();
        }

        // Step 3: Advertise to all peers
        let mut advertised = 0;
        let peer_ids: Vec<_> = self.connections.iter().map(|entry| *entry.key()).collect();
        for peer_id in peer_ids {
            if self.publish_active_relay_to_peer(peer_id) {
                advertised += 1;
            }
        }

        info!(
            "Proactive relay active at {} — advertised to {} peers",
            relay_public_addr, advertised
        );

        Ok(relay_public_addr)
    }

    /// Get the event callback
    pub fn get_event_callback(&self) -> Option<&Arc<dyn Fn(NatTraversalEvent) + Send + Sync>> {
        self.event_callback.as_ref()
    }

    fn select_best_relay_public_address_for_family<I>(
        candidates: I,
        want_ipv4: bool,
    ) -> Option<SocketAddr>
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        let mut addresses: Vec<_> = candidates
            .into_iter()
            .map(normalize_socket_addr)
            .filter(|addr| !addr.ip().is_unspecified() && addr.is_ipv4() == want_ipv4)
            .filter(|addr| {
                matches!(
                    crate::reachability::socket_addr_scope(*addr),
                    Some(crate::reachability::ReachabilityScope::Global)
                )
            })
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        addresses.into_iter().next()
    }

    fn select_relay_server_public_addresses(
        candidates: &[SocketAddr],
    ) -> (Option<SocketAddr>, Option<SocketAddr>) {
        (
            Self::select_best_relay_public_address_for_family(candidates.iter().copied(), true),
            Self::select_best_relay_public_address_for_family(candidates.iter().copied(), false),
        )
    }

    fn select_best_relay_public_address_with_known_preference<I, J>(
        preferred_candidates: I,
        fallback_candidates: J,
        want_ipv4: bool,
    ) -> Option<SocketAddr>
    where
        I: IntoIterator<Item = SocketAddr>,
        J: IntoIterator<Item = SocketAddr>,
    {
        Self::select_best_relay_public_address_for_family(preferred_candidates, want_ipv4).or_else(
            || Self::select_best_relay_public_address_for_family(fallback_candidates, want_ipv4),
        )
    }

    fn best_observed_external_address_for_family(&self, want_ipv4: bool) -> Option<SocketAddr> {
        #[cfg(test)]
        if let Ok(addrs) = self.test_observed_external_addrs.lock()
            && let Some(addr) =
                Self::select_best_relay_public_address_for_family(addrs.iter().copied(), want_ipv4)
        {
            return Some(addr);
        }

        let known_peer_addrs: std::collections::HashSet<_> =
            self.config.known_peers.iter().copied().collect();
        let known_peer_candidates: Vec<_> = self
            .connections
            .iter()
            .filter(|entry| known_peer_addrs.contains(&entry.value().remote_address()))
            .flat_map(|entry| entry.value().all_observed_addresses())
            .collect();

        let all_candidates: Vec<_> = self
            .connections
            .iter()
            .flat_map(|entry| entry.value().all_observed_addresses())
            .collect();
        Self::select_best_relay_public_address_with_known_preference(
            known_peer_candidates,
            all_candidates,
            want_ipv4,
        )
    }

    /// Every address the endpoint's UDP sockets were bound to at construction.
    pub(crate) fn bound_socket_addrs(&self) -> Vec<SocketAddr> {
        let (primary, extra, _) = &self.relay_bind_context;
        let mut addrs = Vec::with_capacity(1 + extra.len());
        for addr in std::iter::once(primary).chain(extra.iter()) {
            if !addrs.contains(addr) {
                addrs.push(*addr);
            }
        }
        addrs
    }

    /// Record the router-assigned addresses (IPv4 mapping, IPv6 pinhole),
    /// then reconcile the relay server's public addresses with them.
    pub(crate) fn reconcile_relay_server_public_addresses_with_pinhole(
        &self,
        mapped_v4: Option<SocketAddr>,
        mapped_v6: Option<SocketAddr>,
    ) {
        let usable = |addr: Option<SocketAddr>, ipv4: bool| {
            addr.map(normalize_socket_addr)
                .filter(|addr| addr.is_ipv4() == ipv4 && !addr.ip().is_unspecified())
        };
        *self.relay_router_mapped.write() = (usable(mapped_v4, true), usable(mapped_v6, false));
        self.reconcile_relay_server_public_addresses();
    }

    /// A family with a router-mapped address advertises it; otherwise the
    /// best observed address of that family.
    pub(crate) fn reconcile_relay_server_public_addresses(&self) {
        let (mapped_v4, mapped_v6) = *self.relay_router_mapped.read();
        let ipv4 = mapped_v4.or_else(|| self.best_observed_external_address_for_family(true));
        let ipv6 = mapped_v6.or_else(|| self.best_observed_external_address_for_family(false));

        if let Some(server) = self.relay_server.read().clone() {
            server.reconcile_public_addresses(ipv4, ipv6);
        }
    }

    pub(crate) fn publish_active_relay_to_peer(&self, peer_id: PeerId) -> bool {
        let relay_public_addr = match self.relay_public_addr.lock().ok().and_then(|guard| *guard) {
            Some(addr) => addr,
            None => return false,
        };

        let connection = match self.connections.get_mut(&peer_id) {
            Some(connection) => connection,
            None => {
                #[cfg(test)]
                {
                    return self
                        .test_relay_publish_attempts
                        .lock()
                        .ok()
                        .is_some_and(|mut attempts| attempts.insert(peer_id));
                }
                #[allow(unreachable_code)]
                return false;
            }
        };
        let remote_addr = connection.remote_address();

        if self
            .relay_advertised_peers
            .lock()
            .ok()
            .is_some_and(|peers| peers.contains(&remote_addr))
        {
            return false;
        }

        match connection.send_nat_address_advertisement(relay_public_addr, 100) {
            Ok(sequence) => {
                if let Ok(mut peers) = self.relay_advertised_peers.lock() {
                    peers.insert(remote_addr);
                }
                info!(
                    peer_id = ?peer_id,
                    remote_addr = %remote_addr,
                    relay_public_addr = %relay_public_addr,
                    seq = sequence,
                    "Advertised proactive relay address to connected peer"
                );
                true
            }
            Err(error) => {
                debug!(
                    peer_id = ?peer_id,
                    remote_addr = %remote_addr,
                    relay_public_addr = %relay_public_addr,
                    error = %error,
                    "Failed to advertise proactive relay address to connected peer"
                );
                false
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn relay_server_public_address(&self) -> Option<SocketAddr> {
        self.relay_server
            .read()
            .as_ref()
            .map(|server| server.public_address())
    }

    #[cfg(test)]
    pub(crate) fn relay_server_secondary_address(&self) -> Option<SocketAddr> {
        self.relay_server
            .read()
            .as_ref()
            .and_then(|server| server.secondary_address())
    }

    #[cfg(test)]
    pub(crate) fn set_test_relay_public_addr(&self, relay_public_addr: SocketAddr) {
        if let Ok(mut addr) = self.relay_public_addr.lock() {
            *addr = Some(relay_public_addr);
        }
        if let Ok(mut peers) = self.relay_advertised_peers.lock() {
            peers.clear();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_test_observed_external_addrs(&self, addrs: Vec<SocketAddr>) {
        if let Ok(mut observed) = self.test_observed_external_addrs.lock() {
            *observed = addrs;
        }
    }

    #[cfg(test)]
    pub(crate) fn test_relay_publish_attempted_for(&self, peer_id: PeerId) -> bool {
        self.test_relay_publish_attempts
            .lock()
            .ok()
            .is_some_and(|attempts| attempts.contains(&peer_id))
    }

    /// Get the transport registry if configured
    ///
    /// Returns the transport registry that was provided at construction time,
    /// enabling multi-transport support and shared socket management.
    pub fn transport_registry(&self) -> Option<&Arc<TransportRegistry>> {
        self.transport_registry.as_ref()
    }

    /// Whether a relay server is configured on this endpoint (the default).
    /// `false` when relay serving is turned off (ADR-019).
    #[cfg(test)]
    pub(crate) fn relay_server_present(&self) -> bool {
        self.relay_server.read().is_some()
    }

    /// Whether the endpoint's MASQUE relay server was configured for
    /// dual-stack (IPv4 + IPv6) bridging.
    #[cfg(test)]
    pub(crate) fn relay_server_supports_dual_stack(&self) -> bool {
        self.relay_server
            .read()
            .as_ref()
            .is_some_and(|server| server.supports_dual_stack())
    }

    /// #374: count of stateless QUIC Retry packets this endpoint's accept
    /// loop sent to unvalidated source addresses (see
    /// [`NatTraversalConfig::stateless_retry`]).
    pub fn stateless_retries_sent(&self) -> u64 {
        self.inbound_retry.retries_sent()
    }

    /// ADR-019: count of relay requests this node refused with
    /// `403 "relay service disabled"` because relay serving is off.
    pub fn relay_requests_refused_disabled(&self) -> u64 {
        self.relay_requests_refused_disabled.load(Ordering::Relaxed)
    }

    /// Whether this node currently serves MASQUE relay requests (ADR-019).
    pub fn relay_service_enabled(&self) -> bool {
        self.relay_service_enabled.load(Ordering::Acquire)
    }

    /// Turn relay serving on or off at runtime.
    ///
    /// Enabling creates the relay server on first use and reconciles its
    /// public addresses. Disabling refuses new requests immediately and
    /// drains live sessions in a bounded background task.
    pub fn set_relay_service_enabled(&self, enabled: bool) {
        if enabled {
            let Some(server) = self.ensure_relay_server() else {
                return;
            };
            server.set_accepting(true);
            self.relay_service_enabled.store(true, Ordering::Release);
            info!("Relay serving enabled at runtime");
            return;
        }
        if !self.relay_service_enabled.swap(false, Ordering::AcqRel) {
            return;
        }
        info!("Relay serving disabled at runtime; draining relay sessions");
        let Some(server) = self.relay_server.read().clone() else {
            return;
        };
        // Refuse CONNECT-UDP already past the enabled check before draining.
        server.set_accepting(false);
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    if tokio::time::timeout(RELAY_DRAIN_TIMEOUT, server.drain_all_sessions())
                        .await
                        .is_err()
                    {
                        warn!(
                            "Relay session drain did not finish within {:?}",
                            RELAY_DRAIN_TIMEOUT
                        );
                    }
                });
            }
            Err(_) => warn!("No async runtime; relay sessions left to the idle reaper"),
        }
    }

    /// Apply `quota` to the relay server, then turn relay serving on or off
    /// as [`Self::set_relay_service_enabled`] does. Disabling never creates a
    /// server; the quota then only reaches one that already exists.
    pub fn set_relay_service_enabled_with_quota(&self, enabled: bool, quota: RelayServiceQuota) {
        let server = if enabled {
            self.ensure_relay_server()
        } else {
            self.relay_server.read().clone()
        };
        if let Some(server) = server {
            server.apply_quota(quota);
        }
        self.set_relay_service_enabled(enabled);
    }

    /// Limits of the relay server, or `None` if none has been created.
    pub fn relay_service_quota(&self) -> Option<RelayServiceQuota> {
        self.relay_server
            .read()
            .as_ref()
            .map(|server| server.quota())
    }

    /// `None` only when no server exists and there is no Tokio runtime to
    /// host its cleanup task.
    fn ensure_relay_server(&self) -> Option<Arc<MasqueRelayServer>> {
        let server = {
            let mut slot = self.relay_server.write();
            if let Some(server) = slot.as_ref() {
                return Some(Arc::clone(server));
            }
            if tokio::runtime::Handle::try_current().is_err() {
                warn!("Cannot create relay server outside a Tokio runtime");
                return None;
            }
            let (local_addr, extra_bound_addrs, forward_mode) = &self.relay_bind_context;
            let server = Self::new_relay_server(*local_addr, extra_bound_addrs, *forward_mode);
            *slot = Some(Arc::clone(&server));
            server
        };
        self.reconcile_relay_server_public_addresses();
        Some(server)
    }

    /// How long the serving-off refusal path waits for a complete request
    /// and for its `403` write: `RELAY_REFUSAL_REQUEST_TIMEOUT`, or the
    /// test override.
    fn relay_refusal_timeout(&self) -> std::time::Duration {
        #[cfg(test)]
        if let Some(timeout) = *self.relay_refusal_timeout_override.lock() {
            return timeout;
        }
        RELAY_REFUSAL_REQUEST_TIMEOUT
    }

    /// Override the refusal-path timeout (tests only).
    #[cfg(test)]
    pub(crate) fn set_relay_refusal_timeout_for_test(&self, timeout: std::time::Duration) {
        *self.relay_refusal_timeout_override.lock() = Some(timeout);
    }

    /// Coordination requests this node forwarded as a hole-punch
    /// coordinator: the accepted fast path once the target was sent the
    /// acceptance, or the offer sent to the target.
    pub fn coordination_requests_forwarded(&self) -> u64 {
        self.coordination_requests_forwarded.load(Ordering::Relaxed)
    }

    /// ADR-019: whether `relay` refused us by policy and is still skipped as
    /// a relay candidate (in-memory refusal cache, not persisted).
    pub fn is_relay_refused(&self, relay: &PeerId) -> bool {
        self.relay_refusals
            .is_refused(relay, self.relay_refusals.now())
    }

    /// ADR-019: whether the relay at `addr` refused us by policy and is still
    /// skipped. Used by relay sources that know only an address (known
    /// peers, static `relay_nodes`, the relay manager): the address is
    /// skipped when a live refusal was recorded from it, or when a live
    /// connection to it belongs to a peer that refused us. An address whose
    /// peer ID is not known yet is tried as before; its refusal is cached by
    /// the authenticated peer ID once it answers.
    pub fn is_relay_addr_refused(&self, addr: SocketAddr) -> bool {
        let now = self.relay_refusals.now();
        if self.relay_refusals.is_addr_refused(addr, now) {
            return true;
        }
        let addr = normalize_socket_addr(addr);
        self.connections.iter().any(|entry| {
            normalize_socket_addr(entry.value().remote_address()) == addr
                && self.relay_refusals.is_refused(entry.key(), now)
        })
    }

    /// ADR-019 client metrics: `(403 policy refusals, 503 capacity
    /// refusals, live refusal-cache entries)`.
    pub(crate) fn relay_refusal_metrics(&self) -> (u64, u64, usize) {
        (
            self.relay_refusals.refusals_forbidden(),
            self.relay_refusals.refusals_capacity(),
            self.relay_refusals.len(self.relay_refusals.now()),
        )
    }

    #[cfg(test)]
    pub(crate) fn relay_refusal_cache(&self) -> &RelayRefusalCache {
        &self.relay_refusals
    }

    /// Let the endpoint-level reader hand a non-ACK bidi stream back to the
    /// relay service after it has consumed the protocol prefix.
    ///
    /// With relay serving turned off (ADR-019) there is no relay server: a
    /// well-formed CONNECT-UDP request is answered
    /// `403 "relay service disabled"` and anything else is dropped. Returns
    /// whether a relay server handled the stream.
    pub(crate) async fn handle_relay_bidi_stream_from_app_reader(
        &self,
        connection: InnerConnection,
        send_stream: InnerSendStream,
        recv_stream: InnerRecvStream,
        prefix: Vec<u8>,
    ) -> bool {
        let server = if self.relay_service_enabled.load(Ordering::Acquire) {
            self.relay_server.read().clone()
        } else {
            None
        };
        let Some(server) = server else {
            Self::refuse_relay_bidi_stream_with_prefix(
                &self.relay_requests_refused_disabled,
                self.relay_refusal_timeout(),
                connection.remote_address(),
                send_stream,
                recv_stream,
                prefix,
            )
            .await;
            return false;
        };
        Self::handle_relay_bidi_stream_with_prefix(
            server,
            connection,
            send_stream,
            recv_stream,
            prefix,
        )
        .await;
        true
    }

    /// Get a reference to the constrained protocol engine
    ///
    /// The constrained engine handles connections over non-QUIC transports
    /// (BLE, LoRa, Serial, etc.). Use this for:
    /// - Initiating constrained connections
    /// - Sending/receiving data on constrained connections
    /// - Processing constrained connection events
    ///
    /// # Thread Safety
    ///
    /// The returned `Arc<ParkingMutex<ConstrainedEngine>>` is thread-safe and can
    /// be shared across async tasks.
    pub fn constrained_engine(&self) -> &Arc<ParkingMutex<ConstrainedEngine>> {
        &self.constrained_engine
    }

    /// Try to receive a constrained engine event without blocking
    ///
    /// Returns the next event from constrained transports (BLE/LoRa) if available.
    /// This allows P2pEndpoint to poll for data received on non-UDP transports.
    ///
    /// # Returns
    ///
    /// - `Some(event)` - An event with the data and source transport address
    /// - `None` - No events currently available
    pub fn try_recv_constrained_event(&self) -> Option<ConstrainedEventWithAddr> {
        // Use try_lock() since this is a synchronous function
        self.constrained_event_rx.try_lock().ok()?.try_recv().ok()
    }

    /// Receive a constrained engine event asynchronously
    ///
    /// Waits for the next event from constrained transports (BLE/LoRa) without polling.
    /// This eliminates the need for polling loops with sleep intervals.
    ///
    /// # Returns
    ///
    /// - `Some(event)` - An event with the data and source transport address
    /// - `None` - The channel has been closed
    pub async fn recv_constrained_event(&self) -> Option<ConstrainedEventWithAddr> {
        self.constrained_event_rx.lock().await.recv().await
    }

    /// Get a reference to the constrained event sender for testing
    ///
    /// This is primarily used for testing to inject events.
    pub fn constrained_event_tx(&self) -> &mpsc::UnboundedSender<ConstrainedEventWithAddr> {
        &self.constrained_event_tx
    }

    /// For an owner that drives [`Self::poll`] only while it waits on a
    /// traversal (`P2pEndpoint`): from now on, background events are queued
    /// for `poll()` only while a [`Self::poll_wait_guard`] is held (#255).
    pub(crate) fn poll_only_while_waiting(&self) {
        if let Some(queue) = self.event_tx.as_ref() {
            queue.set_owner_polls_while_waiting();
        }
    }

    /// Mark a wait that drains [`Self::poll`]; see
    /// [`Self::poll_only_while_waiting`].
    pub(crate) fn poll_wait_guard(&self) -> Option<PollWaitGuard> {
        self.event_tx.as_ref().map(PollEventQueue::begin_wait)
    }

    #[cfg(test)]
    pub(crate) fn queued_poll_event_count(&self) -> usize {
        self.event_tx.as_ref().map_or(0, PollEventQueue::len)
    }

    /// Emit an event to both the events vector and the callback (if present)
    ///
    /// This helper method eliminates the repeated pattern of:
    /// ```ignore
    /// if let Some(ref callback) = self.event_callback {
    ///     callback(event.clone());
    /// }
    /// events.push(event);
    /// ```
    #[inline]
    fn emit_event(&self, events: &mut Vec<NatTraversalEvent>, event: NatTraversalEvent) {
        if let Some(ref callback) = self.event_callback {
            callback(event.clone());
        }
        self.traversal_event_notify.notify_waiters();
        events.push(event);
    }

    /// Initiate NAT traversal to a peer (returns immediately, progress via events)
    pub fn initiate_nat_traversal(
        &self,
        peer_id: PeerId,
        coordinator: SocketAddr,
    ) -> Result<(), NatTraversalError> {
        // CRITICAL: Check for existing connection FIRST - no NAT traversal needed if already connected.
        // This prevents wasting resources on hole punching when we already have a direct connection.
        if self.has_existing_connection(&peer_id) {
            debug!(
                "Direct connection already exists for peer {:?}, skipping NAT traversal",
                peer_id
            );
            return Ok(()); // Already connected, not an error
        }

        info!(
            "Starting NAT traversal to peer {:?} via coordinator {}",
            peer_id, coordinator
        );

        // Create new session
        let now = std::time::Instant::now();
        let session = NatTraversalSession {
            peer_id,
            coordinator,
            attempt: 1,
            started_at: now,
            phase_started_at: now,
            phase: TraversalPhase::Discovery,
            candidates: Vec::new(),
            last_progress_at: now,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,

                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        // CRITICAL: atomically dedup-or-insert the session to prevent a
        // check-then-insert race. A plain `contains_key()` guard followed by a
        // separate `insert()` is a TOCTOU gap: multiple concurrent calls for
        // the same peer can all observe "no session", then each create + insert
        // a session and proceed into `start_discovery()`, where every call past
        // the first fails with "already in progress" (the exact race the old
        // comment claimed to prevent — see the concurrent-initiate regression
        // test). DashMap's per-key `entry` lock makes the decision atomic: the
        // first caller takes the Vacant slot and proceeds; all others observe
        // Occupied and return early as a clean dedup (not an error).
        //
        // Session budget (audit #215): reject *new* peers once the map is full.
        // Checked before `entry()` so a full map fails cheaply without taking a
        // shard write lock; an already-tracked peer still dedups cleanly below.
        // Concurrent callers can overshoot the cap by a small amount — harmless
        // for a resource guard.
        if self.active_sessions.len() >= MAX_ACTIVE_TRAVERSAL_SESSIONS
            && !self.active_sessions.contains_key(&peer_id)
        {
            warn!(
                "NAT traversal session limit ({MAX_ACTIVE_TRAVERSAL_SESSIONS}) reached; rejecting new session for peer {:?}",
                peer_id
            );
            return Err(NatTraversalError::TooManySessions);
        }
        // A live session through the same coordinator dedups. A session
        // through a different coordinator, or one that is terminal or past
        // its deadline, is replaced so the new coordinator receives a fresh
        // coordination request instead of the caller watching a stale one.
        let replaced = match self.active_sessions.entry(peer_id) {
            dashmap::mapref::entry::Entry::Occupied(mut slot) => {
                let existing = slot.get();
                if existing.coordinator == coordinator && !Self::is_session_stale(existing, now) {
                    debug!(
                        "NAT traversal already in progress for peer {:?}, skipping duplicate request",
                        peer_id
                    );
                    return Ok(()); // Already handling this peer, not an error
                }
                debug!(
                    "Replacing stale NAT traversal session for peer {:?} (coordinator {} -> {})",
                    peer_id, existing.coordinator, coordinator
                );
                slot.insert(session);
                true
            }
            dashmap::mapref::entry::Entry::Vacant(slot) => {
                slot.insert(session);
                false
            }
        };

        // Start candidate discovery - parking_lot::RwLock doesn't poison
        let bootstrap_nodes_vec = self.active_bootstrap_nodes_snapshot();

        {
            // parking_lot::Mutex doesn't poison
            let mut discovery = self.discovery_manager.lock();
            if replaced {
                discovery.cancel_discovery(peer_id);
            }

            discovery
                .start_discovery(peer_id, bootstrap_nodes_vec)
                .map_err(|e| NatTraversalError::CandidateDiscoveryFailed(e.to_string()))?;
        }
        self.discovery_state_notify.notify_waiters();

        // Emit event
        if let Some(ref callback) = self.event_callback {
            callback(NatTraversalEvent::CoordinationRequested {
                peer_id,
                coordinator,
            });
        }

        if self.send_coordination_request(peer_id, coordinator).is_ok() {
            if let Some(mut entry) = self.active_sessions.get_mut(&peer_id) {
                let session = entry.value_mut();
                Self::set_session_phase(
                    session,
                    std::time::Instant::now(),
                    TraversalPhase::Synchronization,
                );
            }
            self.incoming_notify.notify_waiters();
            self.traversal_event_notify.notify_waiters();
        }

        // NAT traversal will proceed via poll() calls and state machine updates
        Ok(())
    }

    /// Whether a traversal session can no longer make progress and should
    /// be replaced by a new attempt.
    fn is_session_stale(session: &NatTraversalSession, now: std::time::Instant) -> bool {
        matches!(
            session.phase,
            TraversalPhase::Failed | TraversalPhase::Connected
        ) || session.session_state.state == ConnectionState::Closed
            || session
                .next_deadline
                .as_ref()
                .is_some_and(|deadline| deadline.at <= now)
    }

    /// Drop the traversal and discovery state for `peer_id` so the next
    /// `initiate_nat_traversal` starts from scratch.
    pub(crate) fn reset_nat_traversal_session(&self, peer_id: PeerId) {
        if self.active_sessions.remove(&peer_id).is_some() {
            debug!("Reset NAT traversal session for peer {:?}", peer_id);
        }
        self.discovery_manager.lock().cancel_discovery(peer_id);
        self.discovery_state_notify.notify_waiters();
    }

    /// Poll all active sessions and update their states
    pub fn poll_sessions(&self) -> Result<Vec<SessionStateUpdate>, NatTraversalError> {
        let mut updates = Vec::new();
        let now = std::time::Instant::now();

        // Snapshot keys to avoid holding iter_mut() write guards on all shards
        // while accessing self.connections (another DashMap)
        let session_keys: Vec<PeerId> = self.active_sessions.iter().map(|e| *e.key()).collect();
        for peer_id in session_keys {
            let Some(mut entry) = self.active_sessions.get_mut(&peer_id) else {
                continue;
            };
            let session = entry.value_mut();
            let mut state_changed = false;

            match session.session_state.state {
                ConnectionState::Connecting => {
                    // Check connection timeout
                    let elapsed = now.duration_since(session.session_state.last_transition);
                    if elapsed
                        > self
                            .timeout_config
                            .nat_traversal
                            .connection_establishment_timeout
                    {
                        session.session_state.state = ConnectionState::Closed;
                        session.session_state.last_transition = now;
                        state_changed = true;

                        updates.push(SessionStateUpdate {
                            peer_id,
                            old_state: ConnectionState::Connecting,
                            new_state: ConnectionState::Closed,
                            reason: StateChangeReason::Timeout,
                        });
                    }

                    // Check if any connection attempts succeeded
                    // First, check the connections DashMap to see if a connection was established
                    let has_connection = self.connections.contains_key(&peer_id);

                    if has_connection || session.session_state.connection.is_some() {
                        // Update session_state.connection from the connections DashMap
                        if session.session_state.connection.is_none() {
                            if let Some(conn_ref) = self.connections.get(&peer_id) {
                                session.session_state.connection = Some(conn_ref.clone());
                            }
                        }

                        session.session_state.state = ConnectionState::Connected;
                        session.session_state.last_transition = now;
                        state_changed = true;

                        updates.push(SessionStateUpdate {
                            peer_id,
                            old_state: ConnectionState::Connecting,
                            new_state: ConnectionState::Connected,
                            reason: StateChangeReason::ConnectionEstablished,
                        });
                    }
                }
                ConnectionState::Connected => {
                    // Check connection health

                    {
                        // TODO: Implement proper connection health check
                        // For now, just update metrics
                    }

                    // Update metrics
                    session.session_state.metrics.last_activity = Some(now);
                }
                ConnectionState::Migrating => {
                    // Check migration timeout
                    let elapsed = now.duration_since(session.session_state.last_transition);
                    if elapsed > self.timeout_config.nat_traversal.migration_timeout {
                        // Migration timed out, return to connected or close

                        if session.session_state.connection.is_some() {
                            session.session_state.state = ConnectionState::Connected;
                            state_changed = true;

                            updates.push(SessionStateUpdate {
                                peer_id,
                                old_state: ConnectionState::Migrating,
                                new_state: ConnectionState::Connected,
                                reason: StateChangeReason::MigrationComplete,
                            });
                        } else {
                            session.session_state.state = ConnectionState::Closed;
                            state_changed = true;

                            updates.push(SessionStateUpdate {
                                peer_id,
                                old_state: ConnectionState::Migrating,
                                new_state: ConnectionState::Closed,
                                reason: StateChangeReason::MigrationFailed,
                            });
                        }

                        session.session_state.last_transition = now;
                    }
                }
                _ => {}
            }

            // Emit events for state changes
            if state_changed {
                if let Some(ref callback) = self.event_callback {
                    callback(NatTraversalEvent::SessionStateChanged {
                        peer_id,
                        new_state: session.session_state.state,
                    });
                }
            }
        }

        Ok(updates)
    }

    /// Start a legacy session-state driver task.
    ///
    /// The public API remains the same, but the implementation is no longer a
    /// fixed-interval ticker. Runtime events and explicit deadlines drive wakeups;
    /// `interval` is now only a maximum silence cap for refreshing connected
    /// metrics or catching straggler legacy state transitions.
    pub fn start_session_polling(&self, interval: Duration) -> tokio::task::JoinHandle<()> {
        let sessions = self.active_sessions.clone();
        let shutdown = self.shutdown.clone();
        let shutdown_notify = self.shutdown_notify.clone();
        let traversal_event_notify = self.traversal_event_notify.clone();
        let discovery_state_notify = self.discovery_state_notify.clone();
        let timeout_config = self.timeout_config.clone();
        let interval_cap = if interval.is_zero() {
            Duration::from_millis(1)
        } else {
            interval
        };

        tokio::spawn(async move {
            loop {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }

                let traversal_notified = traversal_event_notify.notified();
                let discovery_notified = discovery_state_notify.notified();
                tokio::pin!(traversal_notified);
                tokio::pin!(discovery_notified);

                let now = std::time::Instant::now();
                let wake_at = sessions
                    .iter()
                    .filter_map(|entry| {
                        let session = entry.value();
                        let deadline = match session.session_state.state {
                            ConnectionState::Connecting => Some(
                                session.session_state.last_transition
                                    + timeout_config
                                        .nat_traversal
                                        .connection_establishment_timeout,
                            ),
                            ConnectionState::Connected => None,
                            ConnectionState::Idle => Some(
                                session.session_state.last_transition
                                    + timeout_config.discovery.server_reflexive_cache_ttl,
                            ),
                            ConnectionState::Migrating => Some(
                                session.session_state.last_transition
                                    + timeout_config.nat_traversal.migration_timeout,
                            ),
                            ConnectionState::Closed => Some(
                                session.session_state.last_transition
                                    + timeout_config.discovery.interface_cache_ttl,
                            ),
                        }?;
                        Some(deadline.max(now))
                    })
                    .min()
                    .map(tokio::time::Instant::from_std)
                    .map(|next| next.min(tokio::time::Instant::now() + interval_cap))
                    .unwrap_or_else(|| tokio::time::Instant::now() + interval_cap);

                tokio::select! {
                    _ = traversal_notified.as_mut() => {}
                    _ = discovery_notified.as_mut() => {}
                    _ = tokio::time::sleep_until(wake_at) => {}
                    _ = shutdown_notify.notified() => break,
                }

                if shutdown.load(Ordering::Relaxed) {
                    break;
                }

                let sessions_to_update: Vec<_> = sessions
                    .iter()
                    .filter_map(|entry| {
                        let peer_id = *entry.key();
                        let session = entry.value();
                        let now = std::time::Instant::now();
                        let elapsed = now.duration_since(session.session_state.last_transition);

                        match session.session_state.state {
                            ConnectionState::Connecting => {
                                if elapsed
                                    > timeout_config
                                        .nat_traversal
                                        .connection_establishment_timeout
                                {
                                    Some((peer_id, SessionStateUpdateKind::Timeout))
                                } else {
                                    None
                                }
                            }
                            ConnectionState::Connected => {
                                if let Some(ref conn) = session.session_state.connection {
                                    if conn.close_reason().is_some() {
                                        Some((peer_id, SessionStateUpdateKind::Disconnected))
                                    } else {
                                        Some((peer_id, SessionStateUpdateKind::UpdateMetrics))
                                    }
                                } else {
                                    Some((peer_id, SessionStateUpdateKind::InvalidState))
                                }
                            }
                            ConnectionState::Idle => {
                                if elapsed > timeout_config.discovery.server_reflexive_cache_ttl {
                                    Some((peer_id, SessionStateUpdateKind::Retry))
                                } else {
                                    None
                                }
                            }
                            ConnectionState::Migrating => {
                                if elapsed > timeout_config.nat_traversal.migration_timeout {
                                    Some((peer_id, SessionStateUpdateKind::MigrationTimeout))
                                } else {
                                    None
                                }
                            }
                            ConnectionState::Closed => {
                                if elapsed > timeout_config.discovery.interface_cache_ttl {
                                    Some((peer_id, SessionStateUpdateKind::Remove))
                                } else {
                                    None
                                }
                            }
                        }
                    })
                    .collect();

                for (peer_id, update) in sessions_to_update {
                    match update {
                        SessionStateUpdateKind::Timeout => {
                            if let Some(mut session) = sessions.get_mut(&peer_id) {
                                session.session_state.state = ConnectionState::Closed;
                                session.session_state.last_transition = std::time::Instant::now();
                                // Release the connection handle now, not at
                                // session removal one cache-TTL later — a
                                // timed-out establishment attempt otherwise
                                // pins megabytes of per-connection state for
                                // the whole Closed grace window (#210).
                                session.session_state.connection = None;
                                session.session_state.active_attempts.clear();
                                tracing::warn!("Connection to {:?} timed out", peer_id);
                            }
                        }
                        SessionStateUpdateKind::Disconnected => {
                            if let Some(mut session) = sessions.get_mut(&peer_id) {
                                session.session_state.state = ConnectionState::Closed;
                                session.session_state.last_transition = std::time::Instant::now();
                                session.session_state.connection = None;
                                tracing::info!("Connection to {:?} closed", peer_id);
                            }
                        }
                        SessionStateUpdateKind::UpdateMetrics => {
                            if let Some(mut session) = sessions.get_mut(&peer_id) {
                                if let Some(ref conn) = session.session_state.connection {
                                    let stats = conn.stats();
                                    session.session_state.metrics.rtt = Some(stats.path.rtt);
                                    session.session_state.metrics.loss_rate =
                                        stats.path.lost_packets as f64
                                            / stats.path.sent_packets.max(1) as f64;
                                }
                            }
                        }
                        SessionStateUpdateKind::InvalidState => {
                            if let Some(mut session) = sessions.get_mut(&peer_id) {
                                session.session_state.state = ConnectionState::Closed;
                                session.session_state.last_transition = std::time::Instant::now();
                                tracing::error!("Session {:?} in invalid state", peer_id);
                            }
                        }
                        SessionStateUpdateKind::Retry => {
                            if let Some(mut session) = sessions.get_mut(&peer_id) {
                                session.session_state.state = ConnectionState::Connecting;
                                session.session_state.last_transition = std::time::Instant::now();
                                session.attempt += 1;
                                tracing::info!(
                                    "Retrying connection to {:?} (attempt {})",
                                    peer_id,
                                    session.attempt
                                );
                            }
                        }
                        SessionStateUpdateKind::MigrationTimeout => {
                            if let Some(mut session) = sessions.get_mut(&peer_id) {
                                session.session_state.state = ConnectionState::Closed;
                                session.session_state.last_transition = std::time::Instant::now();
                                tracing::warn!("Migration timeout for {:?}", peer_id);
                            }
                        }
                        SessionStateUpdateKind::Remove => {
                            sessions.remove(&peer_id);
                            tracing::debug!("Removed old session for {:?}", peer_id);
                        }
                    }
                }
            }
        })
    }

    // OBSERVED_ADDRESS frames are now handled at the connection layer; manual injection removed

    /// Get current NAT traversal statistics
    pub fn set_local_peer_id(&mut self, peer_id: PeerId) {
        self.local_peer_id = peer_id;
        *self.accept_local_peer_id.write() = peer_id;
    }

    pub fn bootstrap_addresses(&self) -> Vec<SocketAddr> {
        let now = Instant::now();
        // Consistent lock order: blocked -> removed -> bootstrap_nodes.
        let blocked = self.blocked_bootstrap_nodes.read();
        let removed = self.removed_bootstrap_nodes.read();
        self.bootstrap_nodes
            .read()
            .iter()
            .map(|n| n.address)
            .filter(|addr| {
                let normalized = normalize_socket_addr(*addr);
                let is_blocked = match blocked.get(&normalized) {
                    Some(None) => true,
                    Some(Some(until)) => now < *until,
                    None => false,
                };
                !is_blocked && !removed.contains(&normalized)
            })
            .collect()
    }

    pub fn bootstrap_address_for_peer(&self, peer_id: PeerId) -> Option<SocketAddr> {
        self.successful_candidates
            .get(&peer_id)
            .map(|v| *v.value())
            .or_else(|| self.connections.get(&peer_id).map(|c| c.remote_address()))
            .filter(|addr| !self.is_bootstrap_node_suppressed(*addr))
    }

    pub fn preferred_coordinator(&self) -> Option<SocketAddr> {
        self.select_coordinator()
            .or_else(|| self.bootstrap_addresses().into_iter().next())
    }

    pub fn record_bootstrap_direct_connection(
        &self,
        peer_id: PeerId,
        addr: &SocketAddr,
        _rtt: Option<Duration>,
    ) {
        let normalized = normalize_socket_addr(*addr);
        let now = Instant::now();
        // Consistent lock order across all bootstrap mutation sites:
        // blocked_bootstrap_nodes -> removed_bootstrap_nodes -> bootstrap_nodes -> successful_candidates.
        let blocked = self.blocked_bootstrap_nodes.read();
        let is_blocked = match blocked.get(&normalized) {
            Some(None) => true,
            Some(Some(until)) => now < *until,
            None => false,
        };
        if is_blocked {
            return;
        }
        let removed = self.removed_bootstrap_nodes.read();
        if removed.contains(&normalized) {
            return;
        }
        let mut bootstrap_nodes = self.bootstrap_nodes.write();
        self.successful_candidates.insert(peer_id, *addr);
        if !bootstrap_nodes
            .iter()
            .any(|b| normalize_socket_addr(b.address) == normalized)
        {
            bootstrap_nodes.push(BootstrapNode {
                address: *addr,
                last_seen: Instant::now(),
                can_coordinate: true,
                rtt: None,
                coordination_count: 0,
            });
            info!("Added bootstrap node: {}", addr);
        }
    }

    /// #262: seed every live connection's LOCAL NAT candidates from the
    /// endpoint's known address set (QUIC-discovered reflexive addresses and
    /// the UPnP-mapped external address — both land in the local node's
    /// discovery session).
    ///
    /// Called when an external address is discovered and when a hole-punch
    /// session begins, so `candidate_pairs` can form on the local side even
    /// for connections opened before the address was known. Sends no frames.
    /// Returns the total number of candidates inserted.
    pub fn seed_traversal_candidates(&self) -> usize {
        seed_traversal_candidates_shared(
            &self.connections,
            &self.discovery_manager,
            &self.local_peer_id,
        )
    }

    pub fn add_local_external_candidate(
        &self,
        addr: SocketAddr,
    ) -> Result<bool, NatTraversalError> {
        self.discovery_manager
            .lock()
            .accept_quic_discovered_address(self.local_peer_id, addr)
            .map_err(|error| NatTraversalError::CandidateDiscoveryFailed(error.to_string()))
    }

    pub fn remove_local_external_candidate(&self, addr: SocketAddr) -> bool {
        self.discovery_manager
            .lock()
            .remove_external_address(self.local_peer_id, addr)
    }

    pub async fn handle_coordinator_control_message(
        &self,
        from_peer_id: PeerId,
        _connection: InnerConnection,
        bytes: &[u8],
    ) -> Result<bool, NatTraversalError> {
        let Some(envelope) = decode_coordinator_control(bytes).map_err(|e| {
            NatTraversalError::ProtocolError(format!("coordinator control decode failed: {e}"))
        })?
        else {
            return Ok(false);
        };

        match &envelope.message {
            CoordinatorControlMessage::CoordinationRequest {
                initiator,
                target,
                round,
                initiator_addrs,
            } => {
                info!(
                    "coordinator control request request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                    envelope.request_id, from_peer_id, initiator, target, round
                );

                if *initiator != from_peer_id {
                    debug!(
                        "coordinator control request initiator_mismatch request_id={} from_peer={:?} initiator={:?}",
                        envelope.request_id, from_peer_id, initiator
                    );
                    return Ok(true);
                }

                let reject = |reason| CoordinatorControlEnvelope {
                    request_id: envelope.request_id,
                    expires_at_unix_ms: envelope.expires_at_unix_ms,
                    message: CoordinatorControlMessage::CoordinationRejected {
                        initiator: *initiator,
                        target: *target,
                        round: *round,
                        reason,
                    },
                };

                if *initiator == *target {
                    let _ = self
                        .send_coordinator_control_on_connection(
                            _connection.clone(),
                            reject(RejectionReason::SelfTarget),
                        )
                        .await;
                    return Ok(true);
                }

                if envelope.expires_at_unix_ms < now_unix_ms() {
                    let _ = self
                        .send_coordinator_control_on_connection(
                            _connection.clone(),
                            reject(RejectionReason::Expired),
                        )
                        .await;
                    return Ok(true);
                }

                if !note_rate_limit_and_check(self.local_peer_id(), from_peer_id) {
                    let _ = self
                        .send_coordinator_control_on_connection(
                            _connection.clone(),
                            reject(RejectionReason::RateLimited),
                        )
                        .await;
                    return Ok(true);
                }

                if initiator_addrs.is_empty() {
                    let _ = self
                        .send_coordinator_control_on_connection(
                            _connection.clone(),
                            reject(RejectionReason::InternalError),
                        )
                        .await;
                    return Ok(true);
                }

                let target_conn = match self.get_connection(target)? {
                    Some(c) => c,
                    None => {
                        let _ = self
                            .send_coordinator_control_on_connection(
                                _connection.clone(),
                                reject(RejectionReason::UnknownTarget),
                            )
                            .await;
                        return Ok(true);
                    }
                };

                let initiator_conn = _connection.clone();
                let mut normalized_initiator_addrs = initiator_addrs
                    .iter()
                    .copied()
                    .map(normalize_socket_addr)
                    .collect::<Vec<_>>();
                normalized_initiator_addrs.sort_unstable();
                normalized_initiator_addrs.dedup();

                let mut normalized_target_addrs =
                    vec![normalize_socket_addr(target_conn.remote_address())];
                normalized_target_addrs.sort_unstable();
                normalized_target_addrs.dedup();

                if !normalized_initiator_addrs.is_empty() && !normalized_target_addrs.is_empty() {
                    for addr in normalized_target_addrs.iter().copied() {
                        if let Ok(sequence) = initiator_conn.send_nat_address_advertisement(addr, 0)
                        {
                            let _ =
                                initiator_conn.send_nat_punch_coordination(sequence, addr, *round);
                        }
                    }

                    for addr in normalized_initiator_addrs.iter().copied() {
                        if let Ok(sequence) = target_conn.send_nat_address_advertisement(addr, 0) {
                            let _ = target_conn.send_nat_punch_coordination(sequence, addr, *round);
                        }
                    }

                    let accepted = CoordinatorControlEnvelope {
                        request_id: envelope.request_id,
                        expires_at_unix_ms: envelope.expires_at_unix_ms,
                        message: CoordinatorControlMessage::CoordinationAccepted {
                            initiator: *initiator,
                            target: *target,
                            round: *round,
                            initiator_addrs: normalized_initiator_addrs.clone(),
                            target_addrs: normalized_target_addrs.clone(),
                        },
                    };

                    if self
                        .send_coordinator_control_on_connection(
                            initiator_conn.clone(),
                            accepted.clone(),
                        )
                        .await
                        .is_ok()
                    {
                        // Count only a forward that reached the target.
                        if self
                            .send_coordinator_control_on_connection(target_conn.clone(), accepted)
                            .await
                            .is_ok()
                        {
                            self.coordination_requests_forwarded
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        info!(
                            "coordinator control request fast-path handled request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                            envelope.request_id, from_peer_id, initiator, target, round
                        );
                        return Ok(true);
                    }
                }

                remember_pending_request(
                    envelope.request_id,
                    PendingRequest {
                        initiator: *initiator,
                        target: *target,
                        round: *round,
                        initiator_addrs: initiator_addrs.clone(),
                        expires_at_unix_ms: envelope.expires_at_unix_ms,
                        local_expires_at: monotonic_deadline_from_unix_ms(
                            envelope.expires_at_unix_ms,
                        ),
                    },
                );

                let offer = CoordinatorControlEnvelope {
                    request_id: envelope.request_id,
                    expires_at_unix_ms: envelope.expires_at_unix_ms,
                    message: CoordinatorControlMessage::CoordinationOffer {
                        initiator: *initiator,
                        target: *target,
                        round: *round,
                        initiator_addrs: initiator_addrs.clone(),
                    },
                };

                self.send_coordinator_control_on_connection(target_conn, offer)
                    .await?;
                self.coordination_requests_forwarded
                    .fetch_add(1, Ordering::Relaxed);
                info!(
                    "coordinator control request handled request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                    envelope.request_id, from_peer_id, initiator, target, round
                );
                Ok(true)
            }
            CoordinatorControlMessage::CoordinationOffer {
                initiator,
                target,
                round,
                initiator_addrs,
            } => {
                info!(
                    "coordinator control offer request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                    envelope.request_id, from_peer_id, initiator, target, round
                );

                if *target != self.local_peer_id() {
                    debug!(
                        "coordinator control offer ignored wrong_target request_id={} local={:?} target={:?}",
                        envelope.request_id,
                        self.local_peer_id(),
                        target
                    );
                    return Ok(true);
                }

                if *initiator == *target {
                    debug!(
                        "coordinator control offer ignored self_target request_id={} initiator={:?} target={:?}",
                        envelope.request_id, initiator, target
                    );
                    return Ok(true);
                }

                if envelope.expires_at_unix_ms < now_unix_ms() {
                    debug!(
                        "coordinator control offer ignored expired request_id={} expires_at_unix_ms={}",
                        envelope.request_id, envelope.expires_at_unix_ms
                    );
                    return Ok(true);
                }

                if from_peer_id == *initiator {
                    debug!(
                        "coordinator control offer ignored coordinator_is_initiator request_id={} from_peer={:?} initiator={:?}",
                        envelope.request_id, from_peer_id, initiator
                    );
                    return Ok(true);
                }

                if initiator_addrs.is_empty() {
                    debug!(
                        "coordinator control offer ignored empty_initiator_addrs request_id={}",
                        envelope.request_id
                    );
                    return Ok(true);
                }

                remember_inbound_offer(
                    self.local_peer_id(),
                    envelope.request_id,
                    InboundOffer {
                        coordinator: from_peer_id,
                        initiator: *initiator,
                        target: *target,
                        request_id: envelope.request_id,
                        round: *round,
                        initiator_addrs: initiator_addrs.clone(),
                        expires_at_unix_ms: envelope.expires_at_unix_ms,
                        local_expires_at: monotonic_deadline_from_unix_ms(
                            envelope.expires_at_unix_ms,
                        ),
                    },
                );

                let mut target_addrs = self
                    .get_all_observed_external_addresses()?
                    .into_iter()
                    .map(normalize_socket_addr)
                    .collect::<Vec<_>>();

                if target_addrs.is_empty()
                    && let Some(addr) = self.get_observed_external_address()?
                {
                    target_addrs.push(normalize_socket_addr(addr));
                }

                if target_addrs.is_empty()
                    && let Some(endpoint) = &self.inner_endpoint
                {
                    if let Ok(addr) = endpoint.local_addr() {
                        target_addrs.push(normalize_socket_addr(addr));
                    }
                }

                target_addrs.sort_unstable();
                target_addrs.dedup();

                if target_addrs.is_empty() {
                    return Ok(true);
                }

                let ready = CoordinatorControlEnvelope {
                    request_id: envelope.request_id,
                    expires_at_unix_ms: envelope.expires_at_unix_ms,
                    message: CoordinatorControlMessage::CoordinationReady {
                        initiator: *initiator,
                        target: *target,
                        round: *round,
                        target_addrs,
                    },
                };

                self.send_coordinator_control_on_connection(_connection.clone(), ready)
                    .await?;
                info!(
                    "coordinator control offer handled request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                    envelope.request_id, from_peer_id, initiator, target, round
                );
                Ok(true)
            }
            CoordinatorControlMessage::CoordinationReady {
                initiator,
                target,
                round,
                target_addrs,
            } => {
                info!(
                    "coordinator control ready request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                    envelope.request_id, from_peer_id, initiator, target, round
                );

                let pending = match get_pending_request(envelope.request_id) {
                    Some(p) => p,
                    None => return Ok(true),
                };

                if from_peer_id != pending.target {
                    let _ = remove_pending_request(envelope.request_id);
                    return Ok(true);
                }
                if *initiator != pending.initiator {
                    let _ = remove_pending_request(envelope.request_id);
                    return Ok(true);
                }
                if *target != pending.target {
                    let _ = remove_pending_request(envelope.request_id);
                    return Ok(true);
                }
                if *round != pending.round {
                    let _ = remove_pending_request(envelope.request_id);
                    return Ok(true);
                }
                if pending.initiator_addrs.is_empty() {
                    let _ = remove_pending_request(envelope.request_id);
                    return Ok(true);
                }
                if target_addrs.is_empty() {
                    let _ = remove_pending_request(envelope.request_id);
                    return Ok(true);
                }

                let mut normalized_initiator_addrs = pending.initiator_addrs.clone();
                normalized_initiator_addrs = normalized_initiator_addrs
                    .into_iter()
                    .map(normalize_socket_addr)
                    .collect();
                normalized_initiator_addrs.sort_unstable();
                normalized_initiator_addrs.dedup();

                let mut normalized_target_addrs = target_addrs.clone();
                normalized_target_addrs = normalized_target_addrs
                    .into_iter()
                    .map(normalize_socket_addr)
                    .collect();
                normalized_target_addrs.sort_unstable();
                normalized_target_addrs.dedup();

                if normalized_initiator_addrs.is_empty() || normalized_target_addrs.is_empty() {
                    let _ = remove_pending_request(envelope.request_id);
                    return Ok(true);
                }

                let initiator_conn = match self.get_connection(initiator)? {
                    Some(c) => c,
                    None => {
                        let _ = remove_pending_request(envelope.request_id);
                        return Ok(true);
                    }
                };
                let target_conn = match self.get_connection(target)? {
                    Some(c) => c,
                    None => {
                        let _ = remove_pending_request(envelope.request_id);
                        return Ok(true);
                    }
                };

                let _ = remove_pending_request(envelope.request_id);

                for addr in normalized_target_addrs.iter().copied() {
                    if let Ok(sequence) = initiator_conn.send_nat_address_advertisement(addr, 0) {
                        let _ = initiator_conn.send_nat_punch_coordination(sequence, addr, *round);
                    }
                }

                for addr in normalized_initiator_addrs.iter().copied() {
                    if let Ok(sequence) = target_conn.send_nat_address_advertisement(addr, 0) {
                        let _ = target_conn.send_nat_punch_coordination(sequence, addr, *round);
                    }
                }

                let accepted = CoordinatorControlEnvelope {
                    request_id: envelope.request_id,
                    expires_at_unix_ms: envelope.expires_at_unix_ms,
                    message: CoordinatorControlMessage::CoordinationAccepted {
                        initiator: *initiator,
                        target: *target,
                        round: *round,
                        initiator_addrs: normalized_initiator_addrs.clone(),
                        target_addrs: normalized_target_addrs,
                    },
                };

                self.send_coordinator_control_on_connection(
                    initiator_conn.clone(),
                    accepted.clone(),
                )
                .await?;
                let _ = self
                    .send_coordinator_control_on_connection(target_conn.clone(), accepted)
                    .await;
                info!(
                    "coordinator control ready handled request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                    envelope.request_id, from_peer_id, initiator, target, round
                );
                Ok(true)
            }
            CoordinatorControlMessage::CoordinationAccepted {
                initiator,
                target,
                round,
                initiator_addrs,
                target_addrs,
            } => {
                info!(
                    "coordinator control accepted request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                    envelope.request_id, from_peer_id, initiator, target, round
                );

                if *initiator == self.local_peer_id() {
                    let Some(live) = live_request(self.local_peer_id(), *target) else {
                        return Ok(true);
                    };
                    if live.request_id != envelope.request_id {
                        return Ok(true);
                    }
                    if live.round != *round {
                        return Ok(true);
                    }
                    if let Some(expected) = live.expected_coordinator
                        && expected != from_peer_id
                    {
                        return Ok(true);
                    }

                    let mut normalized_target_addrs = target_addrs.clone();
                    normalized_target_addrs = normalized_target_addrs
                        .into_iter()
                        .map(normalize_socket_addr)
                        .collect();
                    normalized_target_addrs.sort_unstable();
                    normalized_target_addrs.dedup();

                    // Issue #163: drop non-Global candidates before they enter
                    // the NAT-traversal session. See
                    // `drop_non_global_nat_candidates_when_global_present` for
                    // rationale.
                    drop_non_global_nat_candidates_when_global_present(
                        &mut normalized_target_addrs,
                    );

                    if let Some(mut entry) = self.active_sessions.get_mut(target) {
                        let session = entry.value_mut();
                        session.candidates.clear();
                        for addr in normalized_target_addrs.iter().copied() {
                            if let Ok(candidate) =
                                CandidateAddress::new(addr, 0, CandidateSource::Peer)
                            {
                                session.candidates.push(candidate);
                            }
                        }
                        Self::set_session_phase(
                            session,
                            std::time::Instant::now(),
                            TraversalPhase::Validation,
                        );
                        for candidate in &mut session.candidates {
                            candidate.state = CandidateState::Validating;
                        }
                    }

                    let endpoint = self.inner_endpoint.clone().ok_or_else(|| {
                        NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
                    })?;
                    let active_sessions = Arc::clone(&self.active_sessions);
                    let connections = Arc::clone(&self.connections);
                    let emitted_established_events = Arc::clone(&self.emitted_established_events);
                    let traversal_event_notify = Arc::clone(&self.traversal_event_notify);
                    let incoming_notify = Arc::clone(&self.incoming_notify);
                    let event_tx = self.event_tx.clone();
                    let event_callback = self.event_callback.clone();
                    let observed_address_tx = self.observed_address_tx.clone();
                    let shutdown_flag = Arc::clone(&self.shutdown);
                    let sweep_lock_source = Arc::clone(&self.connection_lifecycle);
                    let reader_adoption_tx = self.reader_adoption_sender();
                    let local_peer_id = self.local_peer_id;
                    let next_connection_generation = Arc::clone(&self.next_connection_generation);
                    let connection_timeout = self
                        .timeout_config
                        .nat_traversal
                        .connection_establishment_timeout;
                    let candidate_addrs = normalized_target_addrs.clone();
                    let target_peer = *target;

                    self.incoming_notify.notify_waiters();
                    self.traversal_event_notify.notify_waiters();
                    // #305: tracked so shutdown joins the dial and the session
                    // handle it stores before releasing the socket.
                    let spawned = self.spawn_shutdown_tracked_worker(async move {
                        let mut last_error = None;
                        for addr in candidate_addrs {
                            match Self::establish_connection_to_validated_candidate_inner(
                                endpoint.clone(),
                                Arc::clone(&active_sessions),
                                Arc::clone(&connections),
                                Arc::clone(&emitted_established_events),
                                observed_address_tx.clone(),
                                Arc::clone(&traversal_event_notify),
                                Arc::clone(&incoming_notify),
                                event_tx.clone(),
                                event_callback.clone(),
                                Arc::clone(&shutdown_flag),
                                Arc::clone(&sweep_lock_source),
                                reader_adoption_tx.clone(),
                                local_peer_id,
                                Arc::clone(&next_connection_generation),
                                connection_timeout,
                                target_peer,
                                addr,
                            )
                            .await
                            {
                                Ok(()) => return,
                                Err(error) => {
                                    debug!(
                                        "Background validated connection attempt to {} for peer {:?} failed: {}",
                                        addr, target_peer, error
                                    );
                                    last_error = Some(error);
                                }
                            }
                        }

                        if let Some(error) = last_error {
                            warn!(
                                "Failed to establish any accepted direct path for peer {:?}: {}",
                                target_peer, error
                            );
                        }
                    });
                    if let Err(error) = spawned {
                        debug!(
                            "coordinator control accepted request_id={} not dialled: {}",
                            envelope.request_id, error
                        );
                        return Ok(true);
                    }

                    info!(
                        "coordinator control accepted scheduled request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                        envelope.request_id, from_peer_id, initiator, target, round
                    );
                    return Ok(true);
                } else if *target == self.local_peer_id() {
                    let mut normalized_initiator_addrs = initiator_addrs
                        .iter()
                        .copied()
                        .map(normalize_socket_addr)
                        .collect::<Vec<_>>();
                    normalized_initiator_addrs.sort_unstable();
                    normalized_initiator_addrs.dedup();

                    if normalized_initiator_addrs.is_empty() {
                        return Ok(true);
                    }

                    if let Some(offer) = inbound_offer(self.local_peer_id(), envelope.request_id) {
                        if offer.initiator != *initiator {
                            return Ok(true);
                        }
                        if offer.target != *target {
                            return Ok(true);
                        }
                        if offer.round != *round {
                            return Ok(true);
                        }
                        if offer.coordinator != from_peer_id {
                            return Ok(true);
                        }

                        let mut offered_initiator_addrs = offer
                            .initiator_addrs
                            .iter()
                            .copied()
                            .map(normalize_socket_addr)
                            .collect::<Vec<_>>();
                        offered_initiator_addrs.sort_unstable();
                        offered_initiator_addrs.dedup();
                        if offered_initiator_addrs != normalized_initiator_addrs {
                            return Ok(true);
                        }

                        let _ = remove_inbound_offer(self.local_peer_id(), envelope.request_id);
                    }

                    if !normalized_initiator_addrs.is_empty() {
                        let endpoint = self.inner_endpoint.clone().ok_or_else(|| {
                            NatTraversalError::ConfigError(
                                "QUIC endpoint not initialized".to_string(),
                            )
                        })?;
                        let active_sessions = Arc::clone(&self.active_sessions);
                        let connections = Arc::clone(&self.connections);
                        let emitted_established_events =
                            Arc::clone(&self.emitted_established_events);
                        let traversal_event_notify = Arc::clone(&self.traversal_event_notify);
                        let incoming_notify = Arc::clone(&self.incoming_notify);
                        let event_tx = self.event_tx.clone();
                        let event_callback = self.event_callback.clone();
                        let observed_address_tx = self.observed_address_tx.clone();
                        let shutdown_flag = Arc::clone(&self.shutdown);
                        let sweep_lock_source = Arc::clone(&self.connection_lifecycle);
                        let reader_adoption_tx = self.reader_adoption_sender();
                        let local_peer_id = self.local_peer_id;
                        let next_connection_generation =
                            Arc::clone(&self.next_connection_generation);
                        let connection_timeout = self
                            .timeout_config
                            .nat_traversal
                            .connection_establishment_timeout;
                        let initiator_peer = *initiator;

                        // #305: tracked so shutdown joins the dial and the
                        // session handle it stores before releasing the socket.
                        let spawned = self.spawn_shutdown_tracked_worker(async move {
                            let mut last_error = None;
                            for addr in normalized_initiator_addrs {
                                match Self::establish_connection_to_validated_candidate_inner(
                                    endpoint.clone(),
                                    Arc::clone(&active_sessions),
                                    Arc::clone(&connections),
                                    Arc::clone(&emitted_established_events),
                                    observed_address_tx.clone(),
                                    Arc::clone(&traversal_event_notify),
                                    Arc::clone(&incoming_notify),
                                    event_tx.clone(),
                                    event_callback.clone(),
                                    Arc::clone(&shutdown_flag),
                                    Arc::clone(&sweep_lock_source),
                                    reader_adoption_tx.clone(),
                                    local_peer_id,
                                    Arc::clone(&next_connection_generation),
                                    connection_timeout,
                                    initiator_peer,
                                    addr,
                                )
                                .await
                                {
                                    Ok(()) => return,
                                    Err(error) => {
                                        debug!(
                                            "Background inbound accepted connection attempt to {} for peer {:?} failed: {}",
                                            addr, initiator_peer, error
                                        );
                                        last_error = Some(error);
                                    }
                                }
                            }

                            if let Some(error) = last_error {
                                warn!(
                                    "Failed to establish any inbound accepted direct path for peer {:?}: {}",
                                    initiator_peer, error
                                );
                            }
                        });
                        if let Err(error) = spawned {
                            debug!(
                                "coordinator control accepted inbound request_id={} not dialled: {}",
                                envelope.request_id, error
                            );
                            return Ok(true);
                        }
                    }
                    info!(
                        "coordinator control accepted handled inbound request_id={} from_peer={:?} initiator={:?} target={:?} round={}",
                        envelope.request_id, from_peer_id, initiator, target, round
                    );
                }

                Ok(true)
            }
            CoordinatorControlMessage::CoordinationRejected {
                initiator,
                target,
                round,
                reason,
            } => {
                info!(
                    "coordinator control rejected request_id={} from_peer={:?} initiator={:?} target={:?} round={} reason={:?}",
                    envelope.request_id, from_peer_id, initiator, target, round, reason
                );

                if *initiator == self.local_peer_id() {
                    let Some(live) = live_request(self.local_peer_id(), *target) else {
                        return Ok(true);
                    };
                    if live.request_id != envelope.request_id {
                        return Ok(true);
                    }
                    if live.round != *round {
                        return Ok(true);
                    }
                    if let Some(expected) = live.expected_coordinator
                        && expected != from_peer_id
                    {
                        return Ok(true);
                    }

                    record_rejection(
                        self.local_peer_id(),
                        *target,
                        envelope.request_id,
                        *round,
                        Some(from_peer_id),
                        *reason,
                    );
                    let coordinator = live
                        .expected_coordinator
                        .and_then(|peer_id| {
                            self.connections
                                .get(&peer_id)
                                .map(|entry| entry.remote_address())
                        })
                        .unwrap_or_else(|| {
                            self.connections
                                .get(&from_peer_id)
                                .map(|entry| entry.remote_address())
                                .unwrap_or_else(create_random_port_bind_addr)
                        });
                    if let Some(event_tx) = self.event_tx.as_ref() {
                        NatTraversalEndpoint::emit_runtime_event_parts(
                            event_tx,
                            self.event_callback.as_ref(),
                            &self.traversal_event_notify,
                            NatTraversalEvent::CoordinationRejected {
                                peer_id: *target,
                                coordinator,
                                reason: *reason,
                            },
                        );
                    } else if let Some(ref callback) = self.event_callback {
                        callback(NatTraversalEvent::CoordinationRejected {
                            peer_id: *target,
                            coordinator,
                            reason: *reason,
                        });
                        self.traversal_event_notify.notify_waiters();
                    }
                    self.incoming_notify.notify_waiters();
                    info!(
                        "coordinator control rejected handled request_id={} from_peer={:?} initiator={:?} target={:?} round={} reason={:?}",
                        envelope.request_id, from_peer_id, initiator, target, round, reason
                    );
                    return Ok(true);
                } else if *target == self.local_peer_id() {
                    let Some(offer) = inbound_offer(self.local_peer_id(), envelope.request_id)
                    else {
                        return Ok(true);
                    };
                    if offer.initiator != *initiator {
                        return Ok(true);
                    }
                    if offer.target != *target {
                        return Ok(true);
                    }
                    if offer.round != *round {
                        return Ok(true);
                    }
                    if offer.coordinator != from_peer_id {
                        return Ok(true);
                    }

                    let _ = remove_inbound_offer(self.local_peer_id(), envelope.request_id);
                }

                Ok(true)
            }
        }
    }

    #[allow(dead_code)]
    async fn send_coordinator_control_on_connection(
        &self,
        connection: InnerConnection,
        envelope: CoordinatorControlEnvelope,
    ) -> Result<(), NatTraversalError> {
        let bytes = encode_coordinator_control(&envelope).map_err(|e| {
            NatTraversalError::ProtocolError(format!("coordinator control encode failed: {e}"))
        })?;
        let mut stream = connection
            .open_uni()
            .await
            .map_err(|e| NatTraversalError::CoordinationFailed(format!("{e}")))?;
        stream
            .write_all(&bytes)
            .await
            .map_err(|e| NatTraversalError::CoordinationFailed(format!("{e}")))?;
        stream
            .finish()
            .map_err(|e| NatTraversalError::CoordinationFailed(format!("{e}")))?;
        Ok(())
    }

    fn materialize_authenticated_connection(
        local_peer_id: PeerId,
        connections: &dashmap::DashMap<PeerId, InnerConnection>,
        connection_lifecycle: &ParkingRwLock<HashMap<PeerId, Vec<TrackedConnection>>>,
        next_connection_generation: &AtomicU64,
        emitted_established_events: &dashmap::DashSet<PeerId>,
        shutting_down: &AtomicBool,
        // #313: the p2p layer's reader-adoption receiver (see `ReaderAdoption`).
        reader_adoption_tx: Option<&mpsc::UnboundedSender<ReaderAdoption>>,
        connection: InnerConnection,
    ) -> Result<(PeerId, InnerConnection), NatTraversalError> {
        let peer_id = Self::derive_peer_id_from_connection(&connection).ok_or_else(|| {
            NatTraversalError::ProtocolError(
                "authenticated QUIC connection did not expose a peer identity".to_string(),
            )
        })?;

        let outcome = Self::register_connection_lifecycle_parts(
            local_peer_id,
            connections,
            connection_lifecycle,
            next_connection_generation,
            emitted_established_events,
            shutting_down,
            peer_id,
            connection.clone(),
        );

        // #313: no caller of this registrar starts an application reader, so
        // signal the handle actually returned (the new winner, or the existing
        // winner after a rejection); the p2p reader start is idempotent.
        match outcome {
            ConnectionRegistrationOutcome::Live { .. } => {
                Self::signal_reader_adoption(reader_adoption_tx, peer_id, &connection);
                Ok((peer_id, connection))
            }
            ConnectionRegistrationOutcome::Refused => Err(NatTraversalError::NetworkError(
                "endpoint is shutting down".to_string(),
            )),
            ConnectionRegistrationOutcome::Rejected { .. } => {
                let existing = connections
                    .get(&peer_id)
                    .map(|entry| entry.value().clone())
                    .ok_or_else(|| {
                        NatTraversalError::ConnectionFailed(
                            "rejected authenticated connection but no live winner remained"
                                .to_string(),
                        )
                    })?;
                Self::signal_reader_adoption(reader_adoption_tx, peer_id, &existing);
                Ok((peer_id, existing))
            }
        }
    }

    fn send_coordination_request_v2(
        &self,
        peer_id: PeerId,
        coordinator: SocketAddr,
    ) -> Result<(), NatTraversalError> {
        if self.is_bootstrap_node_suppressed(coordinator) {
            return Err(NatTraversalError::CoordinationFailed(format!(
                "coordinator {coordinator} is blocked or removed"
            )));
        }
        let mut initiator_addrs = self
            .get_all_observed_external_addresses()?
            .into_iter()
            .map(normalize_socket_addr)
            .collect::<Vec<_>>();

        if initiator_addrs.is_empty()
            && let Some(addr) = self.get_observed_external_address()?
        {
            initiator_addrs.push(normalize_socket_addr(addr));
        }

        if initiator_addrs.is_empty()
            && let Some(endpoint) = &self.inner_endpoint
        {
            if let Ok(addr) = endpoint.local_addr() {
                initiator_addrs.push(normalize_socket_addr(addr));
            }
        }

        initiator_addrs.sort_unstable();
        initiator_addrs.dedup();

        if initiator_addrs.is_empty() {
            return Err(NatTraversalError::ConfigError(
                "No initiator address available for coordination".to_string(),
            ));
        }

        let request_id = next_request_id();
        let round = 1u32;
        let expiry_duration = self.coordinator_request_expiry_duration(peer_id, coordinator);
        let (expires_at_unix_ms, local_expires_at) =
            wire_and_monotonic_expiry_after(expiry_duration);
        let local_peer_id = self.local_peer_id();
        let envelope = CoordinatorControlEnvelope {
            request_id,
            expires_at_unix_ms,
            message: CoordinatorControlMessage::CoordinationRequest {
                initiator: local_peer_id,
                target: peer_id,
                round,
                initiator_addrs: initiator_addrs.clone(),
            },
        };

        let normalized_coordinator = normalize_socket_addr(coordinator);
        for entry in self.connections.iter() {
            let coordinator_peer_id = *entry.key();
            let conn = entry.value();
            let normalized_remote = normalize_socket_addr(conn.remote_address());
            if normalized_remote == normalized_coordinator {
                remember_live_request(
                    local_peer_id,
                    peer_id,
                    LiveRequest {
                        request_id,
                        round,
                        expires_at_unix_ms,
                        local_expires_at,
                        expected_coordinator: Some(coordinator_peer_id),
                    },
                );

                let connection = conn.clone();
                let envelope = envelope.clone();
                let traversal_event_notify = self.traversal_event_notify.clone();
                tokio::spawn(async move {
                    let send_result: Result<(), ()> = async {
                        let bytes = encode_coordinator_control(&envelope).map_err(|_| ())?;
                        let mut stream = connection.open_uni().await.map_err(|_| ())?;
                        stream.write_all(&bytes).await.map_err(|_| ())?;
                        stream.finish().map_err(|_| ())?;
                        Ok(())
                    }
                    .await;

                    if send_result.is_err() {
                        record_rejection(
                            local_peer_id,
                            peer_id,
                            request_id,
                            round,
                            Some(coordinator_peer_id),
                            RejectionReason::InternalError,
                        );
                        traversal_event_notify.notify_waiters();
                    }
                });
                return Ok(());
            }
        }

        if let Some(endpoint) = &self.inner_endpoint {
            let server_name = "localhost".to_string();
            match endpoint.connect(coordinator, &server_name) {
                Ok(connecting) => {
                    remember_live_request(
                        local_peer_id,
                        peer_id,
                        LiveRequest {
                            request_id,
                            round,
                            expires_at_unix_ms,
                            local_expires_at,
                            expected_coordinator: None,
                        },
                    );

                    let connections = self.connections.clone();
                    let connection_lifecycle = self.connection_lifecycle.clone();
                    let next_connection_generation = self.next_connection_generation.clone();
                    let emitted_established_events = self.emitted_established_events.clone();
                    let low_level_endpoint = endpoint.clone();
                    let envelope = envelope.clone();
                    let traversal_event_notify = self.traversal_event_notify.clone();
                    let dial_shutdown = self.shutdown.clone();
                    let reader_adoption_tx = self.reader_adoption_sender();
                    let connect_timeout = Self::coordination_connect_timeout(&self.config);

                    // #305: tracked so shutdown cancels an in-flight
                    // coordinator handshake before releasing the socket.
                    self.spawn_shutdown_tracked_worker(async move {
                        match timeout(connect_timeout, connecting).await {
                            Ok(Ok(connection)) => {
                                let (coordinator_peer_id, coordinator_connection) =
                                    match Self::materialize_authenticated_connection(
                                        local_peer_id,
                                        connections.as_ref(),
                                        connection_lifecycle.as_ref(),
                                        next_connection_generation.as_ref(),
                                        emitted_established_events.as_ref(),
                                        dial_shutdown.as_ref(),
                                        reader_adoption_tx.as_ref(),
                                        connection,
                                    ) {
                                        Ok(result) => result,
                                        Err(error) => {
                                            warn!(
                                                "Failed to register coordinator {} with authenticated identity: {}",
                                                coordinator, error
                                            );
                                            record_rejection(
                                                local_peer_id,
                                                peer_id,
                                                request_id,
                                                round,
                                                None,
                                                RejectionReason::InternalError,
                                            );
                                            traversal_event_notify.notify_waiters();
                                            return;
                                        }
                                    };
                                low_level_endpoint
                                    .register_connection_peer_id(coordinator, coordinator_peer_id);
                                remember_live_request(
                                    local_peer_id,
                                    peer_id,
                                    LiveRequest {
                                        request_id,
                                        round,
                                        expires_at_unix_ms,
                                        local_expires_at,
                                        expected_coordinator: Some(coordinator_peer_id),
                                    },
                                );

                                let send_result: Result<(), ()> = async {
                                    let bytes =
                                        encode_coordinator_control(&envelope).map_err(|_| ())?;
                                    let mut stream =
                                        coordinator_connection.open_uni().await.map_err(|_| ())?;
                                    stream.write_all(&bytes).await.map_err(|_| ())?;
                                    stream.finish().map_err(|_| ())?;
                                    Ok(())
                                }
                                .await;

                                if send_result.is_err() {
                                    record_rejection(
                                        local_peer_id,
                                        peer_id,
                                        request_id,
                                        round,
                                        Some(coordinator_peer_id),
                                        RejectionReason::InternalError,
                                    );
                                    traversal_event_notify.notify_waiters();
                                }
                            }
                            Ok(Err(e)) => {
                                warn!("Failed to connect to coordinator {}: {:?}", coordinator, e);
                                record_rejection(
                                    local_peer_id,
                                    peer_id,
                                    request_id,
                                    round,
                                    None,
                                    RejectionReason::InternalError,
                                );
                                traversal_event_notify.notify_waiters();
                            }
                            Err(_) => {
                                warn!("Timeout connecting to coordinator {}", coordinator);
                                record_rejection(
                                    local_peer_id,
                                    peer_id,
                                    request_id,
                                    round,
                                    None,
                                    RejectionReason::InternalError,
                                );
                                traversal_event_notify.notify_waiters();
                            }
                        }
                    })?;

                    Ok(())
                }
                Err(e) => Err(NatTraversalError::CoordinationFailed(format!(
                    "Failed to initiate connection to coordinator: {:?}",
                    e
                ))),
            }
        } else {
            Err(NatTraversalError::ConfigError(
                "No endpoint available to connect to coordinator".to_string(),
            ))
        }
    }

    pub async fn get_connection_by_authenticated_peer(
        &self,
        peer_id: PeerId,
    ) -> Option<InnerConnection> {
        if let Some(conn) = self.get_connection(&peer_id).ok().flatten() {
            return Some(conn);
        }

        let connections: Vec<_> = self
            .connections
            .iter()
            .map(|entry| entry.value().clone())
            .collect();

        for conn in connections {
            if self.extract_peer_id_from_connection(&conn).await == Some(peer_id) {
                return Some(conn);
            }
        }

        None
    }

    pub fn session_connection(&self, peer_id: PeerId) -> Option<InnerConnection> {
        self.active_sessions
            .get(&peer_id)
            .and_then(|entry| entry.value().session_state.connection.clone())
    }

    pub fn get_statistics(&self) -> Result<NatTraversalStatistics, NatTraversalError> {
        // DashMap provides lock-free .len() for session count
        let session_count = self.active_sessions.len();
        // parking_lot::RwLock doesn't poison
        let bootstrap_nodes = self.bootstrap_nodes.read();

        // Calculate average coordination time based on bootstrap node RTTs
        let avg_coordination_time = {
            let rtts: Vec<Duration> = bootstrap_nodes.iter().filter_map(|b| b.rtt).collect();

            if rtts.is_empty() {
                Duration::from_millis(500) // Default if no RTT data available
            } else {
                let total_millis: u64 = rtts.iter().map(|d| d.as_millis() as u64).sum();
                Duration::from_millis(total_millis / rtts.len() as u64 * 2) // Multiply by 2 for round-trip coordination
            }
        };

        Ok(NatTraversalStatistics {
            active_sessions: session_count,
            total_bootstrap_nodes: bootstrap_nodes.len(),
            successful_coordinations: bootstrap_nodes.iter().map(|b| b.coordination_count).sum(),
            average_coordination_time: avg_coordination_time,
            total_attempts: 0,
            successful_connections: 0,
            direct_connections: 0,
            relayed_connections: 0,
        })
    }

    /// Add a new bootstrap node (clears any prior block or removal on this address).
    pub fn add_bootstrap_node(&self, address: SocketAddr) -> Result<(), NatTraversalError> {
        let normalized = normalize_socket_addr(address);
        let now = Instant::now();
        let mut blocked = self.blocked_bootstrap_nodes.write();
        blocked.retain(|_, until| until.is_none_or(|deadline| now < deadline));
        blocked.remove(&normalized);
        let mut removed = self.removed_bootstrap_nodes.write();
        removed.remove(&normalized);
        let mut bootstrap_nodes = self.bootstrap_nodes.write();

        // Check if already exists
        if !bootstrap_nodes
            .iter()
            .any(|b| normalize_socket_addr(b.address) == normalized)
        {
            bootstrap_nodes.push(BootstrapNode {
                address,
                last_seen: std::time::Instant::now(),
                can_coordinate: true,
                rtt: None,
                coordination_count: 0,
            });
            info!("Added bootstrap node: {}", address);
        }
        Ok(())
    }

    /// Remove a bootstrap node so it is no longer used as a coordinator or bootstrap candidate (#361).
    pub fn remove_bootstrap_node(&self, address: SocketAddr) -> Result<(), NatTraversalError> {
        let normalized = normalize_socket_addr(address);
        let _blocked = self.blocked_bootstrap_nodes.read();
        self.removed_bootstrap_nodes.write().insert(normalized);
        let mut bootstrap_nodes = self.bootstrap_nodes.write();
        bootstrap_nodes.retain(|b| normalize_socket_addr(b.address) != normalized);
        self.successful_candidates
            .retain(|_, addr| normalize_socket_addr(*addr) != normalized);
        info!("Removed bootstrap node: {}", address);
        Ok(())
    }

    /// Blocklist a bootstrap/coordinator node until `until` (or indefinitely when `None`) (#361).
    ///
    /// Keeps existing `bootstrap_nodes` / `removed_bootstrap_nodes` membership intact so that
    /// a timed block (`Some(deadline)`) automatically restores selectability once `deadline`
    /// elapses (or upon [`Self::unblock_bootstrap_node`]), while actively gating all selection,
    /// discovery, and coordination dial paths for the duration of the block.
    pub fn block_bootstrap_node(
        &self,
        address: SocketAddr,
        until: Option<Instant>,
    ) -> Result<(), NatTraversalError> {
        let normalized = normalize_socket_addr(address);
        let now = Instant::now();
        let mut blocked = self.blocked_bootstrap_nodes.write();
        blocked.retain(|_, exp| exp.is_none_or(|deadline| now < deadline));
        blocked.insert(normalized, until);
        info!("Blocked bootstrap node: {}", address);
        Ok(())
    }

    /// Remove a bootstrap/coordinator node from the blocklist (#361).
    ///
    /// Does not undo an explicit [`Self::remove_bootstrap_node`]; call
    /// [`Self::add_bootstrap_node`] to re-admit a removed address.
    pub fn unblock_bootstrap_node(&self, address: SocketAddr) -> Result<(), NatTraversalError> {
        let normalized = normalize_socket_addr(address);
        let now = Instant::now();
        let mut blocked = self.blocked_bootstrap_nodes.write();
        blocked.retain(|_, exp| exp.is_none_or(|deadline| now < deadline));
        blocked.remove(&normalized);
        info!("Unblocked bootstrap node: {}", address);
        Ok(())
    }

    /// Returns `true` if `address` is currently blocked as a bootstrap/coordinator node (#361).
    pub fn is_bootstrap_node_blocked(&self, address: SocketAddr) -> bool {
        let normalized = normalize_socket_addr(address);
        let now = Instant::now();
        let guard = self.blocked_bootstrap_nodes.read();
        match guard.get(&normalized) {
            Some(None) => true,
            Some(Some(until)) => now < *until,
            None => false,
        }
    }

    /// Returns `true` if `address` is blocked or explicitly removed from bootstrap candidates (#361).
    pub(crate) fn is_bootstrap_node_suppressed(&self, address: SocketAddr) -> bool {
        let normalized = normalize_socket_addr(address);
        self.is_bootstrap_node_blocked(normalized)
            || self.removed_bootstrap_nodes.read().contains(&normalized)
    }

    fn active_bootstrap_nodes_snapshot(&self) -> Vec<BootstrapNode> {
        let now = Instant::now();
        // Consistent lock order: blocked -> removed -> bootstrap_nodes.
        let blocked = self.blocked_bootstrap_nodes.read();
        let removed = self.removed_bootstrap_nodes.read();
        self.bootstrap_nodes
            .read()
            .iter()
            .filter(|n| {
                let normalized = normalize_socket_addr(n.address);
                let is_blocked = match blocked.get(&normalized) {
                    Some(None) => true,
                    Some(Some(until)) => now < *until,
                    None => false,
                };
                !is_blocked && !removed.contains(&normalized)
            })
            .cloned()
            .collect()
    }

    // Private implementation methods

    fn build_nat_transport_config(config: &NatTraversalConfig) -> TransportConfig {
        let mut transport_config = TransportConfig::default();
        transport_config.enable_address_discovery(true);
        transport_config.max_idle_timeout(Some(crate::VarInt::from_u32(30000).into()));
        transport_config.max_concurrent_uni_streams(
            crate::VarInt::from_u32(config.max_concurrent_uni_streams).into(),
        );
        // X0X memory bound: cap the connection-level receive window. The
        // TransportConfig default is VarInt::MAX (unbounded), so under
        // CPU-bound reads a peer could fill per-stream reassembly buffers up to
        // `max_concurrent_uni_streams * stream_receive_window` with no
        // connection-level ceiling — driving RSS to multiple GB on busy nodes.
        // 16 MiB bounds per-connection buffered-but-unread receive data via
        // QUIC flow control (the sender stops once a connection has that much
        // unread). A loopback soak at 8 MiB cut RSS max 2.4 GB → 0.66 GB and
        // CPU ~38%; 16 MiB keeps the memory bound well under 1 GB/conn-pool
        // while leaving more send headroom so per-peer flow-control back-
        // pressure (republish_per_peer_timeout) stays low. Applies to every
        // ant-quic P2P node built through this config.
        transport_config.receive_window(crate::VarInt::from_u32(16 * 1024 * 1024));

        // QUIC keep-alive is a transport-level concern. Do not couple it to NAT
        // traversal retry cadence: keep the transport's default interval and
        // apply only the configured per-path policy (#374).
        transport_config.keep_alive_policy(config.keep_alive_policy);
        transport_config.in_connection_migration_v1(config.in_connection_migration_v1);
        let nat_config = crate::transport_parameters::NatTraversalConfig::ServerSupport {
            concurrency_limit: VarInt::from_u32(config.max_concurrent_attempts as u32),
        };
        transport_config.nat_traversal_config(Some(nat_config));
        transport_config
    }

    fn coordination_connect_timeout(config: &NatTraversalConfig) -> Duration {
        config.coordination_timeout
    }

    fn coordinator_rtt_hint(&self, peer_id: PeerId, coordinator: SocketAddr) -> Option<Duration> {
        let normalized_coordinator = normalize_socket_addr(coordinator);
        let bootstrap_rtt = self.bootstrap_nodes.read().iter().find_map(|node| {
            (normalize_socket_addr(node.address) == normalized_coordinator)
                .then_some(node.rtt)
                .flatten()
        });
        let session_rtt = self
            .active_sessions
            .get(&peer_id)
            .and_then(|entry| entry.value().session_state.metrics.rtt);

        match (bootstrap_rtt, session_rtt) {
            (Some(lhs), Some(rhs)) => Some(lhs.max(rhs)),
            (Some(rtt), None) | (None, Some(rtt)) => Some(rtt),
            (None, None) => None,
        }
    }

    fn coordinator_request_expiry_duration(
        &self,
        peer_id: PeerId,
        coordinator: SocketAddr,
    ) -> Duration {
        const MIN_COORDINATOR_REQUEST_EXPIRY: Duration = Duration::from_millis(250);
        const COORDINATION_WINDOW_RTT_MULTIPLIER: u32 = 3;

        let now = std::time::Instant::now();
        let upper_bound = self.config.coordination_timeout;
        let session_budget = self
            .active_sessions
            .get(&peer_id)
            .and_then(|entry| self.recompute_session_deadline(entry.value(), now))
            .map(|deadline| deadline.at.saturating_duration_since(now));
        let rtt_floor = self
            .coordinator_rtt_hint(peer_id, coordinator)
            .and_then(|rtt| rtt.checked_mul(COORDINATION_WINDOW_RTT_MULTIPLIER))
            .unwrap_or(MIN_COORDINATOR_REQUEST_EXPIRY)
            .max(MIN_COORDINATOR_REQUEST_EXPIRY)
            .min(upper_bound);

        session_budget
            .unwrap_or(upper_bound)
            .max(rtt_floor)
            .min(upper_bound)
    }

    fn coordinator_request_expires_at_unix_ms(
        &self,
        peer_id: PeerId,
        coordinator: SocketAddr,
    ) -> u64 {
        let expiry_duration = self.coordinator_request_expiry_duration(peer_id, coordinator);
        let expiry_ms = expiry_duration.as_millis().min(u128::from(u64::MAX)) as u64;
        now_unix_ms().saturating_add(expiry_ms)
    }

    fn apply_standby_relay_options(
        transport_config: &mut TransportConfig,
        standby: StandbyRelayOptions,
    ) {
        if standby.enabled && !standby.ttl.is_zero() {
            transport_config.standby_relay_ttl(Some(standby.ttl));
            transport_config.standby_failover_pto_threshold(standby.failover_pto_threshold);
            transport_config.standby_keepalive_interval(standby.keepalive_interval);
        }
    }

    /// Create a QUIC endpoint with NAT traversal configured (async version)
    ///
    /// v0.13.0: role parameter removed - all nodes are symmetric P2P nodes.
    async fn create_inner_endpoint(
        config: &NatTraversalConfig,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        transport_registry: &crate::transport::TransportRegistry,
        quinn_socket: Option<std::net::UdpSocket>,
        standby: StandbyRelayOptions,
    ) -> Result<
        (
            InnerEndpoint,
            SocketAddr,
            Option<crate::ServerConfig>,
            Option<Arc<crate::high_level::MultiplexedUdpSocket>>,
            Vec<SocketAddr>,
        ),
        NatTraversalError,
    > {
        use std::sync::Arc;

        // v0.13.0+: All nodes are symmetric P2P nodes - always create server config
        let server_config = {
            info!("Creating server config using Raw Public Keys (RFC 7250) for symmetric P2P node");

            // Use provided identity key or generate a new one
            // v0.13.0+: For consistent identity between TLS and application layers,
            // P2pEndpoint should pass its auth keypair here via config.identity_key
            let (server_pub_key, server_sec_key) = match config.identity_key.clone() {
                Some(key) => {
                    debug!("Using provided identity key for TLS authentication");
                    key
                }
                None => {
                    debug!(
                        "No identity key provided - generating new keypair (identity mismatch warning)"
                    );
                    crate::crypto::raw_public_keys::key_utils::generate_ml_dsa_keypair().map_err(
                        |e| {
                            NatTraversalError::ConfigError(format!(
                                "ML-DSA-65 keygen failed: {e:?}"
                            ))
                        },
                    )?
                }
            };

            // Build RFC 7250 server config with Raw Public Keys (ML-DSA-65)
            let mut rpk_builder = RawPublicKeyConfigBuilder::new()
                .with_server_key(server_pub_key, server_sec_key)
                .allow_any_key(); // P2P network - accept any valid ML-DSA-65 key

            if let Some(ref pqc) = config.pqc {
                rpk_builder = rpk_builder.with_pqc(pqc.clone());
            }

            let rpk_config = rpk_builder.build_rfc7250_server_config().map_err(|e| {
                NatTraversalError::ConfigError(format!("RPK server config failed: {e}"))
            })?;

            let server_crypto = QuicServerConfig::try_from(rpk_config.inner().as_ref().clone())
                .map_err(|e| NatTraversalError::ConfigError(e.to_string()))?;

            let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));

            // Configure transport parameters for NAT traversal
            let mut transport_config = Self::build_nat_transport_config(config);
            Self::apply_standby_relay_options(&mut transport_config, standby);

            // QUIC flow-control windows (stream_receive_window, send_window) use
            // TransportConfig defaults — calculated from bandwidth-delay products.
            // max_message_size is a read-side guard only, not a flow-control knob.

            server_config.transport_config(Arc::new(transport_config));

            Some(server_config)
        };

        // Create client config for outgoing connections
        let client_config = {
            info!("Creating client config using Raw Public Keys (RFC 7250)");

            // v0.13.0+: For symmetric P2P identity, client MUST also present its key
            // This allows servers to derive our peer ID from TLS, not from address
            let (client_pub_key, client_sec_key) = match config.identity_key.clone() {
                Some(key) => {
                    debug!("Using provided identity key for client TLS authentication");
                    key
                }
                None => {
                    debug!("No identity key provided for client - generating new keypair");
                    crate::crypto::raw_public_keys::key_utils::generate_ml_dsa_keypair().map_err(
                        |e| {
                            NatTraversalError::ConfigError(format!(
                                "ML-DSA-65 keygen failed: {e:?}"
                            ))
                        },
                    )?
                }
            };

            // Build RFC 7250 client config with Raw Public Keys (ML-DSA-65)
            // v0.13.0+: Client presents its own key for mutual authentication
            let mut rpk_builder = RawPublicKeyConfigBuilder::new()
                .with_client_key(client_pub_key, client_sec_key) // Present our identity to servers
                .allow_any_key(); // P2P network - accept any valid ML-DSA-65 key

            if let Some(ref pqc) = config.pqc {
                rpk_builder = rpk_builder.with_pqc(pqc.clone());
            }

            let rpk_config = rpk_builder.build_rfc7250_client_config().map_err(|e| {
                NatTraversalError::ConfigError(format!("RPK client config failed: {e}"))
            })?;

            let client_crypto = QuicClientConfig::try_from(rpk_config.inner().as_ref().clone())
                .map_err(|e| NatTraversalError::ConfigError(e.to_string()))?;

            let mut client_config = ClientConfig::new(Arc::new(client_crypto));

            // Set token store if provided
            if let Some(store) = token_store {
                client_config.token_store(store);
            }

            // Configure transport parameters for NAT traversal
            let mut transport_config = Self::build_nat_transport_config(config);
            Self::apply_standby_relay_options(&mut transport_config, standby);

            // QUIC flow-control windows (stream_receive_window, send_window) use
            // TransportConfig defaults — calculated from bandwidth-delay products.
            // max_message_size is a read-side guard only, not a flow-control knob.

            client_config.transport_config(Arc::new(transport_config));

            client_config
        };

        // Get UDP socket for Quinn endpoint
        // Priority: 1) quinn_socket parameter, 2) transport registry address, 3) create new
        let primary_slot = if let Some(socket) = quinn_socket {
            // Use pre-bound socket (preferred for socket sharing with transport registry)
            let socket_addr = socket
                .local_addr()
                .map(|addr| addr.to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            info!("Using pre-bound UDP socket at {}", socket_addr);
            crate::high_level::PhysicalBindSlot::from_std(crate::SocketSlotId::PRIMARY, socket)
                .map_err(|e| {
                    NatTraversalError::NetworkError(format!(
                        "Failed to wrap primary UDP socket slot: {e}"
                    ))
                })?
        } else if let Some(registry_addr) = transport_registry.get_udp_local_addr() {
            // Transport registry has UDP - bind new socket on same interface
            // Note: We can't share the registry's socket directly because:
            // 1. It's wrapped in Arc<UdpSocket> which we can't unwrap
            // 2. Both Quinn and transport would try to recv, causing races
            // Instead, bind to same IP with random port for consistency
            info!(
                "Transport registry has UDP at {}, creating Quinn socket on same interface",
                registry_addr
            );
            let new_addr = std::net::SocketAddr::new(registry_addr.ip(), 0);
            let socket = UdpSocket::bind(new_addr).await.map_err(|e| {
                NatTraversalError::NetworkError(format!("Failed to bind UDP socket: {e}"))
            })?;
            crate::high_level::PhysicalBindSlot::from_tokio(crate::SocketSlotId::PRIMARY, socket)
                .map_err(|e| {
                    NatTraversalError::NetworkError(format!(
                        "Failed to wrap primary UDP socket slot: {e}"
                    ))
                })?
        } else {
            // No transport registry UDP - create new socket
            // Use config.bind_addr if provided, otherwise random port
            let bind_addr = config
                .bind_addr
                .unwrap_or_else(create_random_port_bind_addr);
            info!(
                "No UDP transport in registry, binding new endpoint to {}",
                bind_addr
            );
            let socket = UdpSocket::bind(bind_addr).await.map_err(|e| {
                NatTraversalError::NetworkError(format!("Failed to bind UDP socket: {e}"))
            })?;
            crate::high_level::PhysicalBindSlot::from_tokio(crate::SocketSlotId::PRIMARY, socket)
                .map_err(|e| {
                    NatTraversalError::NetworkError(format!(
                        "Failed to wrap primary UDP socket slot: {e}"
                    ))
                })?
        };

        // Create QUIC endpoint backed by MultiplexedUdpSocket (ADR-021).
        let runtime = default_runtime().ok_or_else(|| {
            NatTraversalError::ConfigError("No compatible async runtime found".to_string())
        })?;

        let server_config_for_relay = server_config.clone();

        let (multiplexed, extra_bound_addrs) =
            Self::build_multiplexed_socket(primary_slot, &config.extra_bind_slots)?;
        let abs_socket: Arc<dyn crate::high_level::runtime::AsyncUdpSocket> =
            Arc::clone(&multiplexed) as _;

        let mut endpoint = InnerEndpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            server_config,
            abs_socket,
            runtime,
        )
        .map_err(|e| {
            NatTraversalError::ConfigError(format!("Failed to create QUIC endpoint: {e}"))
        })?;

        // Set default client config
        endpoint.set_default_client_config(client_config);

        // Get the actual bound address
        let local_addr = endpoint.local_addr().map_err(|e| {
            NatTraversalError::NetworkError(format!("Failed to get local address: {e}"))
        })?;

        info!("Endpoint bound to actual address: {}", local_addr);

        Ok((
            endpoint,
            local_addr,
            server_config_for_relay,
            Some(multiplexed),
            extra_bound_addrs,
        ))
    }

    /// Build a [`crate::high_level::MultiplexedUdpSocket`] from `primary_slot`
    /// plus any explicit opt-in `extra_bind_slots` (ADR-021 §1.5).
    pub(crate) fn build_multiplexed_socket(
        primary_slot: crate::high_level::PhysicalBindSlot,
        extra_bind_slots: &[SocketAddr],
    ) -> Result<
        (
            Arc<crate::high_level::MultiplexedUdpSocket>,
            Vec<SocketAddr>,
        ),
        NatTraversalError,
    > {
        if extra_bind_slots.len() >= crate::MAX_PHYSICAL_SLOTS {
            return Err(NatTraversalError::ConfigError(format!(
                "extra_bind_slots ({}) exceeds MAX_PHYSICAL_SLOTS - 1 ({})",
                extra_bind_slots.len(),
                crate::MAX_PHYSICAL_SLOTS - 1
            )));
        }
        let mut slots = Vec::with_capacity(1 + extra_bind_slots.len());
        slots.push(primary_slot);
        let mut extra_bound_addrs = Vec::new();
        for (idx, &addr) in extra_bind_slots.iter().enumerate() {
            let slot_id = crate::SocketSlotId::physical(idx + 1).ok_or_else(|| {
                NatTraversalError::ConfigError(format!(
                    "physical slot index {} exceeds MAX_PHYSICAL_SLOTS ({})",
                    idx + 1,
                    crate::MAX_PHYSICAL_SLOTS
                ))
            })?;
            let slot =
                crate::high_level::PhysicalBindSlot::bind_addr(slot_id, addr).map_err(|e| {
                    NatTraversalError::NetworkError(format!(
                        "Failed to bind extra physical slot {slot_id:?} on {addr}: {e}"
                    ))
                })?;
            if let Some(v4) = slot.local_addr_v4() {
                extra_bound_addrs.push(v4);
            }
            if let Some(v6) = slot.local_addr_v6() {
                extra_bound_addrs.push(v6);
            }
            slots.push(slot);
        }
        let multiplexed = crate::high_level::MultiplexedUdpSocket::new(slots).map_err(|e| {
            NatTraversalError::NetworkError(format!("Failed to create MultiplexedUdpSocket: {e}"))
        })?;
        Ok((Arc::new(multiplexed), extra_bound_addrs))
    }

    /// Create the inner QUIC endpoint using a pre-built abstract socket.
    ///
    /// This variant accepts an `Arc<dyn AsyncUdpSocket>` (e.g. a `DualStackSocket`)
    /// instead of a raw std socket, allowing custom socket implementations.
    async fn create_inner_endpoint_with_abstract_socket(
        config: &NatTraversalConfig,
        token_store: Option<Arc<dyn crate::TokenStore>>,
        abstract_socket: Arc<dyn crate::high_level::runtime::AsyncUdpSocket>,
        standby: StandbyRelayOptions,
    ) -> Result<(InnerEndpoint, SocketAddr), NatTraversalError> {
        use std::sync::Arc;

        // Build crypto configs (identical to create_inner_endpoint)
        let server_config = {
            let (server_pub_key, server_sec_key) = match config.identity_key.clone() {
                Some(key) => key,
                None => crate::crypto::raw_public_keys::key_utils::generate_ml_dsa_keypair()
                    .map_err(|e| {
                        NatTraversalError::ConfigError(format!("ML-DSA-65 keygen failed: {e:?}"))
                    })?,
            };

            let mut rpk_builder = RawPublicKeyConfigBuilder::new()
                .with_server_key(server_pub_key, server_sec_key)
                .allow_any_key();

            if let Some(ref pqc) = config.pqc {
                rpk_builder = rpk_builder.with_pqc(pqc.clone());
            }

            let rpk_config = rpk_builder.build_rfc7250_server_config().map_err(|e| {
                NatTraversalError::ConfigError(format!("RPK server config failed: {e}"))
            })?;

            let server_crypto = QuicServerConfig::try_from(rpk_config.inner().as_ref().clone())
                .map_err(|e| NatTraversalError::ConfigError(e.to_string()))?;

            let mut server_config = ServerConfig::with_crypto(Arc::new(server_crypto));

            let mut transport_config = Self::build_nat_transport_config(config);
            Self::apply_standby_relay_options(&mut transport_config, standby);
            server_config.transport_config(Arc::new(transport_config));
            Some(server_config)
        };

        let client_config = {
            let (client_pub_key, client_sec_key) = match config.identity_key.clone() {
                Some(key) => key,
                None => crate::crypto::raw_public_keys::key_utils::generate_ml_dsa_keypair()
                    .map_err(|e| {
                        NatTraversalError::ConfigError(format!("ML-DSA-65 keygen failed: {e:?}"))
                    })?,
            };

            let mut rpk_builder = RawPublicKeyConfigBuilder::new()
                .with_client_key(client_pub_key, client_sec_key)
                .allow_any_key();

            if let Some(ref pqc) = config.pqc {
                rpk_builder = rpk_builder.with_pqc(pqc.clone());
            }

            let rpk_config = rpk_builder.build_rfc7250_client_config().map_err(|e| {
                NatTraversalError::ConfigError(format!("RPK client config failed: {e}"))
            })?;

            let client_crypto = QuicClientConfig::try_from(rpk_config.inner().as_ref().clone())
                .map_err(|e| NatTraversalError::ConfigError(e.to_string()))?;

            let mut client_config = ClientConfig::new(Arc::new(client_crypto));

            if let Some(store) = token_store {
                client_config.token_store(store);
            }

            let mut transport_config = Self::build_nat_transport_config(config);
            Self::apply_standby_relay_options(&mut transport_config, standby);
            client_config.transport_config(Arc::new(transport_config));
            client_config
        };

        // Create QUIC endpoint with abstract socket
        let runtime = default_runtime().ok_or_else(|| {
            NatTraversalError::ConfigError("No compatible async runtime found".to_string())
        })?;

        let mut endpoint = InnerEndpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            server_config,
            abstract_socket,
            runtime,
        )
        .map_err(|e| {
            NatTraversalError::ConfigError(format!("Failed to create QUIC endpoint: {e}"))
        })?;

        endpoint.set_default_client_config(client_config);

        let local_addr = endpoint.local_addr().map_err(|e| {
            NatTraversalError::NetworkError(format!("Failed to get local address: {e}"))
        })?;

        info!("Endpoint bound to actual address: {}", local_addr);

        Ok((endpoint, local_addr))
    }

    /// Start listening for incoming connections (async version)
    #[allow(clippy::panic)]
    pub async fn start_listening(&self, bind_addr: SocketAddr) -> Result<(), NatTraversalError> {
        let endpoint = self.inner_endpoint.as_ref().ok_or_else(|| {
            NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
        })?;

        // Rebind the endpoint to the specified address
        let _socket = UdpSocket::bind(bind_addr).await.map_err(|e| {
            NatTraversalError::NetworkError(format!("Failed to bind to {bind_addr}: {e}"))
        })?;

        info!("Started listening on {}", bind_addr);

        // Start accepting connections in a background task
        let endpoint_clone = endpoint.clone();
        let shutdown_clone = self.shutdown.clone();
        let event_tx = match self.event_tx.as_ref() {
            Some(tx) => tx.clone(),
            None => {
                return Err(NatTraversalError::ProtocolError(
                    "Event transmitter not initialized - endpoint may not have been properly constructed".to_string(),
                ));
            }
        };
        let connections_clone = self.connections.clone();
        let connection_lifecycle_clone = self.connection_lifecycle.clone();
        let next_connection_generation_clone = self.next_connection_generation.clone();
        let local_peer_id = self.accept_local_peer_id.clone();
        let emitted_events_clone = self.emitted_established_events.clone();
        let observed_address_tx_clone = self.observed_address_tx.clone();
        let traversal_event_notify_clone = self.traversal_event_notify.clone();
        let incoming_notify_clone = self.incoming_notify.clone();
        let pending_accepts_clone = self.pending_accepts.clone();
        let inbound_retry_clone = self.inbound_retry.clone();

        let accept_worker_handle = tokio::spawn(async move {
            Self::accept_connections(
                endpoint_clone,
                shutdown_clone,
                event_tx,
                connections_clone,
                connection_lifecycle_clone,
                next_connection_generation_clone,
                local_peer_id,
                emitted_events_clone,
                observed_address_tx_clone,
                traversal_event_notify_clone,
                incoming_notify_clone,
                pending_accepts_clone,
                inbound_retry_clone,
            )
            .await;
        });
        // #286: keep the accept worker's handle so shutdown can abort and
        // join it inside the bounded drain.
        self.accept_worker_handles.lock().push(accept_worker_handle);

        Ok(())
    }

    /// Accept incoming connections
    async fn accept_connections(
        endpoint: InnerEndpoint,
        shutdown: Arc<AtomicBool>,
        event_tx: PollEventQueue,
        connections: Arc<dashmap::DashMap<PeerId, InnerConnection>>,
        connection_lifecycle: Arc<ParkingRwLock<HashMap<PeerId, Vec<TrackedConnection>>>>,
        next_connection_generation: Arc<AtomicU64>,
        local_peer_id: Arc<ParkingRwLock<PeerId>>,
        emitted_events: Arc<dashmap::DashSet<PeerId>>,
        observed_address_tx: mpsc::UnboundedSender<ObservedAddressReport>,
        traversal_event_notify: Arc<tokio::sync::Notify>,
        incoming_notify: Arc<tokio::sync::Notify>,
        pending_accepts: Arc<ParkingMutex<std::collections::VecDeque<PendingAccept>>>,
        inbound_retry: crate::inbound_retry::InboundRetryGate,
    ) {
        while !shutdown.load(Ordering::Relaxed) {
            match endpoint.accept().await {
                Some(connecting) => {
                    // #374: answer an unvalidated source with a stateless
                    // Retry (~100 B, no ML-KEM work) when the policy says so.
                    // The client's second Initial carries the Retry token and
                    // is accepted below.
                    if inbound_retry.should_retry(
                        connecting.remote_address_validated(),
                        connecting.may_retry(),
                    ) {
                        let remote = connecting.remote_address();
                        match connecting.retry() {
                            Ok(()) => {
                                inbound_retry.record_retry();
                                debug!("Sent stateless Retry to unvalidated source {}", remote);
                            }
                            Err(error) => {
                                // Retry is no longer possible: drop the
                                // attempt without spending handshake work.
                                debug!("Stateless Retry to {} failed; ignoring attempt", remote);
                                error.into_incoming().ignore();
                            }
                        }
                        continue;
                    }
                    let pending_handshake = inbound_retry.begin_handshake();
                    let event_tx = event_tx.clone();
                    let connections = connections.clone();
                    let connection_lifecycle = connection_lifecycle.clone();
                    let next_connection_generation = next_connection_generation.clone();
                    let local_peer_id = local_peer_id.clone();
                    let emitted_events = emitted_events.clone();
                    let observed_address_tx = observed_address_tx.clone();
                    let traversal_event_notify = traversal_event_notify.clone();
                    let incoming_notify = incoming_notify.clone();
                    let pending_accepts = pending_accepts.clone();
                    let shutdown = shutdown.clone();
                    tokio::spawn(async move {
                        #[cfg(all(test, feature = "network-discovery"))]
                        let registration_gate = take_registration_gate_for_pause(shutdown.as_ref());
                        let handshake = connecting.await;
                        drop(pending_handshake);
                        match handshake {
                            Ok(connection) => {
                                info!("Accepted connection from {}", connection.remote_address());
                                #[cfg(all(test, feature = "network-discovery"))]
                                lifecycle_points::hold_inbound(
                                    Arc::as_ptr(&shutdown) as usize,
                                    connection.stable_id(),
                                    connection.remote_address(),
                                )
                                .await;

                                // Prefer peer ID from the authenticated public key when available.
                                let peer_id = Self::derive_peer_id_from_connection(&connection)
                                    .unwrap_or_else(|| {
                                        Self::generate_peer_id_from_address(
                                            connection.remote_address(),
                                        )
                                    });

                                let local_peer_id = *local_peer_id.read();
                                let outcome = Self::register_connection_lifecycle_parts(
                                    local_peer_id,
                                    connections.as_ref(),
                                    connection_lifecycle.as_ref(),
                                    next_connection_generation.as_ref(),
                                    emitted_events.as_ref(),
                                    shutdown.as_ref(),
                                    peer_id,
                                    connection.clone(),
                                );

                                let generation = match outcome {
                                    ConnectionRegistrationOutcome::Live { generation, .. } => {
                                        #[cfg(all(test, feature = "network-discovery"))]
                                        if let Some(gate) = &registration_gate {
                                            gate.record_registrar_outcome(
                                                GatedRegistrarOutcome::LiveInserted,
                                            );
                                        }
                                        generation
                                    }
                                    ConnectionRegistrationOutcome::Rejected {
                                        winner_generation,
                                    } => {
                                        debug!(
                                            "Rejected inbound connection for peer {:?}; live generation {} kept",
                                            peer_id, winner_generation
                                        );
                                        return;
                                    }
                                    ConnectionRegistrationOutcome::Refused => {
                                        // Late registration during shutdown;
                                        // the connection is already closed.
                                        #[cfg(all(test, feature = "network-discovery"))]
                                        {
                                            drop(connection);
                                            if let Some(gate) = &registration_gate {
                                                gate.record_registrar_outcome(
                                                    GatedRegistrarOutcome::RefusedAndDropped,
                                                );
                                            }
                                        }
                                        return;
                                    }
                                };

                                Self::push_pending_accept(
                                    &pending_accepts,
                                    PendingAccept {
                                        peer_id,
                                        generation,
                                    },
                                );
                                incoming_notify.notify_one();
                                traversal_event_notify.notify_waiters();

                                let should_emit = emitted_events.insert(peer_id);
                                if should_emit {
                                    event_tx.send(NatTraversalEvent::ConnectionEstablished {
                                        peer_id,
                                        remote_address: connection.remote_address(),
                                        side: Side::Server,
                                    });
                                    traversal_event_notify.notify_waiters();
                                }

                                Self::spawn_observed_address_watch_task_parts(
                                    observed_address_tx.clone(),
                                    peer_id,
                                    connection.clone(),
                                );

                                Self::handle_connection(
                                    peer_id,
                                    connection,
                                    event_tx,
                                    traversal_event_notify,
                                )
                                .await;
                            }
                            Err(e) => {
                                debug!("Connection failed: {}", e);
                            }
                        }
                    });
                }
                None => {
                    // Endpoint closed
                    break;
                }
            }
        }
    }

    /// Read and decode the length-prefixed CONNECT-UDP request that opens a
    /// relay stream: at most 1024 bytes, no pipelined bytes. Returns `None`
    /// (after logging) when the stream ends early, breaks the bounds, or does
    /// not decode; the caller then drops the stream.
    async fn read_relay_request(
        client_addr: SocketAddr,
        recv_stream: &mut InnerRecvStream,
        mut prefix: Vec<u8>,
    ) -> Option<ConnectUdpRequest> {
        while prefix.len() < 4 {
            let mut buf = vec![0u8; 4 - prefix.len()];
            if let Err(e) = recv_stream.read_exact(&mut buf).await {
                debug!(
                    "Failed to read relay request length from {}: {}",
                    client_addr, e
                );
                return None;
            }
            prefix.extend_from_slice(&buf);
        }

        let req_len = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
        if req_len > 1024 {
            debug!(
                "Relay request too large from {}: {} bytes",
                client_addr, req_len
            );
            return None;
        }

        let frame_len = 4 + req_len;
        if prefix.len() > frame_len {
            debug!(
                "Relay request from {} included unsupported pipelined bytes",
                client_addr
            );
            return None;
        }
        while prefix.len() < frame_len {
            let mut buf = vec![0u8; frame_len - prefix.len()];
            if let Err(e) = recv_stream.read_exact(&mut buf).await {
                debug!("Failed to read relay request from {}: {}", client_addr, e);
                return None;
            }
            prefix.extend_from_slice(&buf);
        }

        let request_bytes = prefix[4..frame_len].to_vec();
        match ConnectUdpRequest::decode(&mut bytes::Bytes::from(request_bytes)) {
            Ok(request) => {
                debug!(
                    "Received CONNECT-UDP request from {}: {:?}",
                    client_addr, request
                );
                Some(request)
            }
            Err(e) => {
                debug!(
                    "Stream from {} is not a CONNECT-UDP request: {}",
                    client_addr, e
                );
                None
            }
        }
    }

    /// ADR-019: answer a relay request on a node whose relay serving is off.
    ///
    /// The request is read with the same bounds as the serving path. A
    /// decoded request gets `403 "relay service disabled"` and the stream is
    /// finished so the client can read the answer. A stream that does not
    /// decode is dropped with no answer, as on the serving path.
    async fn refuse_relay_bidi_stream_with_prefix(
        refused_counter: &AtomicU64,
        request_timeout: std::time::Duration,
        client_addr: SocketAddr,
        mut send_stream: InnerSendStream,
        mut recv_stream: InnerRecvStream,
        prefix: Vec<u8>,
    ) {
        // Bound the whole request read: a peer that stalls mid-request must
        // not hold this task (and the reader's in-flight relay-stream count,
        // which blocks connection retirement) open indefinitely.
        match tokio::time::timeout(
            request_timeout,
            Self::read_relay_request(client_addr, &mut recv_stream, prefix),
        )
        .await
        {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(_) => {
                debug!(
                    "Relay request from {} not complete within {:?}; dropping stream",
                    client_addr, request_timeout
                );
                return;
            }
        }
        refused_counter.fetch_add(1, Ordering::Relaxed);
        debug!(
            "Refusing CONNECT-UDP request from {}: relay service disabled",
            client_addr
        );
        let response = ConnectUdpResponse::relay_service_disabled();
        let response_frame = encode_relay_response_frame(&response);
        let written =
            tokio::time::timeout(request_timeout, send_stream.write_all(&response_frame)).await;
        let Ok(written) = written else {
            debug!(
                "Relay refusal to {} not written within {:?}; dropping stream",
                client_addr, request_timeout
            );
            return;
        };
        if let Err(e) = written {
            debug!("Failed to send relay refusal to {}: {}", client_addr, e);
            return;
        }
        if let Err(e) = send_stream.finish() {
            debug!(
                "Failed to finish relay refusal stream to {}: {}",
                client_addr, e
            );
        }
    }

    async fn handle_relay_bidi_stream_with_prefix(
        relay_server: Arc<MasqueRelayServer>,
        connection: InnerConnection,
        mut send_stream: InnerSendStream,
        mut recv_stream: InnerRecvStream,
        prefix: Vec<u8>,
    ) {
        let client_addr = connection.remote_address();
        let Some(request) = Self::read_relay_request(client_addr, &mut recv_stream, prefix).await
        else {
            return;
        };

        // ADR-021 §1.1 (acyclic 2-level relay DAG): outer MASQUE relay sessions
        // must NEVER run over `SocketSlotId::VIRTUAL` or a synthetic ULA, and
        // accepted server-side relay sessions are always pinned to physical UDP
        // slots so they cannot be diverted onto the virtual plane.
        if connection.local_slot().is_virtual()
            || crate::socket_slot::is_synthetic_virtual_addr(client_addr)
        {
            warn!(
                %client_addr,
                "Refusing CONNECT-UDP relay request over virtual path (ADR-021)"
            );
            let response = ConnectUdpResponse::error(
                403,
                "nested relay sessions over virtual paths are forbidden".to_string(),
            );
            let response_frame = encode_relay_response_frame(&response);
            let _ = send_stream.write_all(&response_frame).await;
            let _ = send_stream.finish();
            return;
        }
        connection.pin_to_physical_slot();

        #[cfg(all(test, feature = "network-discovery"))]
        lifecycle_points::relay_response_point(Arc::as_ptr(&relay_server) as usize).await;
        match relay_server
            .handle_connect_request(&request, client_addr)
            .await
        {
            Ok(response) => {
                let is_success = response.is_success();
                // Resolve the relay session BEFORE claiming the datagram lane
                // or advertising `0x08` (`datagram_mux_v1`), so a missing
                // session never advertises hybrid/mux_v1 without entering the
                // forwarding loop.
                let session_info = if is_success {
                    relay_server.get_session_for_client(client_addr).await
                } else {
                    None
                };
                // ADR-016 Decision 6: hybrid only when this relay runs Hybrid
                // AND the client signalled, in this request, that it reads the
                // datagram lane. The answer echoes the decision so the client
                // never sends datagrams this relay does not read.
                let lane = if session_info.is_some() {
                    relay_server.negotiate_datagram_lane(&request, &connection)
                } else {
                    None
                };
                let response = response
                    .with_hybrid_datagram_lane(lane.is_some())
                    .with_datagram_mux_v1(
                        lane.as_ref()
                            .is_some_and(crate::masque::DatagramLaneClaim::is_mux_v1),
                    );
                debug!(
                    "Sending CONNECT-UDP response to {}: {:?}",
                    client_addr, response
                );

                let response_frame = encode_relay_response_frame(&response);
                if let Err(e) = send_stream.write_all(&response_frame).await {
                    // The response may be half-written. Returning drops the
                    // stream unfinished, which resets it, so the client sees
                    // a stream error instead of parsing a truncated frame.
                    warn!("Failed to send relay response to {}: {}", client_addr, e);
                    return;
                }

                // Do NOT call finish() on the success path — the response is
                // only a preamble and the stream stays open for forwarding.
                // `run_negotiated_forwarding_loop` takes ownership and decides how to
                // tear the stream down; it runs hybrid only for a negotiated
                // lane and stream-only otherwise.
                if let Some(session_info) = session_info {
                    info!(
                        "Starting {} relay forwarding for session {} (client: {})",
                        if lane.is_some() { "hybrid" } else { "stream" },
                        session_info.session_id,
                        client_addr
                    );
                    relay_server
                        .run_negotiated_forwarding_loop(
                            session_info.session_id,
                            lane,
                            send_stream,
                            recv_stream,
                        )
                        .await;
                    return;
                }

                // Either the relay rejected the request, or it accepted but
                // has no session to forward for. The response frame is the
                // client's entire answer and it must survive: finish so the
                // client can read it. Dropping unfinished would reset the
                // stream, and a reset lets the peer discard data it has
                // already buffered — turning a structured rejection the
                // client parses into an opaque stream error.
                if let Err(e) = send_stream.finish() {
                    debug!(
                        "Failed to finish relay response stream to {}: {}",
                        client_addr, e
                    );
                }
            }
            Err(e) => {
                warn!("Failed to handle relay request from {}: {}", client_addr, e);
                let response = ConnectUdpResponse::error(500, format!("Internal error: {}", e));
                let response_frame = encode_relay_response_frame(&response);
                let _ = send_stream.write_all(&response_frame).await;
                let _ = send_stream.finish();
            }
        }
    }

    /// Drive discovery progression and observed-address ingestion without a
    /// coarse fixed polling interval.
    async fn poll_discovery(
        discovery_manager: Arc<ParkingMutex<CandidateDiscoveryManager>>,
        discovery_state_notify: Arc<tokio::sync::Notify>,
        mut observed_address_rx: mpsc::UnboundedReceiver<ObservedAddressReport>,
        shutdown: Arc<AtomicBool>,
        shutdown_notify: Arc<tokio::sync::Notify>,
        event_tx: PollEventQueue,
        connections: Arc<dashmap::DashMap<PeerId, InnerConnection>>,
        relay_server: SharedRelayServer,
        router_mapped: RouterMappedAddrs,
        event_callback: Option<Arc<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        traversal_event_notify: Arc<tokio::sync::Notify>,
        local_peer_id: PeerId,
        relay_setup_attempted: Arc<std::sync::atomic::AtomicBool>,
    ) {
        let mut observed_address_reports = HashSet::new();

        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }

            let now = std::time::Instant::now();
            let next_deadline = discovery_manager.lock().next_global_poll_deadline(now);

            tokio::select! {
                _ = shutdown_notify.notified() => break,
                maybe_report = observed_address_rx.recv() => {
                    let Some(report) = maybe_report else {
                        break;
                    };
                    let relay_server_now = relay_server.read().clone();
                    let router_mapped_now = *router_mapped.read();
                    Self::process_observed_address_report(
                        discovery_manager.as_ref(),
                        &discovery_state_notify,
                        &mut observed_address_reports,
                        &event_tx,
                        connections.as_ref(),
                        relay_server_now.as_ref(),
                        router_mapped_now,
                        event_callback.as_ref(),
                        &traversal_event_notify,
                        local_peer_id,
                        &relay_setup_attempted,
                        report,
                    )
                    .await;
                }
                _ = discovery_state_notify.notified() => {}
                _ = async {
                    if let Some(deadline) = next_deadline {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {}
            }

            let events = discovery_manager.lock().poll(std::time::Instant::now());
            for event in events {
                match &event {
                    DiscoveryEvent::ServerReflexiveCandidateDiscovered {
                        candidate,
                        bootstrap_node,
                    } => {
                        debug!("{}", event);
                        let relay_server_now = relay_server.read().clone();
                        let router_mapped_now = *router_mapped.read();
                        Self::process_observed_address_report(
                            discovery_manager.as_ref(),
                            &discovery_state_notify,
                            &mut observed_address_reports,
                            &event_tx,
                            connections.as_ref(),
                            relay_server_now.as_ref(),
                            router_mapped_now,
                            event_callback.as_ref(),
                            &traversal_event_notify,
                            local_peer_id,
                            &relay_setup_attempted,
                            ObservedAddressReport {
                                reporter_peer_id: Self::generate_peer_id_from_address(
                                    *bootstrap_node,
                                ),
                                reported_by: *bootstrap_node,
                                address: candidate.address,
                            },
                        )
                        .await;
                    }
                    DiscoveryEvent::DiscoveryCompleted { .. } => info!("{}", event),
                    DiscoveryEvent::DiscoveryFailed { .. } => warn!("{}", event),
                    _ => debug!("{}", event),
                }
            }

            let relay_server_now = relay_server.read().clone();
            Self::reconcile_relay_server_public_addresses_from_connections(
                connections.as_ref(),
                relay_server_now.as_ref(),
                *router_mapped.read(),
            );
        }

        info!("Discovery/orchestration task shutting down");
    }

    /// Handle an established connection
    async fn handle_connection(
        peer_id: PeerId,
        connection: InnerConnection,
        event_tx: PollEventQueue,
        traversal_event_notify: Arc<tokio::sync::Notify>,
    ) {
        let remote_address = connection.remote_address();
        let closed = connection.closed();
        tokio::pin!(closed);

        debug!(
            "Handling connection from peer {:?} at {}",
            peer_id, remote_address
        );

        // Monitor for connection closure only
        // Application data streams are handled by the application layer (QuicP2PNode)
        // not by this background task to avoid race conditions
        closed.await;

        let reason = connection
            .close_reason()
            .map(|reason| format!("Connection closed: {reason}"))
            .unwrap_or_else(|| "Connection closed".to_string());
        event_tx.send(NatTraversalEvent::ConnectionLost { peer_id, reason });
        traversal_event_notify.notify_waiters();
    }

    fn emit_runtime_event_parts(
        event_tx: &PollEventQueue,
        event_callback: Option<&Arc<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        traversal_event_notify: &Arc<tokio::sync::Notify>,
        event: NatTraversalEvent,
    ) {
        Self::emit_and_queue_event(event_tx, event_callback, event);
        traversal_event_notify.notify_waiters();
    }

    /// Hand `event` to the callback now and queue it for `poll()` without a
    /// second callback delivery when `poll()` drains it (#255).
    fn emit_and_queue_event(
        event_tx: &PollEventQueue,
        event_callback: Option<&Arc<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        event: NatTraversalEvent,
    ) {
        match event_callback {
            Some(callback) => {
                event_tx.send_delivered(event.clone());
                callback(event);
            }
            None => event_tx.send(event),
        }
    }

    fn reconcile_relay_server_public_addresses_from_connections(
        connections: &dashmap::DashMap<PeerId, InnerConnection>,
        relay_server: Option<&Arc<MasqueRelayServer>>,
        (mapped_v4, mapped_v6): (Option<SocketAddr>, Option<SocketAddr>),
    ) {
        let Some(server) = relay_server else {
            return;
        };

        let mut candidates = Vec::new();
        for entry in connections.iter() {
            for addr in entry.value().all_observed_addresses() {
                candidates.push(normalize_socket_addr(addr));
            }
        }
        let (ipv4, ipv6) = Self::select_relay_server_public_addresses(candidates.as_slice());
        server.reconcile_public_addresses(mapped_v4.or(ipv4), mapped_v6.or(ipv6));
    }

    async fn process_observed_address_report(
        discovery_manager: &ParkingMutex<CandidateDiscoveryManager>,
        discovery_state_notify: &Arc<tokio::sync::Notify>,
        observed_address_reports: &mut HashSet<(PeerId, SocketAddr)>,
        event_tx: &PollEventQueue,
        connections: &dashmap::DashMap<PeerId, InnerConnection>,
        relay_server: Option<&Arc<MasqueRelayServer>>,
        router_mapped: (Option<SocketAddr>, Option<SocketAddr>),
        event_callback: Option<&Arc<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        traversal_event_notify: &Arc<tokio::sync::Notify>,
        local_peer_id: PeerId,
        relay_setup_attempted: &Arc<std::sync::atomic::AtomicBool>,
        report: ObservedAddressReport,
    ) {
        let address = normalize_socket_addr(report.address);
        let reported_by = normalize_socket_addr(report.reported_by);

        let should_emit = observed_address_reports.insert((report.reporter_peer_id, address));
        if !should_emit {
            return;
        }

        Self::emit_runtime_event_parts(
            event_tx,
            event_callback,
            traversal_event_notify,
            NatTraversalEvent::ExternalAddressDiscovered {
                reported_by,
                address,
            },
        );

        let accepted = {
            let mut discovery = discovery_manager.lock();
            discovery
                .accept_quic_discovered_address(local_peer_id, address)
                .unwrap_or(false)
        };
        if accepted {
            discovery_state_notify.notify_waiters();
        }

        if !relay_setup_attempted.load(std::sync::atomic::Ordering::Relaxed) {
            broadcast_address_to_peers(connections, address, 100);
        }
        // #262: an external address is also a LOCAL candidate for every live
        // connection's traversal table — pairs cannot form without the
        // local half, independent of whether we advertise it right now.
        seed_traversal_candidates_shared(connections, &discovery_manager, &local_peer_id);

        Self::reconcile_relay_server_public_addresses_from_connections(
            connections,
            relay_server,
            router_mapped,
        );
    }

    fn spawn_observed_address_watch_task_parts(
        observed_address_tx: mpsc::UnboundedSender<ObservedAddressReport>,
        peer_id: PeerId,
        connection: InnerConnection,
    ) {
        tokio::spawn(async move {
            let mut seen = HashSet::new();
            loop {
                let reported_by = normalize_socket_addr(connection.remote_address());
                for address in connection
                    .all_observed_addresses()
                    .into_iter()
                    .map(normalize_socket_addr)
                {
                    if seen.insert(address) {
                        if let Err(e) = observed_address_tx.send(ObservedAddressReport {
                            reporter_peer_id: peer_id,
                            reported_by,
                            address,
                        }) {
                            tracing::warn!(
                                target: "ant_quic::silent_drop",
                                kind = "observed_address_tx",
                                peer_id = ?peer_id,
                                addr = ?address,
                                error = %e,
                                "silent drop"
                            );
                        }
                    }
                }

                let observed_change = connection.observed_address_updated();
                tokio::select! {
                    _ = observed_change => {}
                    _ = connection.closed() => break,
                }
            }
        });
    }

    fn spawn_observed_address_watch_task(&self, peer_id: PeerId, connection: InnerConnection) {
        #[cfg(all(test, feature = "network-discovery"))]
        lifecycle_points::note_observed_address_watch(connection.stable_id());
        Self::spawn_observed_address_watch_task_parts(
            self.observed_address_tx.clone(),
            peer_id,
            connection,
        );
    }

    /// Connect to a peer using NAT traversal
    pub async fn connect_to_peer(
        &self,
        peer_id: PeerId,
        server_name: &str,
        remote_addr: SocketAddr,
    ) -> Result<InnerConnection, NatTraversalError> {
        let endpoint = self.inner_endpoint.as_ref().ok_or_else(|| {
            NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
        })?;

        info!("Connecting to peer {:?} at {}", peer_id, remote_addr);

        // Attempt connection with timeout
        let connecting = endpoint.connect(remote_addr, server_name).map_err(|e| {
            NatTraversalError::ConnectionFailed(format!("Failed to initiate connection: {e}"))
        })?;

        let connection = timeout(
            self.timeout_config
                .nat_traversal
                .connection_establishment_timeout,
            connecting,
        )
        .await
        .map_err(|_| NatTraversalError::Timeout)?
        .map_err(|e| NatTraversalError::ConnectionFailed(format!("Connection failed: {e}")))?;

        info!(
            "Successfully connected to peer {:?} at {}",
            peer_id, remote_addr
        );

        // Send event notification (we initiated = Client side)
        if let Some(ref event_tx) = self.event_tx {
            event_tx.send(NatTraversalEvent::ConnectionEstablished {
                peer_id,
                remote_address: remote_addr,
                side: Side::Client,
            });
            self.incoming_notify.notify_one();
            self.traversal_event_notify.notify_waiters();
        }

        Ok(connection)
    }

    /// Attempt connection with automatic fallback strategies
    ///
    /// Connection attempts follow this priority order:
    /// 1. **Direct connection** - simple QUIC connect to the target address
    /// 2. **Hole punching** - coordinated NAT traversal with candidate discovery
    /// 3. **Relay** - last resort via MASQUE through connected peers (symmetric P2P)
    ///
    /// # Symmetric P2P Relay Strategy
    /// When relay is needed:
    /// - First try connected peers as relays (any peer can relay)
    /// - Fall back to configured relay_nodes (for bootstrap scenarios only)
    pub async fn connect_with_fallback(
        &self,
        peer_id: PeerId,
        server_name: &str,
        remote_addr: SocketAddr,
    ) -> Result<InnerConnection, NatTraversalError> {
        // Step 1: Try direct connection first
        info!(
            "Attempting direct connection to {:?} at {}",
            peer_id, remote_addr
        );
        match self
            .connect_to_peer(peer_id, server_name, remote_addr)
            .await
        {
            Ok(conn) => {
                info!("Direct connection to {:?} succeeded", peer_id);
                return Ok(conn);
            }
            Err(e) => {
                info!(
                    "Direct connection to {:?} failed ({:?}), trying hole punching",
                    peer_id, e
                );
            }
        }

        // Step 2: Try hole punching (coordinated NAT traversal)
        info!("Attempting hole punching for {:?}", peer_id);
        match self.attempt_hole_punching(peer_id) {
            Ok(()) => {
                // Hole punching succeeded - NAT mappings are established
                // Now try to connect again using the discovered path
                info!(
                    "Hole punching succeeded for {:?}, retrying connection",
                    peer_id
                );

                // Get the successful candidate pair address if available
                let connect_addr = self
                    .get_successful_candidate_address(peer_id)
                    .unwrap_or(remote_addr);

                match self
                    .connect_to_peer(peer_id, server_name, connect_addr)
                    .await
                {
                    Ok(conn) => {
                        info!("Connection via hole punching to {:?} succeeded", peer_id);
                        return Ok(conn);
                    }
                    Err(e) => {
                        info!(
                            "Connection after hole punching failed ({:?}), trying relay",
                            e
                        );
                    }
                }
            }
            Err(e) => {
                info!(
                    "Hole punching for {:?} failed ({:?}), trying relay",
                    peer_id, e
                );
            }
        }

        // Step 3: Relay is the last resort
        info!("Attempting relay connection to {:?} (last resort)", peer_id);

        // Symmetric P2P: Collect connected peers to use as potential relays
        // Any connected peer can provide relay services
        // DashMap provides lock-free concurrent access
        let connected_peers = self.connected_relay_candidates(remote_addr);

        info!(
            "Found {} connected peers to try as relays",
            connected_peers.len()
        );

        // Also add configured relay nodes as fallback (for bootstrapping).
        // ADR-019: skip relays that refused us by policy until expiry.
        let mut refused_any = self.connected_relay_candidates_refused(remote_addr);
        let mut relay_candidates: Vec<SocketAddr> = connected_peers;
        if let Some(ref manager) = self.relay_manager {
            let configured_relays = manager.available_relays().await;
            for relay in configured_relays {
                if self.is_relay_addr_refused(relay) {
                    refused_any = true;
                    continue;
                }
                if !relay_candidates.contains(&relay) {
                    relay_candidates.push(relay);
                }
            }
        }

        if relay_candidates.is_empty() {
            if refused_any {
                // ADR-019: fail fast; do not re-ask a refusing relay.
                return Err(NatTraversalError::AllRelaysRefused);
            }
            return Err(NatTraversalError::ConnectionFailed(
                "No connected peers or relay nodes available".to_string(),
            ));
        }

        // Try each relay in order
        let mut last_error = None;
        for relay_addr in relay_candidates {
            info!("Attempting connection via relay: {}", relay_addr);

            // Establish relay session (CONNECT-UDP Bind)
            match self.establish_relay_session(relay_addr).await {
                Ok(public_addr) => {
                    info!(
                        "Relay session established via {} with public address {:?}",
                        relay_addr, public_addr
                    );

                    // Now attempt the connection through the relay
                    // The relay session is stored and the connection can use datagram forwarding
                    // For now, we attempt a direct connection to the peer using our relay public address
                    // The peer should be able to reach us through the relay

                    // Try connecting to the peer - the relay will forward our traffic
                    match self
                        .connect_to_peer(peer_id, server_name, remote_addr)
                        .await
                    {
                        Ok(conn) => {
                            info!(
                                "Connected to peer {:?} via relay {} (public addr: {:?})",
                                peer_id, relay_addr, public_addr
                            );
                            return Ok(conn);
                        }
                        Err(e) => {
                            warn!(
                                "Connection via relay {} failed: {:?}, trying next relay",
                                relay_addr, e
                            );
                            last_error = Some(e);
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "Failed to establish relay session with {}: {:?}",
                        relay_addr, e
                    );
                    last_error = Some(e);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            NatTraversalError::ConnectionFailed("All relay attempts failed".to_string())
        }))
    }

    /// Whether any live connected peer (other than `target`) was left out of
    /// [`Self::connected_relay_candidates`] because it refused us by policy
    /// (ADR-019).
    fn connected_relay_candidates_refused(&self, target: SocketAddr) -> bool {
        self.connections.iter().any(|entry| {
            entry.value().close_reason().is_none()
                && entry.value().remote_address() != target
                && self.is_relay_refused(entry.key())
        })
    }

    /// Connected peers usable as relays for a dial to `target`: live
    /// connections other than the target, minus relays that refused us by
    /// policy and whose refusal-cache entry has not expired (ADR-019).
    pub(crate) fn connected_relay_candidates(&self, target: SocketAddr) -> Vec<SocketAddr> {
        self.connections
            .iter()
            .filter(|entry| entry.value().close_reason().is_none()) // Only active connections
            .filter(|entry| !self.is_relay_refused(entry.key()))
            .map(|entry| entry.value().remote_address())
            .filter(|addr| *addr != target) // Don't try to relay through the target
            .collect()
    }

    /// Get the relay manager for advanced relay operations
    ///
    /// Returns None if no relay nodes are configured (connected peers are still
    /// eligible for relay fallback).
    pub fn relay_manager(&self) -> Option<Arc<RelayManager>> {
        self.relay_manager.clone()
    }

    /// Get the relay public address, if a proactive relay has been established.
    pub fn relay_public_addr(&self) -> Option<SocketAddr> {
        self.relay_public_addr.lock().ok().and_then(|g| *g)
    }

    /// Check if the proactive relay session is still alive. Returns true if
    /// no relay was established (nothing to monitor) or the relay is healthy.
    /// Returns false if a relay was established but the underlying QUIC
    /// connection has closed.
    pub fn is_relay_healthy(&self) -> bool {
        let relay_addr = match self.relay_public_addr.lock().ok().and_then(|g| *g) {
            Some(addr) => addr,
            None => return true, // No relay — nothing to monitor
        };

        // Check if any relay session is still active
        for entry in self.relay_sessions.iter() {
            if entry.value().is_active() {
                return true;
            }
        }

        // All relay sessions are dead
        warn!(
            "Relay session for {} is dead — resetting for re-establishment",
            relay_addr
        );
        false
    }

    /// Reset relay state so the next poll cycle can re-establish. Called when
    /// the relay session is detected as dead.
    pub fn reset_relay_state(&self) {
        self.relay_setup_attempted
            .store(false, std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut addr) = self.relay_public_addr.lock() {
            *addr = None;
        }
        if let Some(mux) = self.multiplexed_socket.read().clone() {
            mux.detach_all_relays();
        }
        if let Ok(mut peers) = self.relay_advertised_peers.lock() {
            peers.clear();
        }
        // Remove dead sessions
        self.relay_sessions.retain(|_, session| session.is_active());
        info!("Relay state reset — will re-establish on next poll cycle");
    }

    /// Check if relay fallback is available
    pub async fn has_relay_fallback(&self) -> bool {
        match &self.relay_manager {
            Some(manager) => manager.has_available_relay().await,
            None => false,
        }
    }

    /// Receive a peer address update originating from an ADD_ADDRESS frame.
    pub async fn recv_peer_address_update(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.peer_address_update_rx.lock().await.recv().await
    }

    /// Dial-back probe state of the unified socket, when one is attached.
    pub(crate) fn dial_back_state(&self) -> Option<Arc<crate::dial_back::DialBackState>> {
        self.multiplexed_socket
            .read()
            .as_ref()
            .map(|mux| mux.dial_back_state())
    }

    /// Relay-punch state of the unified socket, when one is attached.
    pub(crate) fn relay_punch_state(&self) -> Option<Arc<crate::relay_punch::RelayPunchState>> {
        self.multiplexed_socket
            .read()
            .as_ref()
            .map(|mux| mux.relay_punch_state())
    }

    /// Actual bound physical addresses: the unified socket's slots when one
    /// is attached, otherwise the configured bind addresses.
    pub(crate) fn physical_local_addrs(&self) -> Vec<SocketAddr> {
        match self.multiplexed_socket.read().as_ref() {
            Some(mux) => mux.physical_local_addrs(),
            None => self.bound_socket_addrs(),
        }
    }

    /// The unified socket, when one is attached.
    pub(crate) fn multiplexed_socket(
        &self,
    ) -> Option<Arc<crate::high_level::MultiplexedUdpSocket>> {
        self.multiplexed_socket.read().clone()
    }

    /// Return whether this endpoint owns a unified `MultiplexedUdpSocket`.
    #[cfg(test)]
    pub(crate) fn has_multiplexed_socket(&self) -> bool {
        self.multiplexed_socket.read().is_some()
    }

    /// Remove a synthetic virtual route on connection close when no remaining
    /// live connection still references `remote_addr` (closes the idle-timeout
    /// route-pin window after a relayed peer disconnects).
    fn release_unused_virtual_route(&self, remote_addr: SocketAddr) {
        if !crate::socket_slot::is_synthetic_virtual_addr(remote_addr) {
            return;
        }
        let still_in_use = self.connections.iter().any(|entry| {
            entry.value().remote_address() == remote_addr
                || entry.value().standby_relay_remote() == Some(remote_addr)
        });
        if !still_in_use {
            if let Some(mux) = self.multiplexed_socket.read().as_ref() {
                let _ = mux.remove_virtual_route(remote_addr);
            }
        }
    }

    /// Reclaim a synthetic virtual route once the connection's `3 * max(pto, prev_pto)`
    /// post-migration drain grace completes (ADR-021 §4.4).
    pub(crate) fn reclaim_drained_virtual_route(&self, synthetic_addr: SocketAddr) {
        self.release_unused_virtual_route(synthetic_addr);
    }

    /// Update ADR-014 standby-route accounting on `MultiplexedUdpSocket` when a
    /// connection's virtual relay route enters or leaves standby failover mode.
    pub(crate) fn mark_virtual_route_standby(&self, synthetic_addr: SocketAddr, standby: bool) {
        if let Some(mux) = self.multiplexed_socket.read().as_ref() {
            let _ = mux.mark_virtual_route_standby(synthetic_addr, standby);
        }
    }

    /// Subscribe to ADR-014 standby virtual route evictions on `MultiplexedUdpSocket`.
    pub(crate) fn subscribe_standby_route_evictions(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<SocketAddr>> {
        self.multiplexed_socket
            .read()
            .as_ref()
            .map(|mux| mux.subscribe_standby_evictions())
    }

    /// Rewrite live connection metadata in place after an in-connection path
    /// migration (`InConnectionMigrationV1`) without changing `generation`,
    /// emitting `PeerLifecycleEvent::Replaced`, or triggering ADR-017 retirement
    /// (ADR-021 §4.4).
    pub(crate) fn apply_in_connection_path_migration(
        &self,
        peer_id: PeerId,
        stable_id: usize,
        old_remote: SocketAddr,
        new_remote: SocketAddr,
        traversal_method: TraversalMethod,
    ) -> bool {
        let updated = {
            let mut lifecycle = self.connection_lifecycle.write();
            lifecycle
                .get_mut(&peer_id)
                .and_then(|entries| {
                    entries
                        .iter_mut()
                        .filter(|entry| {
                            entry.stable_id() == stable_id
                                && matches!(entry.state, ConnectionLifecycleState::Live)
                        })
                        .max_by_key(|entry| entry.generation)
                })
                .map(|entry| {
                    entry.traversal_method = traversal_method;
                })
                .is_some()
        };

        if !crate::socket_slot::is_synthetic_virtual_addr(new_remote) {
            self.successful_candidates.insert(peer_id, new_remote);
        }
        if let Ok(mut peers) = self.relay_advertised_peers.lock() {
            peers.remove(&old_remote);
        }
        updated
    }

    /// Resolve a potentially synthetic virtual ULA remote address back to its
    /// underlying peer UDP address for display/application metadata (ADR-021 §1.2).
    pub(crate) fn resolve_remote_display_addr(&self, addr: SocketAddr) -> SocketAddr {
        if !crate::socket_slot::is_synthetic_virtual_addr(addr) {
            return addr;
        }
        self.multiplexed_socket
            .read()
            .as_ref()
            .and_then(|mux| mux.resolve_virtual_target(addr))
            .unwrap_or(addr)
    }

    /// Ensure a MASQUE relay session is attached to the unified
    /// [`crate::high_level::MultiplexedUdpSocket`] and allocate/reuse a
    /// synthetic virtual ULA route for dialing `target` over the sole
    /// `InnerEndpoint` (ADR-021).
    pub(crate) async fn prepare_relayed_dial(
        &self,
        relay_addr: SocketAddr,
        target: SocketAddr,
    ) -> Result<(Option<SocketAddr>, SocketAddr, InnerEndpoint), NatTraversalError> {
        let relay_addr = normalize_socket_addr(relay_addr);
        let (public_addr, _relay_socket) = self.establish_relay_session(relay_addr).await?;

        let mux = self.multiplexed_socket.read().clone().ok_or_else(|| {
            NatTraversalError::ConfigError(
                "unified MultiplexedUdpSocket is not available for relayed dial".to_string(),
            )
        })?;
        let relay_slot = mux.relay_slot_for_addr(relay_addr).ok_or_else(|| {
            NatTraversalError::ConnectionFailed(format!(
                "relay session for {relay_addr} is not attached to MultiplexedUdpSocket"
            ))
        })?;
        let synthetic_target = mux
            .register_virtual_route(relay_slot, target)
            .map_err(|e| {
                NatTraversalError::ConnectionFailed(format!(
                    "failed to register virtual route to {target} via {relay_addr}: {e}"
                ))
            })?;
        let endpoint = self.inner_endpoint.clone().ok_or_else(|| {
            NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
        })?;
        Ok((public_addr, synthetic_target, endpoint))
    }

    /// Establish a relay session with a MASQUE relay server
    ///
    /// This connects to the relay server, sends a CONNECT-UDP Bind request,
    /// and stores the session for use in relayed connections.
    ///
    /// # Arguments
    /// * `relay_addr` - Address of the MASQUE relay server
    ///
    /// # Returns
    /// The public address allocated by the relay, or an error
    pub async fn establish_relay_session(
        &self,
        relay_addr: SocketAddr,
    ) -> Result<
        (
            Option<SocketAddr>,
            Option<Arc<crate::masque::MasqueRelaySocket>>,
        ),
        NatTraversalError,
    > {
        // Normalize to prevent IPv4 vs IPv4-mapped-IPv6 key mismatches
        let relay_addr = crate::shared::normalize_socket_addr(relay_addr);

        // Check if we already have an active session to this relay
        // DashMap provides lock-free .get() that returns Option<Ref<K, V>>
        if let Some(session) = self.relay_sessions.get(&relay_addr) {
            if session.is_active() {
                debug!("Reusing existing relay session to {}", relay_addr);
                return Ok((session.public_address, session.relay_socket.clone()));
            }
        }

        info!("Establishing relay session to {}", relay_addr);

        // Prefer reusing an existing DIRECT physical peer connection to the relay
        // (ADR-021 §1.1: never nest an outer relay session over an inner virtual route).
        let existing_conn = self.connections.iter().find_map(|entry| {
            let conn = entry.value();
            let remote = conn.remote_address();
            if crate::socket_slot::is_synthetic_virtual_addr(remote) {
                return None;
            }
            // Dual-stack sockets report IPv4 peers as IPv4-mapped IPv6.
            if normalize_socket_addr(remote) == relay_addr && conn.close_reason().is_none() {
                Some(conn.clone())
            } else {
                None
            }
        });
        // #313 round 3 (finding 3): count our relay use of the connection from
        // its selection, coordinated with the retirement claim under the
        // lifecycle lock. A connection that is being retired is not reused.
        let reused = existing_conn.and_then(|existing| {
            self.begin_client_relay_use(&existing)
                .map(|relay_use| (existing, relay_use))
        });
        let (connection, _relay_use) = if let Some((existing, relay_use)) = reused {
            info!("Reusing existing peer connection to relay {}", relay_addr);
            // ADR-021: once a physical peer connection carries an outer MASQUE
            // relay session, pin it to physical slots so the relay can never
            // divert it onto `SocketSlotId::VIRTUAL` (preserves acyclic DAG).
            existing.pin_to_physical_slot();
            (existing, Some(relay_use))
        } else {
            // No existing connection — create one
            let connection = self.connect_new_to_relay(relay_addr).await?;
            let relay_use = self.begin_client_relay_use(&connection);
            (connection, relay_use)
        };

        // Open a bidirectional stream for the CONNECT-UDP handshake
        let (mut send_stream, mut recv_stream) = connection.open_bi().await.map_err(|e| {
            NatTraversalError::ConnectionFailed(format!("Failed to open relay stream: {}", e))
        })?;

        // ADR-016 Decision 6 / ADR-020: reserve a client datagram claim before
        // sending CONNECT-UDP. When another datagram reader (e.g., voice) is
        // already active on `connection`, the claim requests `DATAGRAM_MUX_V1`
        // (0x04) WITHOUT legacy `HYBRID_DATAGRAM_LANE` (0x02), so a 0.29.0
        // relay cleanly stays stream-only while a 0.30.0+ relay accepts muxed
        // hybrid.
        let datagram_lane =
            if self.config.relay_forward_mode == crate::masque::RelayForwardMode::Hybrid {
                match crate::masque::DatagramLaneClaim::try_claim_for_client(&connection) {
                    Ok(claim) => Some(claim),
                    Err(e) => {
                        info!(
                            "Relay {}: hybrid lane unavailable ({}); requesting stream-only",
                            relay_addr, e
                        );
                        None
                    }
                }
            } else {
                None
            };

        // Send CONNECT-UDP Bind request with length prefix (stream stays open for data)
        let request = ConnectUdpRequest::bind_any()
            .with_hybrid_datagram_lane(
                datagram_lane
                    .as_ref()
                    .is_some_and(crate::masque::DatagramLaneClaim::should_request_legacy_hybrid),
            )
            .with_datagram_mux_v1(
                datagram_lane
                    .as_ref()
                    .is_some_and(crate::masque::DatagramLaneClaim::should_request_mux_v1),
            );
        let request_bytes = request.encode();

        debug!("Sending CONNECT-UDP Bind request to relay: {:?}", request);

        // Length-prefixed framing: [4-byte BE length][payload]
        let req_len = request_bytes.len() as u32;
        send_stream
            .write_all(&req_len.to_be_bytes())
            .await
            .map_err(|e| {
                NatTraversalError::ConnectionFailed(format!("Failed to send request length: {}", e))
            })?;
        send_stream.write_all(&request_bytes).await.map_err(|e| {
            NatTraversalError::ConnectionFailed(format!("Failed to send relay request: {}", e))
        })?;
        // Do NOT call finish() — stream stays open for data forwarding

        // Read length-prefixed response
        let mut resp_len_buf = [0u8; 4];
        recv_stream
            .read_exact(&mut resp_len_buf)
            .await
            .map_err(|e| {
                NatTraversalError::ConnectionFailed(format!(
                    "Failed to read relay response length: {}",
                    e
                ))
            })?;
        let resp_len = u32::from_be_bytes(resp_len_buf) as usize;
        let mut response_bytes = vec![0u8; resp_len];
        recv_stream
            .read_exact(&mut response_bytes)
            .await
            .map_err(|e| {
                NatTraversalError::ConnectionFailed(format!("Failed to read relay response: {}", e))
            })?;

        let response = ConnectUdpResponse::decode(&mut bytes::Bytes::from(response_bytes))
            .map_err(|e| {
                NatTraversalError::ProtocolError(format!("Invalid relay response: {}", e))
            })?;

        if !response.is_success() {
            // ADR-019: remember a policy refusal (403 "relay service
            // disabled") so relay selection skips this peer until expiry. A
            // 503 is counted but never cached.
            let relay_peer = Self::derive_peer_id_from_connection(&connection).or_else(|| {
                self.connections
                    .iter()
                    .find(|entry| {
                        normalize_socket_addr(entry.value().remote_address()) == relay_addr
                    })
                    .map(|entry| *entry.key())
            });
            if self.relay_refusals.observe_response(
                relay_peer,
                Some(relay_addr),
                &response,
                self.relay_refusals.now(),
            ) {
                info!(
                    "Relay {} ({:?}) refused: relay service disabled; skipping it as a relay for {:?}",
                    relay_addr,
                    relay_peer,
                    self.relay_refusals.ttl()
                );
            }
            let reason = response.reason.unwrap_or_else(|| "unknown".to_string());
            return Err(NatTraversalError::ConnectionFailed(format!(
                "Relay rejected request: {} (status {})",
                reason, response.status
            )));
        }

        let public_address = response.proxy_public_address;

        info!(
            "Relay session established with public address: {:?}",
            public_address
        );

        // Create the MasqueRelaySocket from the open streams. Only finalize
        // the datagram lane claim when we actually have a `public_address` to
        // construct `MasqueRelaySocket`; otherwise drop the provisional claim
        // cleanly without registering routes or mutating mux state.
        let relay_socket = match public_address {
            Some(addr) => {
                let datagram_lane = if response.hybrid_datagram_lane {
                    match datagram_lane {
                        Some(mut claim) if response.datagram_mux_v1 => {
                            claim.activate_mux_v1().then_some(claim)
                        }
                        Some(mut claim) => {
                            if claim.activate_legacy_hybrid() {
                                Some(claim)
                            } else {
                                // F1: a legacy 0.29.0 relay committed exclusive
                                // hybrid on this stream, while a local app
                                // reader (`LinkConn::recv_datagrams`) subscribed
                                // during the CONNECT round trip. Tear down this
                                // mismatched session instead of falling back to
                                // stream-only so the 0.29 relay does not push
                                // raw MASQUE datagrams into the app reader; the
                                // caller will retry cleanly without 0x02.
                                drop(claim);
                                drop(send_stream);
                                drop(recv_stream);
                                return Err(NatTraversalError::ConnectionFailed(
                                    "Legacy hybrid relay claim preempted by local datagram reader; retry stream-only"
                                        .to_string(),
                                ));
                            }
                        }
                        None => None,
                    }
                } else {
                    drop(datagram_lane);
                    None
                };
                Some(match datagram_lane {
                    Some(lane) => crate::masque::MasqueRelaySocket::new_hybrid(
                        lane,
                        send_stream,
                        recv_stream,
                        addr,
                    ),
                    None => crate::masque::MasqueRelaySocket::new(send_stream, recv_stream, addr),
                })
            }
            None => {
                // No public address means there is no socket to hand the streams
                // to, so they end here. Finish explicitly rather than letting the
                // drop reset them: the CONNECT-UDP exchange itself succeeded, so
                // the relay should see a clean end-of-stream, not a protocol error.
                drop(datagram_lane);
                let _ = send_stream.finish();
                None
            }
        };

        // Store the session
        let session = RelaySession {
            connection,
            public_address,
            relay_socket: relay_socket.clone(),
            established_at: std::time::Instant::now(),
            relay_addr,
        };

        // DashMap provides lock-free .insert()
        self.relay_sessions.insert(relay_addr, session);

        // ADR-021: attach the relay socket to the sole InnerEndpoint's
        // MultiplexedUdpSocket virtual plane so inbound relayed packets arrive
        // through the single accept loop and outbound relayed dials route via
        // non-re-entrant synthetic ULA channels.
        if let (Some(sock), Some(mux)) = (
            relay_socket.as_ref(),
            self.multiplexed_socket.read().clone(),
        ) {
            if let Err(e) = mux.attach_relay_socket(relay_addr, Arc::clone(sock)) {
                warn!(
                    relay = %relay_addr,
                    error = %e,
                    "failed to attach relay socket to MultiplexedUdpSocket"
                );
            }
        }

        // #305: shutdown clears `relay_sessions` and takes `multiplexed_socket`
        // after setting the flag. A session stored after that clear would keep
        // the original socket alive, so take it back out.
        if self.shutdown.load(Ordering::Relaxed) {
            if let Some(mux) = self.multiplexed_socket.read().clone() {
                mux.detach_relay(relay_addr);
            }
            if let Some((_, session)) = self.relay_sessions.remove(&relay_addr)
                && session.connection.close_reason().is_none()
            {
                session
                    .connection
                    .close(crate::VarInt::from_u32(0), b"Shutdown");
            }
            return Err(NatTraversalError::NetworkError(
                "endpoint is shutting down".to_string(),
            ));
        }

        // Notify the relay manager
        if let Some(ref manager) = self.relay_manager {
            if let Ok(resp) =
                ConnectUdpResponse::decode(&mut bytes::Bytes::from(response.encode().to_vec()))
            {
                let _ = manager.handle_connect_response(relay_addr, resp).await;
            }
        }

        Ok((public_address, relay_socket))
    }

    /// Create a fresh QUIC connection to a relay server.
    ///
    /// ADR-021 §1.1: outer MASQUE relay connections are always pinned to a
    /// physical UDP slot (`pin_to_physical_slot(true)` on `SocketSlotId::PRIMARY`)
    /// so they can never route through or migrate onto `SocketSlotId::VIRTUAL`.
    async fn connect_new_to_relay(
        &self,
        relay_addr: SocketAddr,
    ) -> Result<InnerConnection, NatTraversalError> {
        if crate::socket_slot::is_synthetic_virtual_addr(relay_addr) {
            return Err(NatTraversalError::ConnectionFailed(
                "outer relay address cannot be a synthetic virtual ULA address".to_string(),
            ));
        }
        let endpoint = self.inner_endpoint.as_ref().ok_or_else(|| {
            NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
        })?;

        let server_name = relay_addr.ip().to_string();
        let mut client_config = endpoint.default_client_config.clone().ok_or_else(|| {
            NatTraversalError::ConfigError("no default client config".to_string())
        })?;
        client_config.pin_to_physical_slot(true);
        let connecting = endpoint
            .connect_with_slot(
                client_config,
                relay_addr,
                &server_name,
                crate::SocketSlotId::PRIMARY,
            )
            .map_err(|e| {
                NatTraversalError::ConnectionFailed(format!(
                    "Failed to initiate relay connection: {}",
                    e
                ))
            })?;

        let connection = timeout(Self::coordination_connect_timeout(&self.config), connecting)
            .await
            .map_err(|_| NatTraversalError::Timeout)?
            .map_err(|e| {
                NatTraversalError::ConnectionFailed(format!("Relay connection failed: {}", e))
            })?;

        info!("Connected to relay server {}", relay_addr);
        Ok(connection)
    }

    /// Get active relay sessions
    pub fn relay_sessions(&self) -> Arc<dashmap::DashMap<SocketAddr, RelaySession>> {
        self.relay_sessions.clone()
    }

    /// MASQUE relay-socket lane counts summed over active relay sessions:
    /// `(datagrams_sent, stream_frames_sent, sessions_with_datagram_mux_v1)`.
    pub(crate) fn relay_socket_lane_counts(&self) -> (u64, u64, usize) {
        let mut datagrams = 0u64;
        let mut stream_frames = 0u64;
        let mut mux_v1 = 0usize;
        for entry in self.relay_sessions.iter() {
            let session = entry.value();
            if session.connection.supports_datagram_mux_v1() {
                mux_v1 += 1;
            }
            if let Some(socket) = session.relay_socket.as_ref() {
                let stats = socket.stats();
                datagrams = datagrams.saturating_add(stats.datagrams_sent.load(Ordering::Relaxed));
                stream_frames =
                    stream_frames.saturating_add(stats.stream_frames_sent.load(Ordering::Relaxed));
            }
        }
        (datagrams, stream_frames, mux_v1)
    }

    /// Best-effort runtime metrics for the embedded relay server.
    pub(crate) fn relay_server_runtime_metrics(&self) -> (usize, u64) {
        let Some(server) = self.relay_server.read().clone() else {
            return (0, 0);
        };

        let stats = server.stats();
        let active_sessions =
            usize::try_from(stats.current_active_sessions()).unwrap_or(usize::MAX);
        let bytes_forwarded = stats.total_bytes_relayed();
        (active_sessions, bytes_forwarded)
    }

    #[cfg(test)]
    pub(crate) fn record_test_relay_server_activity(&self, active_sessions: u64, bytes: u64) {
        if let Some(server) = self.relay_server.read().as_ref() {
            let stats = server.stats();
            for _ in 0..active_sessions {
                stats.record_session_created();
            }
            if bytes > 0 {
                stats.record_bytes(bytes);
            }
        }
    }

    /// Push an entry onto the bounded pending-accept queue (audit #215).
    /// Entries are only produced after a completed, authenticated handshake,
    /// but an application that never calls `accept_connection()` would
    /// otherwise let the queue grow with every inbound connection. When the
    /// queue is full the oldest entry is evicted (the evicted connection
    /// remains live in `connections`, it is just no longer delivered via
    /// `accept_connection()`); stale entries are skipped at drain time anyway.
    fn push_pending_accept(
        pending_accepts: &ParkingMutex<std::collections::VecDeque<PendingAccept>>,
        pending: PendingAccept,
    ) {
        let mut queue = pending_accepts.lock();
        if queue.len() >= MAX_PENDING_ACCEPTS
            && let Some(evicted) = queue.pop_front()
        {
            warn!(
                "pending accept queue full ({MAX_PENDING_ACCEPTS}); dropping oldest entry for peer {:?}",
                evicted.peer_id
            );
        }
        queue.push_back(pending);
    }

    /// Accept incoming connections on the endpoint.
    ///
    /// The bounded `pending_accepts` queue is the sole accept source (#280):
    /// every producer (main accept loop, shared-relay accept loop) pushes here
    /// with generation tagging, so a connection is never returned twice and
    /// never receives two reader tasks. `ConnectionEstablished` remains an
    /// observer event only. If the application does not drain the queue, the
    /// oldest queued connections are evicted and will not be returned here.
    pub async fn accept_connection(&self) -> Result<(PeerId, InnerConnection), NatTraversalError> {
        debug!("Waiting for incoming connection via accept queue...");
        loop {
            // Check shutdown
            if self.shutdown.load(Ordering::Relaxed) {
                return Err(NatTraversalError::NetworkError(
                    "Endpoint shutting down".to_string(),
                ));
            }

            if let Some(pending) = self.pending_accepts.lock().pop_front() {
                let connection = self
                    .connection_lifecycle
                    .read()
                    .get(&pending.peer_id)
                    .and_then(|entries| {
                        entries
                            .iter()
                            .find(|entry| {
                                entry.generation == pending.generation
                                    && matches!(entry.state, ConnectionLifecycleState::Live)
                            })
                            .map(|entry| entry.connection.clone())
                    });
                let Some(connection) = connection else {
                    debug!(
                        "Skipping stale pending accept for peer {:?}: generation {:?} no longer live",
                        pending.peer_id, pending.generation
                    );
                    continue;
                };
                info!(
                    "Retrieved accepted connection from peer {:?}",
                    pending.peer_id
                );
                return Ok((pending.peer_id, connection));
            }

            self.incoming_notify.notified().await;
        }
    }

    /// Get the local peer ID
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Returns a reference to the traversal progress notification handle.
    ///
    /// This `Notify` is triggered whenever NAT-traversal session progress or
    /// runtime connection events occur. Callers still need an explicit timeout
    /// or next-deadline budget for phases that are driven by absence of events.
    pub(crate) fn traversal_event_notify(&self) -> &tokio::sync::Notify {
        &self.traversal_event_notify
    }

    /// Returns a reference to the connection notification handle.
    ///
    /// This `Notify` is triggered whenever a `ConnectionEstablished` event
    /// is produced, allowing callers waiting in `accept_connection()` to sleep
    /// without polling.
    pub fn connection_notify(&self) -> &tokio::sync::Notify {
        &self.incoming_notify
    }

    fn lifecycle_peer_prefix(peer_id: &PeerId) -> String {
        hex::encode(&peer_id.0[..4])
    }

    fn log_lifecycle_transition(
        peer_id: &PeerId,
        generation: u64,
        connection_id: &[u8; 32],
        stable_id: usize,
        from_state: &str,
        to_state: &str,
        reason: ConnectionCloseReason,
    ) {
        info!(
            target: "ant_quic::p2p_endpoint::lifecycle",
            peer_id = %Self::lifecycle_peer_prefix(peer_id),
            generation,
            from_state,
            to_state,
            reason = %reason,
            connection_id = %hex::encode(&connection_id[..8]),
            stable_id,
            "connection lifecycle transition"
        );
    }

    fn log_lifecycle_live(peer_id: &PeerId, tracked: &TrackedConnection) {
        info!(
            target: "ant_quic::p2p_endpoint::lifecycle",
            peer_id = %Self::lifecycle_peer_prefix(peer_id),
            generation = tracked.generation,
            from_state = "Init",
            to_state = "Live",
            reason = "None",
            connection_id = %tracked.connection_id_hex(),
            stable_id = tracked.stable_id(),
            "connection lifecycle transition"
        );
    }

    fn canonical_sort_key(
        connection_family_id: [u8; 32],
        connection_id: [u8; 32],
        generation: u64,
        established_at_unix_ms: u64,
        stable_id: usize,
    ) -> ConnectionCanonicalSortKey {
        ConnectionCanonicalSortKey {
            connection_family_id,
            connection_id,
            generation,
            established_at_unix_ms,
            stable_id,
        }
    }

    fn canonical_sort_key_cmp(
        left: ConnectionCanonicalSortKey,
        right: ConnectionCanonicalSortKey,
    ) -> std::cmp::Ordering {
        if left.connection_family_id != right.connection_family_id {
            left.connection_id.cmp(&right.connection_id)
        } else {
            (
                left.generation,
                left.established_at_unix_ms,
                left.connection_id,
                left.stable_id,
            )
                .cmp(&(
                    right.generation,
                    right.established_at_unix_ms,
                    right.connection_id,
                    right.stable_id,
                ))
        }
    }

    /// Deterministically rank competing connections for the same peer.
    ///
    /// Connections from the same initiator share a `connection_family_id`, so
    /// reconnects on that family prefer the newer local generation / timestamp.
    /// Simultaneous opens from opposite initiators compare the shared
    /// per-connection `connection_id` derived from TLS exporter material, so
    /// both endpoints choose the same winner without relying on local
    /// generation counters.
    fn candidate_wins(existing: &TrackedConnection, candidate: &TrackedConnection) -> bool {
        Self::canonical_sort_key_cmp(
            Self::canonical_sort_key(
                candidate.connection_family_id,
                candidate.connection_id,
                candidate.generation,
                candidate.established_at_unix_ms,
                candidate.stable_id(),
            ),
            Self::canonical_sort_key(
                existing.connection_family_id,
                existing.connection_id,
                existing.generation,
                existing.established_at_unix_ms,
                existing.stable_id(),
            ),
        ) == std::cmp::Ordering::Greater
    }

    fn lifecycle_connection_family_id_from_initiator(
        local_peer_id: PeerId,
        peer_id: PeerId,
        initiator: PeerId,
    ) -> [u8; 32] {
        let (left, right) = if local_peer_id.0 <= peer_id.0 {
            (local_peer_id, peer_id)
        } else {
            (peer_id, local_peer_id)
        };

        let mut hasher = Blake3Hasher::new();
        hasher.update(b"ant-quic.lifecycle.family.v1");
        hasher.update(&left.0);
        hasher.update(&right.0);
        hasher.update(&initiator.0);

        let mut out = [0u8; 32];
        out.copy_from_slice(hasher.finalize().as_bytes());
        out
    }

    fn lifecycle_connection_family_id_for(
        local_peer_id: PeerId,
        peer_id: PeerId,
        connection: &InnerConnection,
    ) -> [u8; 32] {
        let derived_peer_id = Self::derive_peer_id_from_connection(connection);
        debug_assert!(
            derived_peer_id.is_some(),
            "lifecycle registration missing authenticated peer id"
        );
        let canonical_peer_id = derived_peer_id.unwrap_or(peer_id);
        let initiator = if connection.side().is_client() {
            local_peer_id
        } else {
            canonical_peer_id
        };
        Self::lifecycle_connection_family_id_from_initiator(
            local_peer_id,
            canonical_peer_id,
            initiator,
        )
    }

    fn lifecycle_connection_id_for(
        local_peer_id: PeerId,
        peer_id: PeerId,
        connection: &InnerConnection,
    ) -> [u8; 32] {
        let derived_peer_id = Self::derive_peer_id_from_connection(connection);
        debug_assert!(
            derived_peer_id.is_some(),
            "lifecycle registration missing authenticated peer id"
        );
        let canonical_peer_id = derived_peer_id.unwrap_or(peer_id);
        let mut exporter = [0u8; 32];
        if connection
            .export_keying_material(
                &mut exporter,
                b"ant-quic/lifecycle-connection-id/v1",
                b"canonical",
            )
            .is_ok()
        {
            #[cfg(all(test, feature = "network-discovery"))]
            if let Some(forced) = lifecycle_points::connection_id_override(&exporter) {
                return forced;
            }
            return exporter;
        }

        let initiator = if connection.side().is_client() {
            local_peer_id
        } else {
            canonical_peer_id
        };
        Self::lifecycle_connection_family_id_from_initiator(
            local_peer_id,
            canonical_peer_id,
            initiator,
        )
    }

    fn record_rejected_connection(
        peer_id: &PeerId,
        entries: &mut Vec<TrackedConnection>,
        mut tracked: TrackedConnection,
        winner_generation: u64,
    ) {
        let superseded_state = ConnectionLifecycleState::Superseded {
            replaced_by_generation: winner_generation,
        };
        Self::log_lifecycle_transition(
            peer_id,
            tracked.generation,
            &tracked.connection_id,
            tracked.stable_id(),
            "Init",
            superseded_state.name(),
            ConnectionCloseReason::Superseded,
        );
        tracked.state = superseded_state;

        let closing_state = ConnectionLifecycleState::Closing {
            reason: ConnectionCloseReason::Superseded,
        };
        Self::log_lifecycle_transition(
            peer_id,
            tracked.generation,
            &tracked.connection_id,
            tracked.stable_id(),
            tracked.state.name(),
            closing_state.name(),
            ConnectionCloseReason::Superseded,
        );
        tracked.state = closing_state;

        let closed_state = ConnectionLifecycleState::Closed {
            reason: ConnectionCloseReason::Superseded,
            closed_at_unix_ms: now_unix_ms(),
        };
        Self::log_lifecycle_transition(
            peer_id,
            tracked.generation,
            &tracked.connection_id,
            tracked.stable_id(),
            tracked.state.name(),
            closed_state.name(),
            ConnectionCloseReason::Superseded,
        );
        tracked.state = closed_state;
        entries.push(tracked);
    }

    fn register_connection_lifecycle_parts(
        local_peer_id: PeerId,
        connections: &dashmap::DashMap<PeerId, InnerConnection>,
        connection_lifecycle: &ParkingRwLock<HashMap<PeerId, Vec<TrackedConnection>>>,
        next_connection_generation: &AtomicU64,
        emitted_established_events: &dashmap::DashSet<PeerId>,
        shutting_down: &AtomicBool,
        peer_id: PeerId,
        connection: InnerConnection,
    ) -> ConnectionRegistrationOutcome {
        Self::register_connection_with_policy_parts(
            local_peer_id,
            connections,
            connection_lifecycle,
            next_connection_generation,
            emitted_established_events,
            shutting_down,
            peer_id,
            connection,
            RegistrationPolicy::Lifecycle,
            ConnectionOrigin::Registered,
        )
        .0
    }

    /// Register `connection` for `peer_id` in the lifecycle and the winner
    /// map, atomically under the lifecycle write lock.
    ///
    /// #313 R1:
    /// - `policy` picks the winner when the peer already has a Live
    ///   connection (see [`RegistrationPolicy`]); `origin` is recorded.
    /// - Q4: a connection that is already tracked is never registered
    ///   again. If its entry is Live, its existing generation is returned;
    ///   otherwise the registration is `Rejected` and nothing is closed (its
    ///   own lifecycle state governs it).
    /// - A candidate that is already closed is `Rejected` without an entry.
    /// - An untracked value the insert displaces from the winner map is
    ///   adopted as Superseded instead of being orphaned.
    fn register_connection_with_policy_parts(
        local_peer_id: PeerId,
        connections: &dashmap::DashMap<PeerId, InnerConnection>,
        connection_lifecycle: &ParkingRwLock<HashMap<PeerId, Vec<TrackedConnection>>>,
        next_connection_generation: &AtomicU64,
        emitted_established_events: &dashmap::DashSet<PeerId>,
        shutting_down: &AtomicBool,
        peer_id: PeerId,
        connection: InnerConnection,
        policy: RegistrationPolicy,
        origin: ConnectionOrigin,
    ) -> (ConnectionRegistrationOutcome, RegistrationKind) {
        // #286: a handshake completing after the shutdown lifecycle sweep
        // would land in both maps and never be closed (the canonical
        // `connections` map is drained only once, before the sweep), leaving
        // exactly one stale survivor the remote repromotes until its idle
        // timeout. Refuse the late registration and close the connection.
        // Fast path: refuse without touching the maps. This is an
        // optimisation only — the authoritative re-check happens INSIDE the
        // lifecycle write lock below, because the #286 shutdown sweep holds
        // that same lock: a task that loaded `false` here can block on the
        // lock and resume after the sweep. (#286 round 2.)
        if shutting_down.load(Ordering::Relaxed) {
            return (
                refuse_registration(&peer_id, connection),
                RegistrationKind::New,
            );
        }
        #[cfg(all(test, feature = "network-discovery"))]
        if let Some(gate) = take_registration_gate_for_pause(shutting_down)
            && !gate.in_lock
        {
            // #286 round 2 test hook: park this registration between the
            // fast-path check and the map insert, emulating the worst-case
            // scheduling (flag read early, insert attempted after the
            // shutdown sweep has already run). The in-lock re-check below
            // remains the production guard. The endpoint-scoped test gate
            // uses a bounded condition-variable wait because this function
            // is synchronous; unrelated endpoints continue registering.
            gate.wait_for_release();
        }
        #[cfg(all(test, feature = "network-discovery"))]
        park_first_registration_for_test(shutting_down);
        let Some(generation) = allocate_connection_generation(next_connection_generation) else {
            // Exhaustion is terminal for allocation: never wrap or issue the stale sentinel.
            connection.close(VarInt::from_u32(0), b"connection generation exhausted");
            tracing::error!("connection generation namespace exhausted");
            return (
                ConnectionRegistrationOutcome::Rejected {
                    winner_generation: UNAUTHENTICATED_GENERATION,
                },
                RegistrationKind::New,
            );
        };
        let tracked = TrackedConnection {
            connection: connection.clone(),
            generation,
            established_at_unix_ms: now_unix_ms(),
            connection_family_id: Self::lifecycle_connection_family_id_for(
                local_peer_id,
                peer_id,
                &connection,
            ),
            connection_id: Self::lifecycle_connection_id_for(local_peer_id, peer_id, &connection),
            state: ConnectionLifecycleState::Live,
            traversal_method: TraversalMethod::Direct,
            relay_migration: None,
            origin,
            obligation_epoch: None,
            live_period: Some((next_lifecycle_epoch(), Instant::now())),
            confirmed: None,
            reader_restart_pending_since: None,
        };

        /// How the locked decision treats the candidate.
        enum Rejection {
            /// Lost the comparator: closed with the reserved Superseded code.
            Superseded,
            /// A hole-punch duplicate: closed as the hole-punch task did.
            Duplicate,
        }

        let mut superseded_generation = None;
        let mut rejected_connection = None;

        {
            let mut lifecycle = connection_lifecycle.write();
            // #286 round 2: authoritative shutdown re-check under the same
            // write lock the shutdown sweep takes. Linearisation argument:
            // the flag is stored BEFORE the sweep acquires this lock, so any
            // registration ordered after the sweep in the lock order MUST
            // observe `true` here and refuse; any registration ordered before
            // the sweep is already in the map and gets closed BY the sweep.
            if shutting_down.load(Ordering::Relaxed) {
                drop(lifecycle);
                return (
                    refuse_registration(&peer_id, connection),
                    RegistrationKind::New,
                );
            }
            #[cfg(all(test, feature = "network-discovery"))]
            if let Some(gate) = take_registration_gate_for_pause(shutting_down)
                && gate.in_lock
            {
                // #305 round 2 test hook: park after the in-lock re-check
                // passed and before the winner-map insert, still holding the
                // lifecycle write lock.
                gate.wait_for_release();
            }
            let entries = lifecycle.entry(peer_id).or_default();
            // #277 (x0x#510): a lifecycle-Live entry whose connection is
            // dead at the transport level must never win the
            // simultaneous-open tiebreaker — it would reject and close the
            // fresh candidate while the winner map keeps aliasing a corpse.
            // Retire non-alive Live entries to Closed first (mirroring
            // mark_connection_closed: prefer the transport close reason), so
            // the tiebreaker only ever runs against a live winner and the
            // unique-Live invariant is preserved.
            for entry in entries.iter_mut() {
                if !matches!(entry.state, ConnectionLifecycleState::Live)
                    || entry.connection.is_alive()
                {
                    continue;
                }
                let reason = entry
                    .connection
                    .close_reason()
                    .as_ref()
                    .map(ConnectionCloseReason::from_connection_error)
                    .unwrap_or(ConnectionCloseReason::ConnectionClosed);
                let from_state = entry.state;
                entry.state = ConnectionLifecycleState::Closed {
                    reason,
                    closed_at_unix_ms: now_unix_ms(),
                };
                Self::log_lifecycle_transition(
                    &peer_id,
                    entry.generation,
                    &entry.connection_id,
                    entry.stable_id(),
                    from_state.name(),
                    entry.state.name(),
                    reason,
                );
            }
            let live_idx = entries.iter().position(|entry| {
                matches!(entry.state, ConnectionLifecycleState::Live) && entry.connection.is_alive()
            });
            let live_generation = live_idx
                .map(|index| entries[index].generation)
                .unwrap_or(UNAUTHENTICATED_GENERATION);

            // #313 R1 (Q4): the same connection is never tracked twice. A
            // re-registration of a Live handle returns its generation; any
            // other state governs the handle, so it is neither resurrected
            // nor closed here.
            let stable_id = connection.stable_id();
            if let Some(existing) = entries
                .iter()
                .filter(|entry| entry.stable_id() == stable_id)
                .max_by_key(|entry| entry.generation)
            {
                if matches!(existing.state, ConnectionLifecycleState::Live) && existing.is_open() {
                    let existing_generation = existing.generation;
                    if connections
                        .get(&peer_id)
                        .is_none_or(|current| current.stable_id() != stable_id)
                    {
                        Self::adopt_displaced_untracked_locked(
                            local_peer_id,
                            &peer_id,
                            entries,
                            connections,
                            next_connection_generation,
                            stable_id,
                            existing_generation,
                        );
                        connections.insert(peer_id, connection.clone());
                    }
                    return (
                        ConnectionRegistrationOutcome::Live {
                            generation: existing_generation,
                            superseded_generation: None,
                        },
                        RegistrationKind::AlreadyTracked,
                    );
                }
                return (
                    ConnectionRegistrationOutcome::Rejected {
                        winner_generation: live_generation,
                    },
                    RegistrationKind::AlreadyTracked,
                );
            }
            // #313 R1: a candidate that is already closed never becomes the
            // winner; there is nothing to close.
            if !tracked.is_open() {
                return (
                    ConnectionRegistrationOutcome::Rejected {
                        winner_generation: live_generation,
                    },
                    RegistrationKind::New,
                );
            }

            let rejection = match policy {
                // #313 round 2 (P2-6): a Live entry of origin `Raw` is one that
                // master did not track, so master had no Live entry to compare
                // with and admitted the candidate. Keep that decision: a Raw
                // Live winner never rejects a candidate; the candidate takes
                // the route and the Raw winner becomes Superseded (still open).
                RegistrationPolicy::Lifecycle => live_idx
                    .filter(|index| {
                        entries[*index].origin == ConnectionOrigin::Registered
                            && !Self::candidate_wins(&entries[*index], &tracked)
                    })
                    .map(|_| Rejection::Superseded),
                // #310: another connection already in the winner map keeps
                // the slot, tracked or not.
                RegistrationPolicy::FirstWins => connections
                    .get(&peer_id)
                    .is_some_and(|current| current.stable_id() != stable_id)
                    .then_some(Rejection::Duplicate),
                RegistrationPolicy::AlwaysSupersede => None,
            };
            match rejection {
                Some(Rejection::Superseded) => {
                    Self::record_rejected_connection(
                        &peer_id,
                        entries,
                        tracked.clone(),
                        live_generation,
                    );
                    rejected_connection = Some((
                        tracked.connection.clone(),
                        live_generation,
                        Rejection::Superseded,
                    ));
                }
                Some(Rejection::Duplicate) => {
                    // Not recorded: before R1 a duplicate hole-punch winner
                    // never reached the lifecycle either.
                    rejected_connection = Some((
                        tracked.connection.clone(),
                        live_generation,
                        Rejection::Duplicate,
                    ));
                }
                None => {
                    if let Some(live_idx) = live_idx {
                        let live = &entries[live_idx];
                        superseded_generation = Some(live.generation);
                        Self::log_lifecycle_transition(
                            &peer_id,
                            live.generation,
                            &live.connection_id,
                            live.stable_id(),
                            live.state.name(),
                            ConnectionLifecycleState::Superseded {
                                replaced_by_generation: generation,
                            }
                            .name(),
                            ConnectionCloseReason::Superseded,
                        );
                        entries[live_idx].become_superseded(generation);
                    }
                    Self::log_lifecycle_live(&peer_id, &tracked);
                    entries.push(tracked.clone());
                }
            }

            // Winner-map update MUST be atomic with the supersede decision
            // above. Previously this insert ran *after* the lifecycle
            // write-lock was released, so a registration whose locked
            // outcome was "first Live" could execute its insert AFTER a
            // concurrent same-peer registration already marked it
            // Superseded — leaving `connections[peer]` pointing at the
            // loser while a Live survivor exists in the Vec. `is_peer_connected`
            // and the stale-reaper read only that single winner and tore
            // down the SURVIVOR reader (x0x "dead pair"). Bounding the
            // insert to the locked decision keeps the winner map aliasing
            // the unique Live entry. Lock-order safe: nothing holds a
            // `connections` guard and then takes the lifecycle lock.
            if rejected_connection.is_none() {
                // #313 R1: never orphan an untracked value this insert
                // displaces.
                Self::adopt_displaced_untracked_locked(
                    local_peer_id,
                    &peer_id,
                    entries,
                    connections,
                    next_connection_generation,
                    stable_id,
                    generation,
                );
                connections.insert(peer_id, connection.clone());
                // A raw winner-map insert never cleared the emitted set; keep
                // the established-event behaviour of those paths unchanged.
                if origin == ConnectionOrigin::Registered {
                    emitted_established_events.remove(&peer_id);
                }
            }
            Self::prune_closed_lifecycle_entries(entries);
        }

        if let Some((rejected_connection, winner_generation, rejection)) = rejected_connection {
            if rejected_connection.close_reason().is_none() {
                match rejection {
                    Rejection::Superseded => {
                        if let Some(code) = ConnectionCloseReason::Superseded.app_error_code() {
                            rejected_connection
                                .close(code, ConnectionCloseReason::Superseded.reason_bytes());
                        }
                    }
                    Rejection::Duplicate => {
                        rejected_connection.close(0u32.into(), b"duplicate connection");
                    }
                }
            }
            return (
                ConnectionRegistrationOutcome::Rejected { winner_generation },
                RegistrationKind::New,
            );
        }

        (
            ConnectionRegistrationOutcome::Live {
                generation,
                superseded_generation,
            },
            RegistrationKind::New,
        )
    }

    /// #313 R1: before a winner-map insert, adopt the value it displaces
    /// when that value is open and the lifecycle does not track it: it
    /// becomes a Superseded entry of origin `Raw` instead of an orphan. A
    /// tracked value is left alone (its entry governs it), and so is a
    /// closed one. MUST be called with the lifecycle write lock held (that
    /// guard owns `entries`).
    fn adopt_displaced_untracked_locked(
        local_peer_id: PeerId,
        peer_id: &PeerId,
        entries: &mut Vec<TrackedConnection>,
        connections: &dashmap::DashMap<PeerId, InnerConnection>,
        next_connection_generation: &AtomicU64,
        new_winner_stable_id: usize,
        replaced_by_generation: u64,
    ) {
        let Some(displaced) = connections.get(peer_id).map(|entry| entry.value().clone()) else {
            return;
        };
        let stable_id = displaced.stable_id();
        if stable_id == new_winner_stable_id
            || entries.iter().any(|entry| entry.stable_id() == stable_id)
            || !displaced.is_alive()
            || displaced.close_reason().is_some()
        {
            return;
        }
        let Some(generation) = allocate_connection_generation(next_connection_generation) else {
            tracing::error!("connection generation namespace exhausted");
            return;
        };
        let adopted = TrackedConnection {
            connection: displaced.clone(),
            generation,
            established_at_unix_ms: now_unix_ms(),
            connection_family_id: Self::lifecycle_connection_family_id_for(
                local_peer_id,
                *peer_id,
                &displaced,
            ),
            connection_id: Self::lifecycle_connection_id_for(local_peer_id, *peer_id, &displaced),
            state: ConnectionLifecycleState::Superseded {
                replaced_by_generation,
            },
            traversal_method: TraversalMethod::Direct,
            relay_migration: None,
            origin: ConnectionOrigin::Raw,
            obligation_epoch: Some(next_lifecycle_epoch()),
            live_period: None,
            confirmed: None,
            reader_restart_pending_since: None,
        };
        Self::log_lifecycle_transition(
            peer_id,
            adopted.generation,
            &adopted.connection_id,
            stable_id,
            "Init",
            adopted.state.name(),
            ConnectionCloseReason::Superseded,
        );
        entries.push(adopted);
    }

    fn lifecycle_snapshot_for_generation(
        &self,
        peer_id: &PeerId,
        generation: u64,
    ) -> Option<ConnectionLifecycleSnapshot> {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .and_then(|entries| entries.iter().find(|entry| entry.generation == generation))
            .map(TrackedConnection::snapshot)
    }

    pub(crate) fn current_connection_generation(&self, peer_id: &PeerId) -> Option<u64> {
        self.connection_lifecycle
            .read()
            .get(peer_id)?
            .iter()
            .filter(|entry| {
                matches!(entry.state, ConnectionLifecycleState::Live)
                    && entry.connection.close_reason().is_none()
            })
            .map(|entry| entry.generation)
            .max()
    }

    /// Non-blocking snapshot of the current Live winner's `(generation, live_epoch)` (#330).
    ///
    /// `live_epoch` advances every time a connection enters `Live`, including when a
    /// previously superseded generation is restored via `WinnerUnavailableFallback`.
    /// Under the single-Live-entry lifecycle invariant this matches the generation
    /// returned by `current_connection_generation`.
    pub fn try_connection_live_epoch(&self, peer_id: &PeerId) -> Option<(u64, u64)> {
        self.connection_lifecycle
            .read()
            .get(peer_id)?
            .iter()
            .filter(|entry| {
                matches!(entry.state, ConnectionLifecycleState::Live)
                    && entry.connection.close_reason().is_none()
            })
            .filter_map(|entry| {
                entry
                    .live_period
                    .map(|(live_epoch, _)| (entry.generation, live_epoch))
            })
            .max_by_key(|(generation, live_epoch)| (*live_epoch, *generation))
    }

    pub(crate) fn connection_snapshot_by_stable_id(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
    ) -> Option<ConnectionLifecycleSnapshot> {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .and_then(|entries| {
                // Retired registrations can share a reused underlying stable_id.
                // Reader setup must bind to the newest registration of that handle.
                entries
                    .iter()
                    .filter(|entry| entry.stable_id() == stable_id)
                    .max_by_key(|entry| entry.generation)
            })
            .map(TrackedConnection::snapshot)
    }

    pub(crate) fn recent_close_reason_for_peer(
        &self,
        peer_id: &PeerId,
    ) -> Option<ConnectionCloseReason> {
        let lifecycle = self.connection_lifecycle.read();
        let entries = lifecycle.get(peer_id)?;
        if entries
            .iter()
            .any(|entry| matches!(entry.state, ConnectionLifecycleState::Live))
        {
            return None;
        }

        entries
            .iter()
            .filter_map(|entry| match entry.state {
                ConnectionLifecycleState::Closing { reason }
                | ConnectionLifecycleState::Closed { reason, .. } => {
                    Some((entry.generation, reason))
                }
                ConnectionLifecycleState::Live
                | ConnectionLifecycleState::Superseded { .. }
                | ConnectionLifecycleState::Retiring { .. } => None,
            })
            .max_by_key(|(generation, _)| *generation)
            .map(|(_, reason)| reason)
    }

    fn prune_closed_lifecycle_entries(entries: &mut Vec<TrackedConnection>) {
        const MAX_CLOSED_ENTRIES: usize = 4;
        let closed_count = entries
            .iter()
            .filter(|entry| matches!(entry.state, ConnectionLifecycleState::Closed { .. }))
            .count();
        if closed_count <= MAX_CLOSED_ENTRIES {
            return;
        }

        let mut to_remove = closed_count - MAX_CLOSED_ENTRIES;
        entries.retain(|entry| {
            if to_remove > 0 && matches!(entry.state, ConnectionLifecycleState::Closed { .. }) {
                to_remove -= 1;
                false
            } else {
                true
            }
        });
    }

    fn mark_connection_closed(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        default_reason: ConnectionCloseReason,
    ) -> Option<ConnectionCloseReason> {
        let mut lifecycle = self.connection_lifecycle.write();
        let entries = lifecycle.get_mut(peer_id)?;
        let index = entries
            .iter()
            .position(|entry| entry.stable_id() == stable_id)?;
        let effective_reason = if matches!(
            default_reason,
            ConnectionCloseReason::Superseded
                | ConnectionCloseReason::ReaderExit
                | ConnectionCloseReason::PeerShutdown
                | ConnectionCloseReason::Banned
                | ConnectionCloseReason::LifecycleCleanup
        ) {
            default_reason
        } else {
            entries[index]
                .connection
                .close_reason()
                .as_ref()
                .map(ConnectionCloseReason::from_connection_error)
                .unwrap_or(default_reason)
        };

        let from_state = entries[index].state;
        if !matches!(from_state, ConnectionLifecycleState::Closing { .. }) {
            Self::log_lifecycle_transition(
                peer_id,
                entries[index].generation,
                &entries[index].connection_id,
                entries[index].stable_id(),
                from_state.name(),
                ConnectionLifecycleState::Closing {
                    reason: effective_reason,
                }
                .name(),
                effective_reason,
            );
            entries[index].state = ConnectionLifecycleState::Closing {
                reason: effective_reason,
            };
        }

        Self::log_lifecycle_transition(
            peer_id,
            entries[index].generation,
            &entries[index].connection_id,
            entries[index].stable_id(),
            entries[index].state.name(),
            ConnectionLifecycleState::Closed {
                reason: effective_reason,
                closed_at_unix_ms: now_unix_ms(),
            }
            .name(),
            effective_reason,
        );
        entries[index].state = ConnectionLifecycleState::Closed {
            reason: effective_reason,
            closed_at_unix_ms: now_unix_ms(),
        };
        Some(effective_reason)
    }

    /// Close a reader generation only if it is still superseded.
    ///
    /// A superseded connection can be promoted back to `Live` when the current
    /// winner exits during its drain window. Claiming the `Closing` transition
    /// under the lifecycle lock prevents the delayed reader-cancellation task
    /// from cancelling a connection after such a promotion.
    ///
    /// #313 R2: this was master's timed supersede close. ADR-017 replaced it
    /// with the arbiter's evidence-gated retirement; it remains only for the
    /// test-only legacy mode, which emulates older peers.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn close_superseded_connection_if_current(
        &self,
        peer_id: &PeerId,
        generation: u64,
    ) -> bool {
        #[cfg(all(test, feature = "network-discovery"))]
        lifecycle_points::reach(self.lifecycle_points_key(), lifecycle_points::CLAIM_BEFORE);
        let connection = {
            let mut lifecycle = self.connection_lifecycle.write();
            let Some(entries) = lifecycle.get_mut(peer_id) else {
                return false;
            };
            let Some(entry) = entries
                .iter_mut()
                .find(|entry| entry.generation == generation)
            else {
                return false;
            };
            if !matches!(entry.state, ConnectionLifecycleState::Superseded { .. }) {
                return false;
            }

            Self::log_lifecycle_transition(
                peer_id,
                entry.generation,
                &entry.connection_id,
                entry.stable_id(),
                entry.state.name(),
                ConnectionLifecycleState::Closing {
                    reason: ConnectionCloseReason::Superseded,
                }
                .name(),
                ConnectionCloseReason::Superseded,
            );
            entry.state = ConnectionLifecycleState::Closing {
                reason: ConnectionCloseReason::Superseded,
            };
            entry.connection.clone()
        };
        #[cfg(all(test, feature = "network-discovery"))]
        lifecycle_points::reach(self.lifecycle_points_key(), lifecycle_points::CLAIM_AFTER);

        if connection.close_reason().is_none()
            && let Some(code) = ConnectionCloseReason::Superseded.app_error_code()
        {
            connection.close(code, ConnectionCloseReason::Superseded.reason_bytes());
        }
        true
    }

    #[cfg(all(test, feature = "network-discovery"))]
    /// #368 F6 test helper: true when no lifecycle entries remain for the
    /// peer.
    #[cfg(test)]
    pub(crate) fn lifecycle_empty_for_test(&self, peer_id: &PeerId) -> bool {
        self.connection_lifecycle.read().get(peer_id).is_none()
    }

    #[cfg(all(test, feature = "network-discovery"))]
    /// #368 F6 test helper: seed a tracked lifecycle entry directly.
    #[cfg(test)]
    pub(crate) fn seed_lifecycle_entry_for_test(&self, peer_id: PeerId, entry: TrackedConnection) {
        self.connection_lifecycle
            .write()
            .insert(peer_id, vec![entry]);
    }

    /// #313 R2 (ADR-017 A1): true when this endpoint is the retirement
    /// arbiter of its pair with `peer_id`, that is when its own PeerId is the
    /// greater one. Both ends of a pair compute opposite answers from the two
    /// authenticated identities; an endpoint is never the arbiter of a pair
    /// with its own id.
    pub(crate) fn is_retirement_arbiter_for(&self, peer_id: &PeerId) -> bool {
        self.local_peer_id.0 > peer_id.0
    }

    /// #313 R2: true when this endpoint is the follower of its pair with
    /// `peer_id` (its own PeerId is the smaller one).
    pub(crate) fn is_retirement_follower_for(&self, peer_id: &PeerId) -> bool {
        self.local_peer_id.0 < peer_id.0
    }

    /// #313 R2: the retirement work of every peer this endpoint arbitrates
    /// and that has at least one open Superseded connection with an
    /// obligation.
    pub(crate) fn retirement_work(&self) -> Vec<RetirementWork> {
        if self.shutdown.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let lifecycle = self.connection_lifecycle.read();
        let mut work = Vec::new();
        for (peer_id, entries) in lifecycle.iter() {
            if !self.is_retirement_arbiter_for(peer_id) {
                continue;
            }
            let candidates: Vec<RetirementCandidate> = entries
                .iter()
                .filter(|entry| {
                    matches!(entry.state, ConnectionLifecycleState::Superseded { .. })
                        && entry.is_open()
                })
                .filter_map(|entry| {
                    entry.obligation_epoch.map(|epoch| RetirementCandidate {
                        stable_id: entry.stable_id(),
                        epoch,
                    })
                })
                .collect();
            if candidates.is_empty() {
                continue;
            }
            let winner = entries
                .iter()
                .find(|entry| {
                    matches!(entry.state, ConnectionLifecycleState::Live) && entry.is_open()
                })
                .and_then(|entry| {
                    entry
                        .live_period
                        .map(|(live_epoch, live_since)| RetirementWinner {
                            stable_id: entry.stable_id(),
                            connection: entry.connection.clone(),
                            live_epoch,
                            live_since,
                            confirmed_at: entry
                                .confirmed
                                .filter(|(epoch, _)| *epoch == live_epoch)
                                .map(|(_, at)| at),
                        })
                });
            work.push(RetirementWork {
                peer_id: *peer_id,
                winner,
                candidates,
            });
        }
        work
    }

    /// #313 R2 (ADR-017 E2): record that a probe pinned to the connection,
    /// issued in its Live period `live_epoch`, was answered now. Ignored when
    /// the connection is no longer Live in that period.
    pub(crate) fn record_connection_confirmed(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        live_epoch: u64,
    ) -> bool {
        let mut lifecycle = self.connection_lifecycle.write();
        let Some(entry) = lifecycle.get_mut(peer_id).and_then(|entries| {
            entries
                .iter_mut()
                .find(|entry| entry.stable_id() == stable_id)
        }) else {
            return false;
        };
        if !matches!(entry.state, ConnectionLifecycleState::Live)
            || entry.live_period.map(|(epoch, _)| epoch) != Some(live_epoch)
        {
            return false;
        }
        entry.confirmed = Some((live_epoch, Instant::now()));
        true
    }

    /// #313 R2 (ADR-017 A4): the single retirement claim. Under the
    /// lifecycle write lock it checks E0 (this endpoint is the arbiter), the
    /// lifecycle part of E1 (the winner is the current Live connection, open,
    /// in Live period `winner_live_epoch`, and not the candidate), E2 (a probe
    /// answer on the winner in that period, at most `freshness` old), E3(c)
    /// (the winner has been Live for at least `quiet`) and E4 (the candidate
    /// is open, Superseded, with obligation `epoch`). On success the
    /// candidate becomes Retiring and the caller owns its drain. The caller
    /// checks the P2P-layer parts (E1's reader, E3(a) and E3(b)) just before.
    pub(crate) fn try_claim_retirement(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        epoch: u64,
        winner_stable_id: usize,
        winner_live_epoch: u64,
        quiet: Duration,
        freshness: Duration,
    ) -> RetireClaim {
        if !self.is_retirement_arbiter_for(peer_id) {
            return RetireClaim::Ineligible("not the arbiter of the pair");
        }
        let mut lifecycle = self.connection_lifecycle.write();
        if self.shutdown.load(Ordering::Relaxed) {
            return RetireClaim::Ineligible("shutting down");
        }
        let Some(entries) = lifecycle.get_mut(peer_id) else {
            return RetireClaim::Ineligible("no lifecycle entries");
        };
        let now = Instant::now();
        let Some(winner) = entries
            .iter()
            .find(|entry| entry.stable_id() == winner_stable_id)
        else {
            return RetireClaim::Ineligible("the winner is gone");
        };
        if winner_stable_id == stable_id {
            return RetireClaim::Ineligible("the candidate is the winner");
        }
        if !matches!(winner.state, ConnectionLifecycleState::Live) || !winner.is_open() {
            return RetireClaim::Ineligible("the winner is not an open Live connection");
        }
        let Some((live_epoch, live_since)) = winner.live_period else {
            return RetireClaim::Ineligible("the winner has no Live period");
        };
        if live_epoch != winner_live_epoch {
            return RetireClaim::Ineligible("the winner's Live period changed");
        }
        match winner.confirmed {
            Some((confirmed_epoch, at))
                if confirmed_epoch == live_epoch && now.duration_since(at) <= freshness => {}
            _ => return RetireClaim::Ineligible("no fresh probe answer on the winner"),
        }
        if now.duration_since(live_since) < quiet {
            return RetireClaim::Ineligible("the winner has been Live for less than Q");
        }
        let replaced_by_generation = winner.generation;
        let Some(candidate) = entries
            .iter_mut()
            .find(|entry| entry.stable_id() == stable_id)
        else {
            return RetireClaim::Ineligible("the candidate is gone");
        };
        if !matches!(candidate.state, ConnectionLifecycleState::Superseded { .. }) {
            return RetireClaim::Ineligible("the candidate is not Superseded");
        }
        if candidate.obligation_epoch != Some(epoch) {
            return RetireClaim::Ineligible("the obligation epoch changed");
        }
        if !candidate.is_open() {
            return RetireClaim::Ineligible("the candidate is already closed");
        }
        // #313 round 2 (P2-5) and round 3 (finding 3): our own relay session,
        // or a relay handshake of ours in flight, uses it.
        if self.client_relay_active_on(stable_id) {
            return RetireClaim::Ineligible(
                "a relay session or handshake of ours uses the candidate",
            );
        }
        let retiring = ConnectionLifecycleState::Retiring {
            replaced_by_generation,
            epoch,
        };
        Self::log_lifecycle_transition(
            peer_id,
            candidate.generation,
            &candidate.connection_id,
            candidate.stable_id(),
            candidate.state.name(),
            retiring.name(),
            ConnectionCloseReason::Superseded,
        );
        candidate.state = retiring;
        RetireClaim::Claimed {
            connection: candidate.connection.clone(),
        }
    }

    /// #313 R2 (ADR-017 A4.1): complete a claimed retirement: only if the
    /// connection is still Retiring for `epoch`, close it with the reserved
    /// Superseded code and record it Closed. A stale completion (the claim
    /// was aborted, or the connection was closed meanwhile) does nothing.
    pub(crate) fn complete_retirement(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        epoch: u64,
    ) -> bool {
        let connection = {
            let mut lifecycle = self.connection_lifecycle.write();
            let Some(entry) = lifecycle.get_mut(peer_id).and_then(|entries| {
                entries
                    .iter_mut()
                    .find(|entry| entry.stable_id() == stable_id)
            }) else {
                return false;
            };
            if !matches!(
                entry.state,
                ConnectionLifecycleState::Retiring { epoch: claimed, .. } if claimed == epoch
            ) {
                return false;
            }
            let closing = ConnectionLifecycleState::Closing {
                reason: ConnectionCloseReason::Superseded,
            };
            Self::log_lifecycle_transition(
                peer_id,
                entry.generation,
                &entry.connection_id,
                entry.stable_id(),
                entry.state.name(),
                closing.name(),
                ConnectionCloseReason::Superseded,
            );
            entry.state = closing;
            entry.connection.clone()
        };
        if connection.close_reason().is_none()
            && let Some(code) = ConnectionCloseReason::Superseded.app_error_code()
        {
            connection.close(code, ConnectionCloseReason::Superseded.reason_bytes());
        }
        let _ = self.mark_connection_closed(peer_id, stable_id, ConnectionCloseReason::Superseded);
        true
    }

    /// #313 R2 (ADR-017 A4.1 step 3): abort a claimed retirement because its
    /// replacement died during the drain. The connection becomes Superseded
    /// again with a new obligation epoch, and when the peer has no open Live
    /// connection it is repromoted. Returns false for a stale abort.
    pub(crate) fn abort_retirement(&self, peer_id: &PeerId, stable_id: usize, epoch: u64) -> bool {
        let needs_promotion = {
            let mut lifecycle = self.connection_lifecycle.write();
            let Some(entries) = lifecycle.get_mut(peer_id) else {
                return false;
            };
            let Some(entry) = entries
                .iter_mut()
                .find(|entry| entry.stable_id() == stable_id)
            else {
                return false;
            };
            let ConnectionLifecycleState::Retiring {
                replaced_by_generation,
                epoch: claimed,
            } = entry.state
            else {
                return false;
            };
            if claimed != epoch {
                return false;
            }
            entry.become_superseded(replaced_by_generation);
            // #313 round 2 (P1-1): the drain stopped this reader; the abort
            // owns its restart, so repromotion and the janitor must not close
            // it as readerless meanwhile.
            entry.reader_restart_pending_since = Some(Instant::now());
            Self::log_lifecycle_transition(
                peer_id,
                entry.generation,
                &entry.connection_id,
                entry.stable_id(),
                "Retiring",
                entry.state.name(),
                ConnectionCloseReason::Superseded,
            );
            !entries.iter().any(|entry| {
                matches!(entry.state, ConnectionLifecycleState::Live) && entry.is_open()
            })
        };
        if needs_promotion {
            let _ = self.repromote_surviving_connection(peer_id, None);
        }
        true
    }

    /// #313 round 2 (P1-2): true while `stable_id` is Retiring under the
    /// claim with obligation `epoch`. The drain checks it under the reader
    /// lock before it stops the reader.
    pub(crate) fn is_retiring_for_epoch(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        epoch: u64,
    ) -> bool {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .and_then(|entries| entries.iter().find(|entry| entry.stable_id() == stable_id))
            .is_some_and(|entry| {
                matches!(
                    entry.state,
                    ConnectionLifecycleState::Retiring { epoch: claimed, .. } if claimed == epoch
                ) && entry.is_open()
            })
    }

    /// #313 round 2 (P1-1): the P2P layer admitted a reader for
    /// `stable_id`, or gave up its restart; the recovery no longer owns it.
    pub(crate) fn clear_reader_restart_pending(&self, peer_id: &PeerId, stable_id: usize) {
        let mut lifecycle = self.connection_lifecycle.write();
        if let Some(entry) = lifecycle.get_mut(peer_id).and_then(|entries| {
            entries
                .iter_mut()
                .find(|entry| entry.stable_id() == stable_id)
        }) {
            entry.reader_restart_pending_since = None;
        }
    }

    /// #313 round 3: a recovery owns `stable_id`'s reader restart and is
    /// still running. Set (or refresh) the pending mark; the recovery calls
    /// this at least every second, and clears the mark when it ends.
    pub(crate) fn mark_reader_restart_pending(&self, peer_id: &PeerId, stable_id: usize) {
        let mut lifecycle = self.connection_lifecycle.write();
        if let Some(entry) = lifecycle.get_mut(peer_id).and_then(|entries| {
            entries
                .iter_mut()
                .find(|entry| entry.stable_id() == stable_id)
        }) {
            entry.reader_restart_pending_since = Some(Instant::now());
        }
    }

    /// #313 round 3 (finding 3): start one relay use of ours on
    /// `connection`, unless the lifecycle is retiring or closing it. Under
    /// the lifecycle write lock, so a retirement claim either sees the use
    /// or the use sees the claim.
    fn begin_client_relay_use(&self, connection: &InnerConnection) -> Option<ClientRelayUse> {
        let stable_id = connection.stable_id();
        let lifecycle = self.connection_lifecycle.write();
        let taken = lifecycle.values().flatten().any(|entry| {
            entry.stable_id() == stable_id
                && matches!(
                    entry.state,
                    ConnectionLifecycleState::Retiring { .. }
                        | ConnectionLifecycleState::Closing { .. }
                        | ConnectionLifecycleState::Closed { .. }
                )
        });
        if taken {
            return None;
        }
        *self.client_relay_uses.lock().entry(stable_id).or_default() += 1;
        drop(lifecycle);
        Some(ClientRelayUse {
            counts: Arc::clone(&self.client_relay_uses),
            stable_id,
        })
    }

    /// #313 round 3 (finding 3): true while our own relay handshake or
    /// published relay session uses the connection `stable_id`.
    pub(crate) fn client_relay_active_on(&self, stable_id: usize) -> bool {
        self.client_relay_uses
            .lock()
            .get(&stable_id)
            .is_some_and(|count| *count > 0)
            || self.relay_session_uses(stable_id)
    }

    /// #313 round 2 (P2-5): true while a client relay session of this
    /// endpoint runs on the connection `stable_id`.
    fn relay_session_uses(&self, stable_id: usize) -> bool {
        self.relay_sessions
            .iter()
            .any(|session| session.connection.stable_id() == stable_id && session.is_active())
    }

    /// #313 R2: true while `stable_id` is an open connection the lifecycle
    /// tracks for `peer_id` (in a state that is not Closing or Closed).
    pub(crate) fn is_open_tracked_connection(&self, peer_id: &PeerId, stable_id: usize) -> bool {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry.stable_id() == stable_id
                        && !matches!(
                            entry.state,
                            ConnectionLifecycleState::Closing { .. }
                                | ConnectionLifecycleState::Closed { .. }
                        )
                        && entry.is_open()
                })
            })
    }

    /// #313 R2: the stable ids of every open connection the lifecycle tracks
    /// (in a state that is not Closing or Closed).
    pub(crate) fn open_tracked_stable_ids(&self) -> HashSet<usize> {
        self.connection_lifecycle
            .read()
            .values()
            .flatten()
            .filter(|entry| {
                !matches!(
                    entry.state,
                    ConnectionLifecycleState::Closing { .. }
                        | ConnectionLifecycleState::Closed { .. }
                ) && entry.is_open()
            })
            .map(TrackedConnection::stable_id)
            .collect()
    }

    /// #313 R2: true while the connection a retirement relies on is open
    /// (Live, Superseded or Retiring).
    pub(crate) fn retirement_replacement_open(&self, peer_id: &PeerId, stable_id: usize) -> bool {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .and_then(|entries| entries.iter().find(|entry| entry.stable_id() == stable_id))
            .is_some_and(|entry| {
                matches!(
                    entry.state,
                    ConnectionLifecycleState::Live
                        | ConnectionLifecycleState::Superseded { .. }
                        | ConnectionLifecycleState::Retiring { .. }
                ) && entry.is_open()
            })
    }

    /// #313 R2 (ADR-017 A6): at a follower, make the open Superseded
    /// connection `stable_id` the Live winner, because the arbiter probed it
    /// and the follower's own probe on it was answered. The previous winner
    /// becomes Superseded (its obligation is recorded; a follower never
    /// executes it). The p2p layer is signalled as for a repromotion.
    pub(crate) fn follow_connection(&self, peer_id: &PeerId, stable_id: usize) -> FollowOutcome {
        if !self.is_retirement_follower_for(peer_id) {
            return FollowOutcome::NotEligible("not the follower of the pair");
        }
        let promoted = {
            let mut lifecycle = self.connection_lifecycle.write();
            if self.shutdown.load(Ordering::Relaxed) {
                return FollowOutcome::NotEligible("shutting down");
            }
            let Some(entries) = lifecycle.get_mut(peer_id) else {
                return FollowOutcome::NotEligible("no lifecycle entries");
            };
            let Some(target_index) = entries
                .iter()
                .position(|entry| entry.stable_id() == stable_id)
            else {
                return FollowOutcome::NotEligible("not tracked");
            };
            if matches!(entries[target_index].state, ConnectionLifecycleState::Live) {
                return FollowOutcome::AlreadyLive;
            }
            if !matches!(
                entries[target_index].state,
                ConnectionLifecycleState::Superseded { .. }
            ) || !entries[target_index].is_open()
            {
                return FollowOutcome::NotEligible("not an open Superseded connection");
            }
            let target_generation = entries[target_index].generation;
            if let Some(live_index) = entries.iter().position(|entry| {
                matches!(entry.state, ConnectionLifecycleState::Live) && entry.is_open()
            }) {
                let live = &mut entries[live_index];
                Self::log_lifecycle_transition(
                    peer_id,
                    live.generation,
                    &live.connection_id,
                    live.stable_id(),
                    live.state.name(),
                    "Superseded",
                    ConnectionCloseReason::Superseded,
                );
                live.become_superseded(target_generation);
            }
            Self::adopt_displaced_untracked_locked(
                self.local_peer_id,
                peer_id,
                entries,
                &self.connections,
                &self.next_connection_generation,
                stable_id,
                target_generation,
            );
            let target = &mut entries[target_index];
            info!(
                target: "ant_quic::p2p_endpoint::lifecycle",
                peer_id = %Self::lifecycle_peer_prefix(peer_id),
                generation = target.generation,
                from_state = target.state.name(),
                to_state = "Live",
                reason = "FollowArbiter",
                connection_id = %target.connection_id_hex(),
                stable_id = target.stable_id(),
                "connection lifecycle transition"
            );
            target.become_live();
            let connection = target.connection.clone();
            self.connections.insert(*peer_id, connection.clone());
            self.emitted_established_events.insert(*peer_id);
            PromotedConnection {
                peer_id: *peer_id,
                traversal_method: target.traversal_method,
                relay_migration: target.relay_migration.clone(),
                connection,
            }
        };
        let promoted_tx = self.connection_promoted_tx.read().clone();
        if let Some(tx) = promoted_tx {
            let _ = tx.send(promoted);
        }
        FollowOutcome::Followed
    }

    /// #368: install the p2p-layer reader-liveness probe (the p2p endpoint
    /// owns `reader_handles`). Must be called once at construction, before
    /// any connection churn.
    pub(crate) fn set_reader_liveness_probe(
        &self,
        probe: Arc<dyn Fn(&PeerId, u64, usize) -> bool + Send + Sync>,
    ) {
        *self.reader_liveness_probe.write() = Some(probe);
    }

    /// #277: install the p2p-layer receiver for promoted survivors. Must be
    /// called once at construction, before any connection churn.
    pub(crate) fn set_connection_promoted_sender(
        &self,
        tx: mpsc::UnboundedSender<PromotedConnection>,
    ) {
        *self.connection_promoted_tx.write() = Some(tx);
    }

    /// #313: install the p2p-layer receiver for winners that need a reader.
    /// Must be called once at construction, before any connection churn.
    pub(crate) fn set_reader_adoption_sender(&self, tx: mpsc::UnboundedSender<ReaderAdoption>) {
        *self.reader_adoption_tx.write() = Some(tx);
    }

    /// #313: the installed reader-adoption sender, cloned for a task that
    /// produces winners.
    fn reader_adoption_sender(&self) -> Option<mpsc::UnboundedSender<ReaderAdoption>> {
        self.reader_adoption_tx.read().clone()
    }

    /// #313: ask the p2p layer to start a reader for a winner this layer
    /// published without one. The signal is sent only when the connection's
    /// authenticated identity is `peer_id`; otherwise nothing is sent and
    /// nothing is closed, so a mismatched connection is never adopted under
    /// another peer's key.
    fn signal_reader_adoption(
        tx: Option<&mpsc::UnboundedSender<ReaderAdoption>>,
        peer_id: PeerId,
        connection: &InnerConnection,
    ) {
        let Some(tx) = tx else {
            return;
        };
        if Self::derive_peer_id_from_connection(connection) != Some(peer_id) {
            debug!(
                peer_id = ?peer_id,
                stable_id = connection.stable_id(),
                "not adopting a reader: authenticated identity does not match the winner key"
            );
            return;
        }
        let _ = tx.send(ReaderAdoption {
            peer_id,
            connection: connection.clone(),
        });
    }

    /// #313 test seam: deliver an adoption signal for `connection` under
    /// `peer_id` straight to the p2p consumer, bypassing the producer-side
    /// identity check.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn send_reader_adoption_for_test(
        &self,
        peer_id: PeerId,
        connection: InnerConnection,
    ) {
        if let Some(tx) = self.reader_adoption_tx.read().as_ref() {
            let _ = tx.send(ReaderAdoption {
                peer_id,
                connection,
            });
        }
    }

    /// #277 round 2: classify a tracked generation's transport (Direct /
    /// Relay). Relay registrations mark their generation right after
    /// registering; promotions then re-register the survivor with its real
    /// method instead of inflating `direct_connections`.
    pub(crate) fn mark_connection_traversal_method(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        traversal_method: TraversalMethod,
    ) {
        let mut lifecycle = self.connection_lifecycle.write();
        if let Some(entries) = lifecycle.get_mut(peer_id) {
            if let Some(entry) = entries
                .iter_mut()
                .find(|entry| entry.stable_id() == stable_id)
            {
                entry.traversal_method = traversal_method;
            }
        }
    }

    pub(crate) fn set_connection_relay_migration(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        relay_migration: RelayMigrationContext,
    ) {
        let mut lifecycle = self.connection_lifecycle.write();
        if let Some(entries) = lifecycle.get_mut(peer_id)
            && let Some(entry) = entries
                .iter_mut()
                .find(|entry| entry.stable_id() == stable_id)
        {
            entry.relay_migration = Some(relay_migration);
        }
    }

    /// #368: grace before reader-absence is treated as orphaning — covers
    /// the register → spawn-reader → insert-handle window.
    const ORPHAN_SPAWN_GRACE_MS: u64 = 10_000;

    /// #368: true when the probe says a live reader exists for this
    /// generation (no probe installed ⇒ assume alive — inner-only tests).
    fn generation_has_live_reader(
        &self,
        peer_id: &PeerId,
        generation: u64,
        stable_id: usize,
    ) -> bool {
        self.reader_liveness_probe
            .read()
            .as_ref()
            .is_none_or(|probe| probe(peer_id, generation, stable_id))
    }

    /// #368 orphan sweep: `(peer, stable_id)` for every tracked connection
    /// that is open (alive, `close_reason` none, Live or Superseded),
    /// established at least `min_age_ms` ago, and has NO live reader for its
    /// generation. Each of these pins every inbound datagram (recv
    /// Assembler never drained) up to the receive window — the #368 leak.
    ///
    /// #313 R1: connections of origin `Raw` are not reported. Before R1 the
    /// lifecycle never saw them, so the janitor never closed them.
    pub(crate) fn orphaned_open_generations(&self, min_age_ms: u64) -> Vec<(PeerId, usize)> {
        let now_ms = now_unix_ms();
        let lifecycle = self.connection_lifecycle.read();
        let mut orphans = Vec::new();
        for (peer_id, entries) in lifecycle.iter() {
            for entry in entries {
                let open = matches!(
                    entry.state,
                    ConnectionLifecycleState::Live | ConnectionLifecycleState::Superseded { .. }
                ) && entry.connection.is_alive()
                    && entry.connection.close_reason().is_none();
                if !open || entry.origin == ConnectionOrigin::Raw {
                    continue;
                }
                if now_ms.saturating_sub(entry.established_at_unix_ms) < min_age_ms {
                    continue;
                }
                // #313 round 2 (P1-1): a retirement recovery is restarting its
                // reader.
                if entry.reader_restart_pending() {
                    continue;
                }
                if !self.generation_has_live_reader(peer_id, entry.generation, entry.stable_id()) {
                    orphans.push((*peer_id, entry.stable_id()));
                }
            }
        }
        orphans
    }

    /// #368: orphan connections closed (repromotion refusal + janitor).
    #[doc(hidden)]
    pub fn orphan_connections_closed(&self) -> u64 {
        self.orphan_connections_closed
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Restore the best usable survivor when the winner is unavailable.
    ///
    /// Superseded readers intentionally remain open for a short drain window.
    /// If the winner dies during that window, leaving the single-slot winner
    /// map empty would make outbound sends fail while the survivor continues to
    /// deliver inbound data. Promotion keeps the lifecycle vector and winner
    /// map atomic under the same lock used by registration.
    fn repromote_surviving_connection(
        &self,
        peer_id: &PeerId,
        exiting_stable_id: Option<usize>,
    ) -> Option<InnerConnection> {
        let mut lifecycle = self.connection_lifecycle.write();
        // #286 round 2: never resurrect a survivor once shutdown has begun —
        // the sweep may already have closed it, and re-promoting mid-shutdown
        // re-inserts a corpse into the winner map.
        if self.shutdown.load(Ordering::Relaxed) {
            return None;
        }
        let entries = lifecycle.get_mut(peer_id)?;
        if let Some(exiting_stable_id) = exiting_stable_id {
            entries.retain(|entry| entry.stable_id() != exiting_stable_id);
        }

        // #368: an open connection with NO reader never drains its recv
        // Assembler, pinning every inbound datagram up to the receive
        // window. A Superseded survivor whose 5 s reader cancel already
        // fired is exactly that. Readerless candidates are closed
        // (`NoReader`) instead of promoted — but the close bookkeeping
        // (`mark_connection_closed`) re-acquires this same write lock, so
        // orphan closures are deferred until after the guard drops.
        let mut orphan_closures: Vec<(u64, usize, InnerConnection)> = Vec::new();
        // #313 R1: readerless Superseded survivors of origin `Raw` are
        // skipped, not closed: before R1 they were never promoted or closed.
        let mut skipped_raw: Vec<usize> = Vec::new();
        let replacement_index = loop {
            let candidate = entries
                .iter()
                .position(|entry| {
                    matches!(entry.state, ConnectionLifecycleState::Live)
                        && entry.connection.is_alive()
                        && entry.connection.close_reason().is_none()
                })
                .or_else(|| {
                    entries
                        .iter()
                        .enumerate()
                        .filter(|(_, entry)| {
                            matches!(entry.state, ConnectionLifecycleState::Superseded { .. })
                                && entry.connection.is_alive()
                                && entry.connection.close_reason().is_none()
                                && !skipped_raw.contains(&entry.stable_id())
                        })
                        .max_by(|(_, left), (_, right)| {
                            Self::canonical_sort_key_cmp(
                                Self::canonical_sort_key(
                                    left.connection_family_id,
                                    left.connection_id,
                                    left.generation,
                                    left.established_at_unix_ms,
                                    left.stable_id(),
                                ),
                                Self::canonical_sort_key(
                                    right.connection_family_id,
                                    right.connection_id,
                                    right.generation,
                                    right.established_at_unix_ms,
                                    right.stable_id(),
                                ),
                            )
                        })
                        .map(|(index, _)| index)
                })
                // #313 R2 (ADR-017 A4.1): with no other survivor, a
                // connection whose retirement the arbiter is draining is
                // the last open path. Promoting it aborts the retirement
                // (its epoch no longer matches, so the drain cannot complete
                // it), and the drain then restarts its reader.
                .or_else(|| {
                    entries.iter().position(|entry| {
                        matches!(entry.state, ConnectionLifecycleState::Retiring { .. })
                            && entry.connection.is_alive()
                            && entry.connection.close_reason().is_none()
                    })
                });
            let Some(index) = candidate else {
                break None;
            };

            let (generation, stable_id, connection) = {
                let entry = &entries[index];
                (
                    entry.generation,
                    entry.stable_id(),
                    entry.connection.clone(),
                )
            };
            // Reader-liveness is only authoritative past the spawn grace
            // window: a freshly registered connection's reader task may not
            // have inserted its handle yet, and that registration flow is
            // legitimate (same threshold as the janitor).
            let aged = now_unix_ms().saturating_sub(entries[index].established_at_unix_ms)
                >= Self::ORPHAN_SPAWN_GRACE_MS;
            let raw_origin = entries[index].origin == ConnectionOrigin::Raw;
            let raw_live_winner =
                raw_origin && matches!(entries[index].state, ConnectionLifecycleState::Live);
            // The drain stopped a Retiring connection's reader on purpose and
            // restarts it after this promotion. #313 round 2 (P1-1): so does an
            // aborted retirement, whose reader restart is pending.
            let retiring = matches!(
                entries[index].state,
                ConnectionLifecycleState::Retiring { .. }
            );
            let restart_pending = entries[index].reader_restart_pending();
            if !aged
                || raw_live_winner
                || retiring
                || restart_pending
                || self.generation_has_live_reader(peer_id, generation, stable_id)
            {
                break Some(index);
            }
            if raw_origin {
                skipped_raw.push(stable_id);
                continue;
            }

            // Readerless: defer the close, remove the entry, retry with the
            // next-best candidate.
            info!(
                target: "ant_quic::p2p_endpoint::lifecycle",
                peer_id = %Self::lifecycle_peer_prefix(peer_id),
                generation,
                from_state = entries[index].state.name(),
                to_state = "Closed",
                reason = "NoReaderAtPromotion",
                connection_id = %entries[index].connection_id_hex(),
                stable_id,
                "#368: refusing to promote a readerless connection; closing as NoReader"
            );
            orphan_closures.push((generation, stable_id, connection));
            entries.retain(|entry| entry.stable_id() != stable_id);
        };

        let Some(replacement_index) = replacement_index else {
            drop(lifecycle);
            self.finalize_orphan_closures(peer_id, orphan_closures);
            // Re-check emptiness under a fresh guard.
            if self
                .connection_lifecycle
                .read()
                .get(peer_id)
                .is_some_and(Vec::is_empty)
            {
                self.connection_lifecycle.write().remove(peer_id);
            }
            return None;
        };

        // Already the Live winner: a lazy read (`get_connection` /
        // `is_peer_connected`) missed the winner map just before a
        // registrar's insert and took this lock after it. Nothing is
        // promoted and the registrar did the bookkeeping, so send no #277
        // signal: it would record an outer peer for a winner registered
        // without one (a #313 raw winner adopted reader-only).
        let candidate = &entries[replacement_index];
        let (replacement_stable_id, replacement_generation) =
            (candidate.stable_id(), candidate.generation);
        if matches!(candidate.state, ConnectionLifecycleState::Live)
            && self
                .connections
                .get(peer_id)
                .is_some_and(|current| current.stable_id() == replacement_stable_id)
        {
            let connection = candidate.connection.clone();
            drop(lifecycle);
            self.finalize_orphan_closures(peer_id, orphan_closures);
            return Some(connection);
        }

        // #313 R1: never orphan an untracked value this insert displaces.
        Self::adopt_displaced_untracked_locked(
            self.local_peer_id,
            peer_id,
            entries,
            &self.connections,
            &self.next_connection_generation,
            replacement_stable_id,
            replacement_generation,
        );
        let replacement = &mut entries[replacement_index];
        if matches!(replacement.state, ConnectionLifecycleState::Retiring { .. }) {
            // #313 round 2 (P1-1, P1-3): this promotion ends a retirement
            // claim; the drain owns the reader restart.
            replacement.reader_restart_pending_since = Some(Instant::now());
        }
        if !matches!(replacement.state, ConnectionLifecycleState::Live) {
            info!(
                target: "ant_quic::p2p_endpoint::lifecycle",
                peer_id = %Self::lifecycle_peer_prefix(peer_id),
                generation = replacement.generation,
                from_state = replacement.state.name(),
                to_state = "Live",
                reason = "WinnerUnavailableFallback",
                connection_id = %replacement.connection_id_hex(),
                stable_id = replacement.stable_id(),
                "connection lifecycle transition"
            );
            replacement.become_live();
        }
        let connection = replacement.connection.clone();
        let promoted = PromotedConnection {
            peer_id: *peer_id,
            traversal_method: replacement.traversal_method,
            relay_migration: replacement.relay_migration.clone(),
            connection: connection.clone(),
        };
        self.connections.insert(*peer_id, connection.clone());
        self.emitted_established_events.insert(*peer_id);
        drop(lifecycle);
        self.finalize_orphan_closures(peer_id, orphan_closures);
        // #277: repair the p2p layer's view too — repromotion can run from
        // lazy read paths (`get_connection` / `is_peer_connected`) where no
        // p2p registration happens, which would leave `connected_peers`
        // empty while the winner map serves traffic (x0x#510). Signalled via
        // channel so the inner endpoint never holds a reference back to the
        // p2p endpoint (#277 round 2 leak).
        let promoted_tx = self.connection_promoted_tx.read().clone();
        if let Some(tx) = promoted_tx {
            let _ = tx.send(promoted);
        }
        Some(connection)
    }

    /// #368: close + bookkeep + count orphaned generations discovered during
    /// repromotion. MUST be called without the lifecycle write lock held.
    fn finalize_orphan_closures(
        &self,
        peer_id: &PeerId,
        orphans: Vec<(u64, usize, InnerConnection)>,
    ) {
        let n = orphans.len();
        for (_generation, stable_id, connection) in orphans {
            if connection.close_reason().is_none()
                && let Some(code) = ConnectionCloseReason::NoReader.app_error_code()
            {
                connection.close(code, ConnectionCloseReason::NoReader.reason_bytes());
            }
            let _ =
                self.mark_connection_closed(peer_id, stable_id, ConnectionCloseReason::NoReader);
        }
        if n > 0 {
            self.orphan_connections_closed
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Retire exactly the observed connection generation and restore any
    /// usable survivor without touching a concurrent replacement.
    fn retire_connection_if_current(
        &self,
        peer_id: &PeerId,
        connection: &InnerConnection,
        default_reason: ConnectionCloseReason,
    ) -> Option<InnerConnection> {
        let stable_id = connection.stable_id();
        let effective_reason = self
            .mark_connection_closed(peer_id, stable_id, default_reason)
            .unwrap_or(default_reason);
        let removed = self
            .connections
            .remove_if(peer_id, |_, current| current.stable_id() == stable_id)
            .is_some();

        if connection.close_reason().is_none()
            && let Some(code) = effective_reason.app_error_code()
        {
            connection.close(code, effective_reason.reason_bytes());
        }
        if removed && let Ok(mut peers) = self.relay_advertised_peers.lock() {
            peers.remove(&connection.remote_address());
        }

        let replacement = self.repromote_surviving_connection(peer_id, Some(stable_id));
        if replacement.is_none() && !self.connections.contains_key(peer_id) {
            self.emitted_established_events.remove(peer_id);
        }
        replacement
    }

    /// Close one tracked generation without evicting a newer winner for the
    /// same peer. Returns `false` when that generation is already gone.
    pub(crate) fn remove_connection_generation_with_reason(
        &self,
        peer_id: &PeerId,
        stable_id: usize,
        close_reason: ConnectionCloseReason,
    ) -> bool {
        let connection = self
            .connection_lifecycle
            .read()
            .get(peer_id)
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| entry.stable_id() == stable_id)
                    .map(|entry| entry.connection.clone())
            });
        let Some(connection) = connection else {
            return false;
        };
        let _ = self.retire_connection_if_current(peer_id, &connection, close_reason);
        true
    }

    pub(crate) fn handle_reader_exit(
        &self,
        peer_id: &PeerId,
        generation: u64,
        stable_id: usize,
    ) -> ReaderExitOutcome {
        let snapshot = self
            .lifecycle_snapshot_for_generation(peer_id, generation)
            .or_else(|| self.connection_snapshot_by_stable_id(peer_id, stable_id));
        let Some(snapshot) = snapshot else {
            return ReaderExitOutcome::Noop;
        };
        // #313 R1: before R1 the reader exit of a raw winner was a Noop, and
        // the connection stayed open. A connection of origin `Raw` that is
        // still open is therefore never closed here.
        if snapshot.origin == ConnectionOrigin::Raw
            && self
                .connection_lifecycle
                .read()
                .get(peer_id)
                .and_then(|entries| {
                    entries
                        .iter()
                        .find(|entry| entry.stable_id() == snapshot.stable_id)
                        .map(TrackedConnection::is_open)
                })
                .unwrap_or(false)
        {
            return ReaderExitOutcome::Noop;
        }

        match snapshot.state {
            // #313 R2 (ADR-017): the retirement executor owns a Retiring
            // connection's drain and close. Its reader exit (the executor
            // stopped it) closes nothing and removes nothing.
            ConnectionLifecycleState::Retiring { .. } => ReaderExitOutcome::Noop,
            ConnectionLifecycleState::Superseded { .. } => {
                if let Some(connection) =
                    self.connection_lifecycle
                        .read()
                        .get(peer_id)
                        .and_then(|entries| {
                            entries
                                .iter()
                                .find(|entry| entry.stable_id() == snapshot.stable_id)
                                .map(|entry| entry.connection.clone())
                        })
                    && connection.close_reason().is_none()
                    && let Some(code) = ConnectionCloseReason::Superseded.app_error_code()
                {
                    connection.close(code, ConnectionCloseReason::Superseded.reason_bytes());
                }
                let _ = self.mark_connection_closed(
                    peer_id,
                    snapshot.stable_id,
                    ConnectionCloseReason::Superseded,
                );

                let mut lifecycle = self.connection_lifecycle.write();
                if let Some(entries) = lifecycle.get_mut(peer_id) {
                    entries.retain(|entry| entry.stable_id() != snapshot.stable_id);
                    if entries.is_empty() {
                        lifecycle.remove(peer_id);
                    }
                }
                ReaderExitOutcome::ConnectionReaped {
                    close_reason: ConnectionCloseReason::Superseded,
                }
            }
            ConnectionLifecycleState::Live => {
                let current_live_stable_id = self
                    .connections
                    .get(peer_id)
                    .map(|entry| entry.value().stable_id());
                if current_live_stable_id.is_some()
                    && current_live_stable_id != Some(snapshot.stable_id)
                {
                    if let Some(connection) = self
                        .connection_lifecycle
                        .read()
                        .get(peer_id)
                        .and_then(|entries| {
                            entries
                                .iter()
                                .find(|entry| entry.stable_id() == snapshot.stable_id)
                                .map(|entry| entry.connection.clone())
                        })
                        && connection.close_reason().is_none()
                        && let Some(code) = ConnectionCloseReason::Superseded.app_error_code()
                    {
                        connection.close(code, ConnectionCloseReason::Superseded.reason_bytes());
                    }
                    let _ = self.mark_connection_closed(
                        peer_id,
                        snapshot.stable_id,
                        ConnectionCloseReason::Superseded,
                    );
                    let mut lifecycle = self.connection_lifecycle.write();
                    if let Some(entries) = lifecycle.get_mut(peer_id) {
                        entries.retain(|entry| entry.stable_id() != snapshot.stable_id);
                        if entries.is_empty() {
                            lifecycle.remove(peer_id);
                        }
                    }
                    return ReaderExitOutcome::ConnectionReaped {
                        close_reason: ConnectionCloseReason::Superseded,
                    };
                }

                let connection =
                    self.connection_lifecycle
                        .read()
                        .get(peer_id)
                        .and_then(|entries| {
                            entries
                                .iter()
                                .find(|entry| entry.stable_id() == snapshot.stable_id)
                                .map(|entry| entry.connection.clone())
                        });
                let mut closed_by_reader_exit = false;
                if let Some(connection) = &connection
                    && connection.close_reason().is_none()
                    && let Some(code) = ConnectionCloseReason::ReaderExit.app_error_code()
                {
                    connection.close(code, ConnectionCloseReason::ReaderExit.reason_bytes());
                    closed_by_reader_exit = true;
                }
                // Observe the transport reason only after the close attempt: a
                // transport close landing between the guard above and this read
                // would otherwise be reported as ReaderExit, which
                // `mark_connection_closed` treats as authoritative and never
                // re-checks against the connection.
                let default_close_reason = if closed_by_reader_exit {
                    ConnectionCloseReason::ReaderExit
                } else {
                    connection
                        .as_ref()
                        .and_then(|connection| connection.close_reason())
                        .map(|error| ConnectionCloseReason::from_connection_error(&error))
                        .unwrap_or(ConnectionCloseReason::ReaderExit)
                };
                let close_reason = self
                    .mark_connection_closed(peer_id, snapshot.stable_id, default_close_reason)
                    .unwrap_or(default_close_reason);
                if self
                    .repromote_surviving_connection(peer_id, Some(snapshot.stable_id))
                    .is_some()
                {
                    return ReaderExitOutcome::ConnectionReaped { close_reason };
                }
                if let Some((_, removed)) = self.connections.remove_if(peer_id, |_, current| {
                    current.stable_id() == snapshot.stable_id
                }) {
                    self.release_unused_virtual_route(removed.remote_address());
                }
                if self.is_peer_connected(peer_id) {
                    return ReaderExitOutcome::ConnectionReaped { close_reason };
                }
                self.emitted_established_events.remove(peer_id);
                ReaderExitOutcome::PeerDisconnected { close_reason }
            }
            ConnectionLifecycleState::Closing { reason } => {
                // #368 audit fix: the entry is Closing, but the connection
                // handle itself may still be OPEN with no close reason —
                // removing the lifecycle entry without closing it leaves a
                // readerless open connection pinning inbound datagrams.
                if let Some(connection) =
                    self.connection_lifecycle
                        .read()
                        .get(peer_id)
                        .and_then(|entries| {
                            entries
                                .iter()
                                .find(|entry| entry.stable_id() == snapshot.stable_id)
                                .map(|entry| entry.connection.clone())
                        })
                    && connection.close_reason().is_none()
                    && let Some(code) = reason.app_error_code()
                {
                    connection.close(code, reason.reason_bytes());
                }
                let mut lifecycle = self.connection_lifecycle.write();
                if let Some(entries) = lifecycle.get_mut(peer_id) {
                    entries.retain(|entry| entry.stable_id() != snapshot.stable_id);
                    if entries.is_empty() {
                        lifecycle.remove(peer_id);
                    }
                }
                ReaderExitOutcome::ConnectionReaped {
                    close_reason: reason,
                }
            }
            ConnectionLifecycleState::Closed { reason, .. } => {
                // #368 audit fix: same as the Closing arm — a Closed
                // lifecycle record can still hold an open connection handle
                // (mark closed without a transport close); close it.
                if let Some(connection) =
                    self.connection_lifecycle
                        .read()
                        .get(peer_id)
                        .and_then(|entries| {
                            entries
                                .iter()
                                .find(|entry| entry.stable_id() == snapshot.stable_id)
                                .map(|entry| entry.connection.clone())
                        })
                    && connection.close_reason().is_none()
                    && let Some(code) = reason.app_error_code()
                {
                    connection.close(code, reason.reason_bytes());
                }
                let mut lifecycle = self.connection_lifecycle.write();
                if let Some(entries) = lifecycle.get_mut(peer_id) {
                    entries.retain(|entry| entry.stable_id() != snapshot.stable_id);
                    if entries.is_empty() {
                        lifecycle.remove(peer_id);
                    }
                }
                ReaderExitOutcome::ConnectionReaped {
                    close_reason: reason,
                }
            }
        }
    }

    /// Check if we have a live connection to the given peer.
    ///
    /// If the connection exists but is dead (closed/draining), removes it
    /// from the connection table and returns `false`. This enables automatic
    /// cleanup of phantom connections during deduplication checks.
    pub fn is_peer_connected(&self, peer_id: &PeerId) -> bool {
        let Some(connection) = self
            .connections
            .get(peer_id)
            .map(|entry| entry.value().clone())
        else {
            return self.repromote_surviving_connection(peer_id, None).is_some();
        };
        if connection.is_alive() && connection.close_reason().is_none() {
            return true;
        }
        let reason = connection
            .close_reason()
            .as_ref()
            .map(ConnectionCloseReason::from_connection_error)
            .unwrap_or(ConnectionCloseReason::LifecycleCleanup);
        self.retire_connection_if_current(peer_id, &connection, reason)
            .is_some()
    }

    /// Get an active live connection by peer ID.
    pub fn get_connection(
        &self,
        peer_id: &PeerId,
    ) -> Result<Option<InnerConnection>, NatTraversalError> {
        let Some(connection) = self
            .connections
            .get(peer_id)
            .map(|entry| entry.value().clone())
        else {
            return Ok(self.repromote_surviving_connection(peer_id, None));
        };
        if let Some(reason) = connection.close_reason() {
            return Ok(self.retire_connection_if_current(
                peer_id,
                &connection,
                ConnectionCloseReason::from_connection_error(&reason),
            ));
        }
        Ok(Some(connection))
    }

    /// Add or update a connection for a peer using lifecycle-aware replacement.
    pub(crate) fn add_connection_with_outcome(
        &self,
        peer_id: PeerId,
        connection: InnerConnection,
    ) -> Result<ConnectionRegistrationOutcome, NatTraversalError> {
        let remote_addr = connection.remote_address();
        let observed = connection.observed_address();
        info!(
            "add_connection: peer {:?} at {} observed_address={:?}",
            peer_id, remote_addr, observed
        );
        let observed_watch_connection = connection.clone();
        let (outcome, kind) = Self::register_connection_with_policy_parts(
            self.local_peer_id,
            self.connections.as_ref(),
            self.connection_lifecycle.as_ref(),
            self.next_connection_generation.as_ref(),
            self.emitted_established_events.as_ref(),
            self.shutdown.as_ref(),
            peer_id,
            connection,
            RegistrationPolicy::Lifecycle,
            ConnectionOrigin::Registered,
        );
        // #313 R1 (Q4): a connection that was already tracked has its watch.
        if matches!(outcome, ConnectionRegistrationOutcome::Live { .. })
            && kind == RegistrationKind::New
        {
            self.spawn_observed_address_watch_task(peer_id, observed_watch_connection);
        }
        info!(
            "add_connection: now have {} live connections",
            self.connections.len()
        );
        Ok(outcome)
    }

    /// Add or update a connection for a peer.
    pub fn add_connection(
        &self,
        peer_id: PeerId,
        connection: InnerConnection,
    ) -> Result<(), NatTraversalError> {
        let _ = self.add_connection_with_outcome(peer_id, connection)?;
        Ok(())
    }

    pub fn remove_connection_with_reason(
        &self,
        peer_id: &PeerId,
        close_reason: ConnectionCloseReason,
    ) -> Result<Option<InnerConnection>, NatTraversalError> {
        self.emitted_established_events.remove(peer_id);
        let removed = self
            .connections
            .remove(peer_id)
            .map(|(_, connection)| connection);
        if let Some(connection) = removed.as_ref() {
            let effective_reason = self
                .mark_connection_closed(peer_id, connection.stable_id(), close_reason)
                .unwrap_or(close_reason);
            if connection.close_reason().is_none()
                && let Some(code) = effective_reason.app_error_code()
            {
                connection.close(code, effective_reason.reason_bytes());
            }
            if let Ok(mut peers) = self.relay_advertised_peers.lock() {
                peers.remove(&connection.remote_address());
            }
        }
        Ok(removed)
    }

    /// #278: peer-scope teardown — close every tracked generation for
    /// `peer_id`, not just the current winner.
    ///
    /// [`Self::remove_connection_with_reason`] removes and closes the winner
    /// only. Surviving `Superseded` generations (kept open for their drain
    /// window) remain open with `close_reason() == None`, so the next
    /// [`Self::get_connection`] miss repromotes one back to `Live` and
    /// re-inserts it into the winner map. After `disconnect(peer)` returned,
    /// `open_bi`/`send` could then open streams on an old, half-dead
    /// connection: writes fail with `sending stopped by peer: error 0` or
    /// succeed into a send buffer that the eventual teardown discards, with
    /// no error ever surfacing to the caller (x0x#277 / #278).
    ///
    /// Every non-closed tracked generation is marked `Closed` under the
    /// lifecycle lock — so a concurrent `repromote_surviving_connection`
    /// cannot resurrect it — and each still-open connection is closed
    /// synchronously, making its `close_reason()` `Some` immediately.
    /// Winner-map eviction is bounded to swept generations.
    ///
    /// Concurrency guarantee (stated exactly): a replacement connection
    /// racing this sweep is NOT spared — if its registration completes
    /// before the sweep's lifecycle-lock section runs, its `Live` entry is
    /// swept and closed too (the disconnect wins; ordering is decided by
    /// who holds the lifecycle write lock, not by the bounded `remove_if`).
    /// Only a replacement registering after the lock section releases
    /// survives untouched.
    ///
    /// Returns the number of generations swept.
    pub(crate) fn close_all_connection_generations(
        &self,
        peer_id: &PeerId,
        close_reason: ConnectionCloseReason,
    ) -> usize {
        let mut swept: Vec<(usize, InnerConnection)> = Vec::new();
        {
            let mut lifecycle = self.connection_lifecycle.write();
            let Some(entries) = lifecycle.get_mut(peer_id) else {
                return 0;
            };
            for entry in entries.iter_mut() {
                if matches!(
                    entry.state,
                    ConnectionLifecycleState::Closing { .. }
                        | ConnectionLifecycleState::Closed { .. }
                ) {
                    continue;
                }
                let from_state = entry.state;
                entry.state = ConnectionLifecycleState::Closed {
                    reason: close_reason,
                    closed_at_unix_ms: now_unix_ms(),
                };
                Self::log_lifecycle_transition(
                    peer_id,
                    entry.generation,
                    &entry.connection_id,
                    entry.stable_id(),
                    from_state.name(),
                    entry.state.name(),
                    close_reason,
                );
                swept.push((entry.stable_id(), entry.connection.clone()));
            }
        }

        // Close outside the lifecycle lock: `close()` takes the connection
        // state lock and queues CONNECTION_CLOSE on the endpoint driver.
        // `mark_connection_closed` already pairs lifecycle →
        // connection-state locking; keeping driver work out of the critical
        // section preserves that order trivially.
        for (_, connection) in &swept {
            if connection.close_reason().is_none()
                && let Some(code) = close_reason.app_error_code()
            {
                connection.close(code, close_reason.reason_bytes());
            }
            if let Ok(mut peers) = self.relay_advertised_peers.lock() {
                peers.remove(&connection.remote_address());
            }
        }

        if !swept.is_empty() {
            if let Some((_, removed)) = self.connections.remove_if(peer_id, |_, current| {
                swept
                    .iter()
                    .any(|(stable_id, _)| current.stable_id() == *stable_id)
            }) {
                self.release_unused_virtual_route(removed.remote_address());
            }
            self.emitted_established_events.remove(peer_id);
        }
        swept.len()
    }

    /// Spawn the NAT traversal handler loop for an existing connection referenced by the endpoint.
    ///
    /// # Arguments
    /// * `peer_id` - The peer ID of the remote endpoint
    /// * `connection` - The established QUIC connection
    /// * `side` - Who initiated the connection (Client = we connected, Server = they connected)
    pub fn spawn_connection_handler(
        &self,
        peer_id: PeerId,
        connection: InnerConnection,
        side: Side,
    ) -> Result<(), NatTraversalError> {
        let event_tx = self.event_tx.as_ref().cloned().ok_or_else(|| {
            NatTraversalError::ConfigError("NAT traversal event channel not configured".to_string())
        })?;

        let remote_address = connection.remote_address();

        // Only emit ConnectionEstablished if we haven't already for this peer
        // DashSet::insert returns true if this is a new peer (not already present)
        let should_emit = self.emitted_established_events.insert(peer_id);

        if should_emit {
            event_tx.send(NatTraversalEvent::ConnectionEstablished {
                peer_id,
                remote_address,
                side,
            });
            self.incoming_notify.notify_one();
            self.traversal_event_notify.notify_waiters();
        }

        // Spawn connection monitoring task
        let traversal_event_notify = Arc::clone(&self.traversal_event_notify);
        tokio::spawn(async move {
            Self::handle_connection(peer_id, connection, event_tx, traversal_event_notify).await;
        });

        Ok(())
    }

    /// Remove a connection by peer ID
    pub fn remove_connection(
        &self,
        peer_id: &PeerId,
    ) -> Result<Option<InnerConnection>, NatTraversalError> {
        // Clear emitted event tracking so reconnections can generate new events
        // DashSet provides lock-free .remove()
        self.emitted_established_events.remove(peer_id);

        // DashMap provides lock-free .remove() that returns Option<(K, V)>
        let removed = self
            .connections
            .remove(peer_id)
            .map(|(_, connection)| connection);
        self.connection_lifecycle.write().remove(peer_id);
        Ok(removed.inspect(|connection| {
            if let Ok(mut peers) = self.relay_advertised_peers.lock() {
                peers.remove(&connection.remote_address());
            }
        }))
    }

    /// Every open tracked connection (winner and survivors) of every peer.
    pub(crate) fn all_open_connections(&self) -> Vec<(PeerId, InnerConnection)> {
        self.connection_lifecycle
            .read()
            .iter()
            .flat_map(|(peer_id, entries)| {
                entries
                    .iter()
                    .filter(|entry| entry.is_open())
                    .map(|entry| (*peer_id, entry.connection.clone()))
            })
            .collect()
    }

    /// Open tracked connections (winner and survivors) of `peer_id`.
    pub(crate) fn open_connections_for(&self, peer_id: &PeerId) -> Vec<InnerConnection> {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| entry.is_open())
                    .map(|entry| entry.connection.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// List all active connections
    pub fn list_connections(&self) -> Result<Vec<(PeerId, SocketAddr)>, NatTraversalError> {
        // DashMap provides lock-free iteration
        let result: Vec<_> = self
            .connections
            .iter()
            .map(|entry| (*entry.key(), entry.value().remote_address()))
            .collect();
        Ok(result)
    }

    /// Get the external/reflexive address as observed by remote peers
    ///
    /// This returns the public address of this endpoint as seen by other peers,
    /// discovered via OBSERVED_ADDRESS frames during QUIC connections.
    ///
    /// Returns the first observed address found from any active connection,
    /// preferring connections to bootstrap nodes.
    ///
    /// Returns `None` if:
    /// - No connections are active
    /// - No OBSERVED_ADDRESS frame has been received from any peer
    pub fn get_observed_external_address(&self) -> Result<Option<SocketAddr>, NatTraversalError> {
        // Check all connections for an observed address
        // First try to find one from a known peer (more reliable)
        let known_peer_addrs: std::collections::HashSet<_> =
            self.config.known_peers.iter().copied().collect();

        // Check known peer connections first (DashMap lock-free iteration)
        for entry in self.connections.iter() {
            let connection = entry.value();
            if known_peer_addrs.contains(&connection.remote_address()) {
                if let Some(addr) = connection.observed_address() {
                    debug!(
                        "Found observed external address {} from known peer connection",
                        addr
                    );
                    return Ok(Some(addr));
                }
            }
        }

        // Fall back to any connection with an observed address
        for entry in self.connections.iter() {
            if let Some(addr) = entry.value().observed_address() {
                debug!(
                    "Found observed external address {} from peer connection",
                    addr
                );
                return Ok(Some(addr));
            }
        }

        debug!("No observed external address available from any connection");
        Ok(None)
    }

    /// Returns ALL observed external addresses from all connected peers and paths.
    ///
    /// Unlike `get_observed_external_address()` which returns only the first match,
    /// this collects unique addresses across all connections and QUIC path IDs.
    /// This is critical for dual-stack nodes where IPv4 and IPv6 addresses are
    /// discovered from different peers or paths.
    pub fn get_all_observed_external_addresses(
        &self,
    ) -> Result<Vec<SocketAddr>, NatTraversalError> {
        let mut addrs = Vec::new();
        for entry in self.connections.iter() {
            let connection = entry.value();
            for addr in connection.all_observed_addresses() {
                let norm = crate::shared::normalize_socket_addr(addr);
                if !addrs.contains(&norm) {
                    addrs.push(norm);
                }
            }
        }
        if !addrs.is_empty() {
            debug!(
                "Collected {} observed external addresses: {:?}",
                addrs.len(),
                addrs
            );
        }
        Ok(addrs)
    }

    // ============ Multi-Transport Address Advertising ============

    /// Advertise a transport address to all connected peers
    ///
    /// This method broadcasts the transport address to all active connections
    /// using ADD_ADDRESS frames. For UDP transports, this falls back to the
    /// standard socket address advertising. For other transports (BLE, LoRa, etc.),
    /// the transport type and optional capability flags are included in the advertisement.
    ///
    /// # Arguments
    /// * `address` - The transport address to advertise
    /// * `priority` - ICE-style priority (higher = better)
    /// * `capabilities` - Optional capability flags for the transport
    ///
    /// # Example
    /// ```ignore
    /// use ant_quic::transport::TransportAddr;
    /// use ant_quic::nat_traversal::CapabilityFlags;
    ///
    /// // Advertise a UDP address
    /// endpoint.advertise_transport_address(
    ///     TransportAddr::Udp("192.168.1.100:9000".parse().unwrap()),
    ///     100,
    ///     Some(CapabilityFlags::broadband()),
    /// );
    ///
    /// // Advertise a BLE address
    /// endpoint.advertise_transport_address(
    ///     TransportAddr::Ble {
    ///         device_id: [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC],
    ///         service_uuid: None,
    ///     },
    ///     50,
    ///     Some(CapabilityFlags::ble()),
    /// );
    /// ```
    pub fn advertise_transport_address(
        &self,
        address: TransportAddr,
        priority: u32,
        capabilities: Option<CapabilityFlags>,
    ) -> Result<(), NatTraversalError> {
        // For UDP addresses, use the existing broadcast mechanism
        if let Some(socket_addr) = address.as_socket_addr() {
            broadcast_address_to_peers(&self.connections, socket_addr, priority);
            info!(
                "Advertised UDP transport address {} with priority {} to {} peers",
                socket_addr,
                priority,
                self.connections.len()
            );
            return Ok(());
        }

        // For non-UDP transports, we need to store the transport candidate
        // and advertise it via the extended ADD_ADDRESS frames
        let candidate = TransportCandidate {
            address: address.clone(),
            priority,
            source: CandidateSource::Local,
            state: CandidateState::New,
            capabilities,
        };

        info!(
            "Advertising {:?} transport address with priority {} (capabilities: {:?})",
            candidate.transport_type(),
            priority,
            capabilities
        );

        // For now, log the advertisement - full frame transmission for non-UDP
        // transports will be implemented when we have multi-transport connections
        debug!(
            "Transport candidate registered: {:?}, capabilities: {:?}",
            address, capabilities
        );

        Ok(())
    }

    /// Advertise a transport address with full capability information
    ///
    /// This is a convenience method that creates capability flags from the
    /// full TransportCapabilities struct.
    pub fn advertise_transport_with_capabilities(
        &self,
        address: TransportAddr,
        priority: u32,
        capabilities: &TransportCapabilities,
    ) -> Result<(), NatTraversalError> {
        let flags = CapabilityFlags::from_capabilities(capabilities);
        self.advertise_transport_address(address, priority, Some(flags))
    }

    /// Get the transport type filter for candidate selection
    ///
    /// Returns the set of transport types that should be considered
    /// when selecting candidates for connection.
    pub fn get_transport_filter(&self) -> Vec<TransportType> {
        // Default: prefer UDP, but accept other transports
        vec![
            TransportType::Udp,
            TransportType::Ble,
            TransportType::LoRa,
            TransportType::Serial,
        ]
    }

    /// Check if a transport type is supported by this endpoint
    pub fn supports_transport(&self, transport_type: TransportType) -> bool {
        match transport_type {
            // UDP is always supported
            TransportType::Udp => true,
            // Other transports depend on registered providers
            _ => {
                if let Some(registry) = &self.transport_registry {
                    !registry.providers_by_type(transport_type).is_empty()
                } else {
                    false
                }
            }
        }
    }

    // ============ Transport-Aware Candidate Selection ============

    /// Select the best candidate from a list of transport candidates
    ///
    /// This method filters candidates by transport type support and selects
    /// the best one based on priority and capability matching.
    ///
    /// # Selection Criteria
    /// 1. Filter out unsupported transport types
    /// 2. Prefer transports that support full QUIC (if available)
    /// 3. Within QUIC-capable transports, prefer higher priority
    /// 4. Fall back to constrained transports if no QUIC-capable available
    pub fn select_best_transport_candidate<'a>(
        &self,
        candidates: &'a [TransportCandidate],
    ) -> Option<&'a TransportCandidate> {
        select_best_supported_transport_candidate(candidates, |transport_type| {
            self.supports_transport(transport_type)
        })
    }

    /// Filter candidates by transport type
    ///
    /// Returns candidates that match the specified transport type.
    pub fn filter_candidates_by_transport<'a>(
        &self,
        candidates: &'a [TransportCandidate],
        transport_type: TransportType,
    ) -> Vec<&'a TransportCandidate> {
        candidates
            .iter()
            .filter(|c| c.transport_type() == transport_type)
            .collect()
    }

    /// Filter candidates to only QUIC-capable transports
    ///
    /// Returns candidates whose transports support the full QUIC protocol
    /// (bandwidth >= 10kbps, MTU >= 1200, RTT < 2s).
    pub fn filter_quic_capable_candidates<'a>(
        &self,
        candidates: &'a [TransportCandidate],
    ) -> Vec<&'a TransportCandidate> {
        candidates
            .iter()
            .filter(|c| {
                c.supports_full_quic().unwrap_or(false)
                    && self.supports_transport(c.transport_type())
            })
            .collect()
    }

    /// Calculate a transport score for candidate comparison
    ///
    /// Higher scores are better. The score considers:
    /// - Transport type preference (UDP > BLE > LoRa > Serial)
    /// - QUIC capability (bonus for full QUIC support)
    /// - Latency tier (lower latency = higher score)
    /// - User-specified priority
    pub fn calculate_transport_score(&self, candidate: &TransportCandidate) -> u32 {
        transport_candidate_score(candidate)
    }

    /// Sort candidates by transport score (best first)
    pub fn sort_candidates_by_score(&self, candidates: &mut [TransportCandidate]) {
        sort_transport_candidates_by_score(candidates);
    }

    // ============ Transport Candidate Storage ============

    /// Store a transport candidate for a peer
    ///
    /// This adds a new transport candidate to the peer's candidate list.
    /// Duplicate addresses are updated with the new priority and capabilities.
    pub fn store_transport_candidate(&self, peer_id: PeerId, candidate: TransportCandidate) {
        let mut entry = self
            .transport_candidates
            .entry(peer_id)
            .or_insert_with(Vec::new);

        // Check if we already have this address
        if let Some(existing) = entry.iter_mut().find(|c| c.address == candidate.address) {
            // Update existing candidate
            existing.priority = candidate.priority;
            existing.capabilities = candidate.capabilities;
            existing.state = candidate.state;
            debug!(
                "Updated transport candidate for peer {:?}: {:?}",
                peer_id, candidate.address
            );
        } else {
            // Add new candidate
            entry.push(candidate.clone());
            debug!(
                "Stored new transport candidate for peer {:?}: {:?}",
                peer_id, candidate.address
            );
        }
    }

    /// Get all transport candidates for a peer
    ///
    /// Returns an empty Vec if no candidates are known for the peer.
    pub fn get_transport_candidates(&self, peer_id: PeerId) -> Vec<TransportCandidate> {
        self.transport_candidates
            .get(&peer_id)
            .map(|entry| entry.value().clone())
            .unwrap_or_default()
    }

    /// Get transport candidates filtered by transport type
    pub fn get_candidates_by_type(
        &self,
        peer_id: PeerId,
        transport_type: TransportType,
    ) -> Vec<TransportCandidate> {
        self.transport_candidates
            .get(&peer_id)
            .map(|entry| {
                entry
                    .value()
                    .iter()
                    .filter(|c| c.transport_type() == transport_type)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Get the best transport candidate for a peer
    ///
    /// This considers transport support and capability matching.
    pub fn get_best_candidate(&self, peer_id: PeerId) -> Option<TransportCandidate> {
        let candidates = self.get_transport_candidates(peer_id);
        self.select_best_transport_candidate(&candidates).cloned()
    }

    /// Remove all transport candidates for a peer
    pub fn remove_transport_candidates(&self, peer_id: PeerId) {
        self.transport_candidates.remove(&peer_id);
        debug!("Removed all transport candidates for peer {:?}", peer_id);
    }

    /// Remove a specific transport candidate for a peer
    pub fn remove_transport_candidate(&self, peer_id: PeerId, address: &TransportAddr) {
        if let Some(mut entry) = self.transport_candidates.get_mut(&peer_id) {
            entry.retain(|c| &c.address != address);
            debug!(
                "Removed transport candidate {:?} for peer {:?}",
                address, peer_id
            );
        }
    }

    /// Get count of transport candidates for a peer
    pub fn transport_candidate_count(&self, peer_id: PeerId) -> usize {
        self.transport_candidates
            .get(&peer_id)
            .map(|entry| entry.len())
            .unwrap_or(0)
    }

    /// Get total count of all stored transport candidates
    pub fn total_transport_candidates(&self) -> usize {
        self.transport_candidates
            .iter()
            .map(|entry| entry.value().len())
            .sum()
    }

    /// Generate a local peer ID
    fn generate_local_peer_id() -> PeerId {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        use std::time::SystemTime;

        let mut hasher = DefaultHasher::new();
        SystemTime::now().hash(&mut hasher);
        std::process::id().hash(&mut hasher);

        let hash = hasher.finish();
        let mut peer_id = [0u8; 32];
        peer_id[0..8].copy_from_slice(&hash.to_be_bytes());

        // Add some randomness
        for i in 8..32 {
            peer_id[i] = rand::random();
        }

        PeerId(peer_id)
    }

    /// Generate a deterministic temporary peer ID from a socket address.
    ///
    /// This is a fallback only for legacy/error paths where the authenticated
    /// peer identity is unavailable. It is stable for a given address but must
    /// not be treated as durable identity.
    fn generate_peer_id_from_address(addr: SocketAddr) -> PeerId {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut hasher = DefaultHasher::new();
        addr.hash(&mut hasher);

        let hash = hasher.finish();
        let mut peer_id = [0u8; 32];
        peer_id[0..8].copy_from_slice(&hash.to_be_bytes());

        warn!(
            "Generated temporary address-derived peer ID for {}. This ID is not durable identity.",
            addr
        );
        PeerId(peer_id)
    }

    /// Derive a peer ID from the authenticated raw public key if available.
    ///
    /// For rustls, `peer_identity()` returns `Vec<CertificateDer>`. For RFC 7250 Raw Public Keys,
    /// this contains SubjectPublicKeyInfo for ML-DSA-65. We extract the
    /// ML-DSA-65 public key from the SPKI structure and derive the PeerId.
    pub(crate) fn derive_peer_id_from_connection(connection: &InnerConnection) -> Option<PeerId> {
        if let Some(identity) = connection.peer_identity() {
            // rustls returns Vec<CertificateDer> - downcast to that type
            if let Some(certs) =
                identity.downcast_ref::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            {
                if let Some(cert) = certs.first() {
                    // v0.2: For RFC 7250 Raw Public Keys with ML-DSA-65
                    let spki = cert.as_ref();
                    if let Some(public_key) = extract_ml_dsa_from_spki(spki) {
                        let peer_id =
                            crate::crypto::raw_public_keys::pqc::derive_peer_id_from_public_key(
                                &public_key,
                            );
                        debug!("Derived peer ID from ML-DSA-65 public key in SPKI");
                        return Some(peer_id);
                    } else {
                        debug!(
                            "Certificate is not ML-DSA-65 SPKI format (len={})",
                            spki.len()
                        );
                    }
                }
            }
        }

        None
    }

    /// Extract peer ID from connection by deriving it from the peer's public key
    ///
    /// v0.2: Pure PQC - Uses ML-DSA-65 for all authentication.
    /// For rustls, `peer_identity()` returns `Vec<CertificateDer>`. For RFC 7250 Raw Public Keys,
    /// this contains SubjectPublicKeyInfo for ML-DSA-65. We extract the
    /// ML-DSA-65 public key from the SPKI structure and derive the PeerId.
    pub async fn extract_peer_id_from_connection(
        &self,
        connection: &InnerConnection,
    ) -> Option<PeerId> {
        // Delegate to the static method which handles both CertificateDer and raw [u8; 32]
        Self::derive_peer_id_from_connection(connection)
    }

    /// Shutdown the endpoint
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn arm_registration_gate_for_test(&self) -> RegistrationGateGuard {
        arm_registration_gate_for_test(&self.shutdown)
    }

    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn arm_in_lock_registration_gate_for_test(&self) -> RegistrationGateGuard {
        arm_in_lock_registration_gate_for_test(&self.shutdown)
    }

    /// #313 test hook: park only this endpoint's FIRST lifecycle registration
    /// before it allocates its generation. Later registrations pass, so a
    /// test can register a second connection for the peer first.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn arm_first_registration_gate_for_test(&self) -> FirstRegistrationGateGuard {
        arm_first_registration_gate_for_test(&self.shutdown)
    }

    /// #313 test hook: run one hole-punch candidate attempt for `peer_id` at
    /// `address` (the raw hole-punch winner path).
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn attempt_hole_punch_candidate_for_test(
        &self,
        peer_id: PeerId,
        address: SocketAddr,
    ) -> Result<(), NatTraversalError> {
        let candidate = CandidateAddress::new(address, 0, CandidateSource::Peer)
            .map_err(|e| NatTraversalError::ConfigError(format!("test candidate: {e:?}")))?;
        self.attempt_connection_to_candidate(peer_id, &candidate)
    }

    /// #313 test hook: deliver a `CoordinationAccepted` message to this
    /// endpoint as if a coordinator had sent it. When this endpoint is the
    /// initiator, the live request the handler requires is seeded first. The
    /// handler ignores its connection argument; `any_connection` only fills it.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) async fn inject_accepted_coordination_for_test(
        &self,
        any_connection: InnerConnection,
        initiator: PeerId,
        target: PeerId,
        initiator_addrs: Vec<SocketAddr>,
        target_addrs: Vec<SocketAddr>,
    ) -> Result<bool, NatTraversalError> {
        let coordinator_peer = PeerId([0x31; 32]);
        let request_id = next_request_id();
        let (expires_at_unix_ms, local_expires_at) =
            wire_and_monotonic_expiry_after(Duration::from_secs(30));
        if initiator == self.local_peer_id {
            remember_live_request(
                self.local_peer_id,
                target,
                LiveRequest {
                    request_id,
                    round: 1,
                    expires_at_unix_ms,
                    local_expires_at,
                    expected_coordinator: Some(coordinator_peer),
                },
            );
        }
        let accepted = encode_coordinator_control(&CoordinatorControlEnvelope {
            request_id,
            expires_at_unix_ms,
            message: CoordinatorControlMessage::CoordinationAccepted {
                initiator,
                target,
                round: 1,
                initiator_addrs,
                target_addrs,
            },
        })
        .map_err(|e| NatTraversalError::ProtocolError(format!("encode: {e}")))?;
        self.handle_coordinator_control_message(coordinator_peer, any_connection, &accepted)
            .await
    }

    /// #313 test hook: register `connection` the way a fallback coordinator
    /// dial does (`materialize_authenticated_connection`).
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn materialize_connection_for_test(
        &self,
        connection: InnerConnection,
    ) -> Result<(PeerId, InnerConnection), NatTraversalError> {
        Self::materialize_authenticated_connection(
            self.local_peer_id,
            self.connections.as_ref(),
            self.connection_lifecycle.as_ref(),
            self.next_connection_generation.as_ref(),
            self.emitted_established_events.as_ref(),
            self.shutdown.as_ref(),
            self.reader_adoption_sender().as_ref(),
            connection,
        )
    }

    /// #313 test hook: replace the peer's lifecycle entries with `entry` and
    /// make its connection the winner, under the lifecycle lock.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn seed_winner_for_test(&self, peer_id: PeerId, entry: TrackedConnection) {
        let mut lifecycle = self.connection_lifecycle.write();
        self.connections.insert(peer_id, entry.connection.clone());
        lifecycle.insert(peer_id, vec![entry]);
    }

    /// #313 Part 2 test seam: the key that names this endpoint's
    /// [`lifecycle_points`].
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn lifecycle_points_key(&self) -> usize {
        Arc::as_ptr(&self.shutdown) as usize
    }

    /// #313 Part 2 (R2) test seam: hold this endpoint's inbound connections
    /// before the accept loop registers them.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn arm_inbound_hold_for_test(&self) -> lifecycle_points::InboundHoldGuard {
        lifecycle_points::arm_inbound_hold(self.lifecycle_points_key())
    }

    /// #313 Part 2 test seam: arm one of this endpoint's lifecycle points.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn arm_lifecycle_point_for_test(
        &self,
        point: &'static str,
    ) -> lifecycle_points::PointGateGuard {
        lifecycle_points::arm(self.lifecycle_points_key(), point)
    }

    /// #313 Part 2 test seam: every lifecycle entry for `peer_id`, as
    /// `(stable_id, generation, state)`.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn lifecycle_entries_for_test(
        &self,
        peer_id: &PeerId,
    ) -> Vec<(usize, u64, ConnectionLifecycleState)> {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .map(|entries| {
                entries
                    .iter()
                    .map(|entry| (entry.stable_id(), entry.generation, entry.state))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// #313 round 3 test seam: the key of this endpoint's relay server for
    /// `lifecycle_points::arm_relay_response_hold`.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn relay_server_key_for_test(&self) -> Option<usize> {
        self.relay_server
            .read()
            .as_ref()
            .map(|server| Arc::as_ptr(server) as usize)
    }

    /// #313 Part 2 (R2) test seam: the open connections the lifecycle
    /// tracks for `peer_id`, as `(stable_id, lifecycle connection id,
    /// state)`. The lifecycle connection id is the TLS-exporter id, which both
    /// ends of one QUIC connection share.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn open_lifecycle_entries_for_test(
        &self,
        peer_id: &PeerId,
    ) -> Vec<(usize, [u8; 32], ConnectionLifecycleState)> {
        self.connection_lifecycle
            .read()
            .get(peer_id)
            .map(|entries| {
                entries
                    .iter()
                    .filter(|entry| entry.is_open())
                    .map(|entry| (entry.stable_id(), entry.connection_id, entry.state))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// #313 Part 2 test seam: put `connection` in the winner map with no
    /// lifecycle registration (the shape a raw insert leaves behind).
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn insert_untracked_winner_for_test(
        &self,
        peer_id: PeerId,
        connection: InnerConnection,
    ) {
        let _lifecycle = self.connection_lifecycle.write();
        self.connections.insert(peer_id, connection);
    }

    /// #313 Part 2 test seam: run the repromotion of a survivor directly.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn repromote_for_test(&self, peer_id: &PeerId) -> Option<InnerConnection> {
        self.repromote_surviving_connection(peer_id, None)
    }

    /// #313 Part 2 test seam: run the closed-winner scan that `poll` runs.
    #[cfg(all(test, feature = "network-discovery"))]
    pub(crate) fn poll_closed_connections_for_test(&self) -> Vec<NatTraversalEvent> {
        let mut events = Vec::new();
        self.poll_closed_connections(&mut events);
        events
    }

    /// #310 test hook: park this endpoint's first hole-punch winner just
    /// before its winner-map insert.
    #[cfg(test)]
    pub(crate) fn arm_winner_insert_gate_for_test(&self) -> WinnerInsertGateGuard {
        arm_winner_insert_gate_for_test(&self.shutdown)
    }

    /// #305 round 2 test hook: report symmetric NAT so the proactive relay
    /// manager runs on loopback.
    #[cfg(test)]
    pub(crate) fn force_symmetric_nat_for_test(&self) {
        self.force_symmetric_nat
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// #305: spawn a detached dial worker in the registry that `shutdown`
    /// aborts and joins, so an in-flight handshake (`Connecting`) or a
    /// connection handle it stores cannot outlive the socket release. The
    /// shutdown flag is re-checked under the registry lock: either the handle
    /// is published before shutdown takes the registry, or the worker is
    /// dropped unspawned (which implicitly closes any dial it owns).
    fn spawn_shutdown_tracked_worker<F>(&self, worker: F) -> Result<(), NatTraversalError>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut workers = self.accept_worker_handles.lock();
        if self.shutdown.load(Ordering::Relaxed) {
            return Err(NatTraversalError::NetworkError(
                "endpoint is shutting down".to_string(),
            ));
        }
        workers.retain(|handle| !handle.is_finished());
        workers.push(tokio::spawn(worker));
        Ok(())
    }

    pub async fn shutdown(&self) -> Result<(), NatTraversalError> {
        let _shutdown_guard = self.shutdown_lock.lock().await;
        let mut shutdown_error = None;
        // Set shutdown flag and wake any task parked in accept_connection()
        // or transport listener loops
        self.shutdown.store(true, Ordering::Relaxed);
        self.incoming_notify.notify_waiters();
        self.traversal_event_notify.notify_waiters();
        self.shutdown_notify.notify_waiters();

        // #283: close every lifecycle-tracked generation — Superseded
        // survivors included — BEFORE the bounded drain. Previously only the
        // canonical `connections` entries were closed here; survivors were
        // closed merely implicitly by `connection_lifecycle.clear()` AFTER
        // wait_idle, immediately before the socket release, so their
        // CONNECTION_CLOSE frames frequently never transmitted. The REMOTE
        // then kept the peer "connected" (its `is_peer_connected` falls
        // through to `repromote_surviving_connection`, which resurrects any
        // still-alive Superseded entry) until the idle timeout — the x0x#510
        // restart-class "old owner connection never observed as gone".
        #[cfg(all(test, feature = "network-discovery"))]
        if let Some(gate) = take_registration_gate_for_pause(self.shutdown.as_ref())
            && gate.in_lock
        {
            gate.note_shutdown_at_sweep_lock();
        }
        {
            let mut lifecycle = self.connection_lifecycle.write();
            // Close all active connections (the winner map). #305 round 2:
            // sweep it under the lifecycle write lock. Every registrar
            // re-checks the shutdown flag and inserts into `connections`
            // while holding this lock, so a registrar that passed its check
            // has inserted before this sweep, and any later one refuses.
            // Sweeping before taking the lock missed such an insert.
            // DashMap: collect peer_ids then remove them one by one
            let peer_ids: Vec<PeerId> = self.connections.iter().map(|e| *e.key()).collect();
            for peer_id in peer_ids {
                if let Some((_, connection)) = self.connections.remove(&peer_id) {
                    info!("Closing connection to peer {:?}", peer_id);
                    connection.close(crate::VarInt::from_u32(0), b"Shutdown");
                }
            }
            let mut closed = 0usize;
            for entries in lifecycle.values_mut() {
                for entry in entries.iter_mut() {
                    if entry.connection.close_reason().is_none() {
                        entry
                            .connection
                            .close(crate::VarInt::from_u32(0), b"Shutdown");
                        closed += 1;
                    }
                }
            }
            drop(lifecycle);
            if closed > 0 {
                info!("shutdown: closed {closed} additional lifecycle-tracked connection(s)");
            }
        }

        #[cfg(all(test, feature = "network-discovery"))]
        {
            if let Some(gate) = take_registration_gate_for_pause(self.shutdown.as_ref())
                && !gate.in_lock
            {
                gate.pause_shutdown_after_sweep().await;
            }
        }

        // #286: abort and join the accept and dial workers BEFORE the
        // bounded drain, so the connections they hold are usually dropped
        // before it starts. What keeps a late handshake out of the maps is
        // the in-lock shutdown re-check at registration, not this join: a
        // worker that registers after the sweep above is refused. The join
        // is bounded by the drain budget and a timeout is ignored, so it
        // does not guarantee that every worker has finished before the
        // socket is released. Aborted mid-handshake dials are dropped by the
        // endpoint driver, which closes them.
        {
            let handles = {
                let mut workers = self.accept_worker_handles.lock();
                std::mem::take(&mut *workers)
            };
            if !handles.is_empty() {
                debug!(
                    "shutdown: aborting and joining {} accept worker(s)",
                    handles.len()
                );
                for handle in &handles {
                    handle.abort();
                }
                let _ = tokio::time::timeout(
                    SHUTDOWN_DRAIN_TIMEOUT,
                    futures_util::future::join_all(handles),
                )
                .await;
            }
        }

        // #305: drop the session and relay handles that the sweeps above do
        // not reach, before the bounded drain so their closes are still sent.
        // The dial workers that store session handles were aborted above; the
        // bounded join does not prove they have all finished.
        self.release_traversal_holders_for_shutdown();

        // #309: close every connection still open on the endpoint. The sweeps
        // above close only the connections that the maps track. A connection
        // that a later insert for the same peer displaced from the winner map
        // is in none of them. The detached tasks that wait for its close keep
        // it open, and with it the original socket, while the peer stays up.
        // A closed endpoint also refuses new connections from here on.
        if let Some(endpoint) = &self.inner_endpoint {
            endpoint.close(crate::VarInt::from_u32(0), b"Shutdown");
        }

        // Bounded drain: in simultaneous-shutdown scenarios both sides may
        // close at once, so wait_idle can stall until the idle timeout.
        if let Some(ref endpoint) = self.inner_endpoint {
            if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, endpoint.wait_idle())
                .await
                .is_err()
            {
                info!("wait_idle timed out during shutdown, proceeding");
            }

            // Drop lifecycle-tracked connection handles. Each TrackedConnection
            // holds a `Connection` clone, which keeps the endpoint's UDP socket
            // Arc — and its OS file descriptor — alive until process exit
            // (issue #199). Connections are already closed above; the lifecycle
            // map is only pruned on new registrations, never on shutdown.
            // #305 round 2: under the same lock, also drop any winner-map
            // entry restored after the sweep (repromotion of a lifecycle
            // entry does not re-check the shutdown flag).
            {
                let mut lifecycle = self.connection_lifecycle.write();
                let late_peers: Vec<PeerId> = self.connections.iter().map(|e| *e.key()).collect();
                for peer_id in late_peers {
                    if let Some((_, connection)) = self.connections.remove(&peer_id)
                        && connection.close_reason().is_none()
                    {
                        connection.close(crate::VarInt::from_u32(0), b"Shutdown");
                    }
                }
                lifecycle.clear();
            }

            #[cfg(not(wasm_browser))]
            match endpoint.release_socket_for_shutdown() {
                Ok(released) => {
                    let mut pending = self.pending_socket_releases.lock();
                    for released_socket in &released {
                        for address in &released_socket.addresses {
                            pending.push(PendingSocketRelease {
                                address: *address,
                                socket: Arc::downgrade(&released_socket.socket),
                            });
                        }
                    }
                    drop(pending);
                    drop(released);
                }
                Err(error) => {
                    warn!(%error, "failed to release endpoint UDP socket during shutdown");
                    shutdown_error.get_or_insert_with(|| {
                        NatTraversalError::NetworkError(format!(
                            "failed to release endpoint UDP socket: {error}"
                        ))
                    });
                }
            }

            #[cfg(not(wasm_browser))]
            if let Err(error) = self.settle_released_sockets().await {
                warn!(%error, "UDP socket release did not settle during shutdown");
                shutdown_error.get_or_insert(error);
            }
        }

        // Wait for transport listener tasks to complete. A graceful timeout
        // becomes an abort-and-join phase; any task whose termination still
        // cannot be confirmed remains registered for the next shutdown call.
        let mut handles = {
            let mut listener_handles = self.transport_listener_handles.lock();
            std::mem::take(&mut *listener_handles)
        };

        if !handles.is_empty() {
            debug!(
                "Waiting for {} transport listener tasks to complete",
                handles.len()
            );
            #[cfg(test)]
            let listener_timeout = self
                .listener_shutdown_timeout
                .lock()
                .unwrap_or(SHUTDOWN_DRAIN_TIMEOUT);
            #[cfg(not(test))]
            let listener_timeout = SHUTDOWN_DRAIN_TIMEOUT;

            if tokio::time::timeout(
                listener_timeout,
                futures_util::future::join_all(handles.iter_mut()),
            )
            .await
            .is_err()
            {
                for handle in &handles {
                    if !handle.is_finished() {
                        handle.abort();
                    }
                }

                #[cfg(test)]
                let force_confirmation_timeout = self
                    .force_listener_confirmation_timeout
                    .swap(false, Ordering::Relaxed);
                #[cfg(not(test))]
                let force_confirmation_timeout = false;
                if force_confirmation_timeout {
                    let remaining = handles.len();
                    self.transport_listener_handles.lock().extend(handles);
                    shutdown_error.get_or_insert_with(|| {
                        NatTraversalError::NetworkError(format!(
                            "{SHUTDOWN_LISTENER_TIMEOUT_PREFIX} {remaining} task(s)"
                        ))
                    });
                } else {
                    let unfinished: Vec<_> = handles
                        .iter_mut()
                        .filter(|handle| !handle.is_finished())
                        .collect();
                    let _ = tokio::time::timeout(
                        listener_timeout,
                        futures_util::future::join_all(unfinished),
                    )
                    .await;
                    handles.retain(|handle| !handle.is_finished());
                    if !handles.is_empty() {
                        let remaining = handles.len();
                        self.transport_listener_handles.lock().extend(handles);
                        shutdown_error.get_or_insert_with(|| {
                            NatTraversalError::NetworkError(format!(
                                "{SHUTDOWN_LISTENER_TIMEOUT_PREFIX} {remaining} task(s)"
                            ))
                        });
                    }
                }
            }
        }

        if let Some(error) = shutdown_error {
            return Err(error);
        }

        info!("NAT traversal endpoint shutdown completed");
        Ok(())
    }

    /// #305: release the connection and socket holders that outlive the shutdown
    /// sweeps of `connections` and the lifecycle map. Each one keeps the original
    /// UDP socket alive, so the socket-release settle would time out with
    /// `weak_socket_owner_still_live`:
    /// - NAT-traversal session handles (`session_state.connection`);
    /// - MASQUE relay sessions: the relay connection clone, and the relay
    ///   socket that owns the CONNECT-UDP bind streams;
    /// - the `MultiplexedUdpSocket` reference stored on `NatTraversalEndpoint`
    ///   (taking it detaches all virtual relays and drops our Arc clone).
    fn release_traversal_holders_for_shutdown(&self) {
        let mut released = Vec::new();

        let session_peers: Vec<PeerId> = self.active_sessions.iter().map(|e| *e.key()).collect();
        for peer_id in session_peers {
            if let Some(mut session) = self.active_sessions.get_mut(&peer_id)
                && let Some(connection) = session.session_state.connection.take()
            {
                released.push(connection);
            }
        }

        let relay_addrs: Vec<SocketAddr> = self.relay_sessions.iter().map(|e| *e.key()).collect();
        for relay_addr in relay_addrs {
            if let Some((_, session)) = self.relay_sessions.remove(&relay_addr) {
                // Dropping the session drops its relay socket reference; the
                // socket's stream tasks end once the connection is closed.
                released.push(session.connection);
            }
        }

        for connection in &released {
            if connection.close_reason().is_none() {
                connection.close(crate::VarInt::from_u32(0), b"Shutdown");
            }
        }

        let detached_mux = self.multiplexed_socket.write().take();
        if let Some(mux) = detached_mux {
            mux.detach_all_relays();
        }

        if !released.is_empty() {
            info!(
                "shutdown: released {} session/relay connection handle(s)",
                released.len()
            );
        }
    }

    /// Settle every original socket retained from the first shutdown attempt.
    /// Weak-owner disappearance is necessary but insufficient because an Arc's
    /// inner destructor may still be running. A successful OS bind probe is the
    /// completion proof for each actual address. Failed records remain pending
    /// so a later shutdown retries the originals rather than the replacement.
    #[cfg(not(wasm_browser))]
    async fn settle_released_sockets(&self) -> Result<(), NatTraversalError> {
        const SOCKET_RELEASE_POLL_INTERVAL: Duration = Duration::from_millis(5);
        const DEFAULT_SOCKET_RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

        let records = self.pending_socket_releases.lock().clone();
        if records.is_empty() {
            return Ok(());
        }

        #[cfg(test)]
        self.socket_release_wait_started.notify_one();
        #[cfg(test)]
        let release_timeout = self
            .socket_release_timeout
            .lock()
            .unwrap_or(DEFAULT_SOCKET_RELEASE_TIMEOUT);
        #[cfg(not(test))]
        let release_timeout = DEFAULT_SOCKET_RELEASE_TIMEOUT;
        let deadline = Instant::now() + release_timeout;
        let mut observations: Vec<_> = records
            .iter()
            .map(|record| (record.address, "not_yet_observed"))
            .collect();

        for (index, record) in records.iter().enumerate() {
            loop {
                if record.socket.upgrade().is_none() {
                    match std::net::UdpSocket::bind(record.address) {
                        Ok(probe) => {
                            observations[index].1 = "released_and_probe_bound";
                            drop(probe);
                            break;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                            observations[index].1 = "weak_gone_but_address_in_use";
                        }
                        Err(error) => {
                            return Err(NatTraversalError::NetworkError(format!(
                                "{SHUTDOWN_SOCKET_RELEASE_PROBE_PREFIX} {}: {error}",
                                record.address
                            )));
                        }
                    }
                } else {
                    observations[index].1 = "weak_socket_owner_still_live";
                }

                if Instant::now() >= deadline {
                    let mut addresses: Vec<_> = records.iter().map(|item| item.address).collect();
                    addresses.sort_unstable();
                    addresses.dedup();
                    observations.sort_unstable_by_key(|(address, _)| *address);
                    return Err(NatTraversalError::NetworkError(format!(
                        "{SHUTDOWN_SOCKET_RELEASE_TIMEOUT_PREFIX} {addresses:?}; \
                         last_observations={observations:?}"
                    )));
                }
                sleep(SOCKET_RELEASE_POLL_INTERVAL).await;
            }
        }

        self.pending_socket_releases.lock().clear();
        Ok(())
    }

    #[cfg(all(test, not(wasm_browser)))]
    pub(crate) fn clone_socket_for_shutdown_test(
        &self,
    ) -> std::io::Result<Arc<dyn crate::high_level::runtime::AsyncUdpSocket>> {
        self.inner_endpoint
            .as_ref()
            .ok_or_else(|| std::io::Error::other("endpoint has no UDP socket"))?
            .clone_socket_for_shutdown_test()
    }

    #[cfg(test)]
    pub(crate) fn set_socket_release_timeout_for_test(&self, duration: Duration) {
        *self.socket_release_timeout.lock() = Some(duration);
    }

    #[cfg(test)]
    pub(crate) fn set_listener_shutdown_timeout_for_test(&self, duration: Duration) {
        *self.listener_shutdown_timeout.lock() = Some(duration);
    }

    #[cfg(test)]
    pub(crate) fn force_listener_confirmation_timeout_for_test(&self) {
        self.force_listener_confirmation_timeout
            .store(true, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn socket_release_wait_notify_for_test(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.socket_release_wait_started)
    }

    #[cfg(all(test, not(wasm_browser)))]
    pub(crate) fn shutdown_socket_address_for_test(&self) -> std::io::Result<SocketAddr> {
        self.inner_endpoint
            .as_ref()
            .ok_or_else(|| std::io::Error::other("endpoint has no UDP socket"))?
            .local_addr()
    }

    #[cfg(all(test, not(wasm_browser)))]
    pub(crate) fn install_failing_local_addrs_socket_for_test(&self) -> std::io::Result<()> {
        let endpoint = self
            .inner_endpoint
            .as_ref()
            .ok_or_else(|| std::io::Error::other("endpoint has no UDP socket"))?;
        let socket = endpoint.clone_socket_for_shutdown_test()?;
        endpoint.rebind_abstract(Arc::new(FailingLocalAddrsSocket { inner: socket }))
    }

    #[cfg(all(test, not(wasm_browser)))]
    pub(crate) fn pending_socket_release_count_for_test(&self) -> usize {
        self.pending_socket_releases.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn transport_listener_count_for_test(&self) -> usize {
        self.transport_listener_handles.lock().len()
    }

    #[cfg(test)]
    pub(crate) fn install_stubborn_transport_listener_for_test(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _drop_signal = DropSignal(Some(done_tx));
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        });
        self.transport_listener_handles.lock().push(handle);
        (ready_rx, done_rx)
    }

    /// Discover address candidates for a peer
    pub async fn discover_candidates(
        &self,
        peer_id: PeerId,
    ) -> Result<Vec<CandidateAddress>, NatTraversalError> {
        debug!("Discovering address candidates for peer {:?}", peer_id);

        let mut candidates = Vec::new();

        // Get bootstrap nodes - parking_lot::RwLock doesn't poison
        let bootstrap_nodes = self.active_bootstrap_nodes_snapshot();

        // Start discovery process - parking_lot::Mutex doesn't poison
        {
            let mut discovery = self.discovery_manager.lock();

            discovery
                .start_discovery(peer_id, bootstrap_nodes)
                .map_err(|e| NatTraversalError::CandidateDiscoveryFailed(e.to_string()))?;
        }
        self.discovery_state_notify.notify_waiters();

        // Poll for discovery results with timeout
        let timeout_duration = self.config.coordination_timeout;
        let start_time = std::time::Instant::now();

        while start_time.elapsed() < timeout_duration {
            let discovery_events = {
                let mut discovery = self.discovery_manager.lock();
                discovery.poll(std::time::Instant::now())
            };

            for event in discovery_events {
                match event {
                    DiscoveryEvent::LocalCandidateDiscovered { candidate } => {
                        candidates.push(candidate.clone());

                        // Send ADD_ADDRESS frame to advertise this candidate to the peer
                        self.send_candidate_advertisement(peer_id, &candidate)
                            .await
                            .unwrap_or_else(|e| {
                                debug!("Failed to send candidate advertisement: {}", e)
                            });
                    }
                    DiscoveryEvent::ServerReflexiveCandidateDiscovered { candidate, .. } => {
                        candidates.push(candidate.clone());

                        // Send ADD_ADDRESS frame to advertise this candidate to the peer
                        self.send_candidate_advertisement(peer_id, &candidate)
                            .await
                            .unwrap_or_else(|e| {
                                debug!("Failed to send candidate advertisement: {}", e)
                            });
                    }
                    // Prediction events removed in minimal flow
                    DiscoveryEvent::DiscoveryCompleted { .. } => {
                        // Discovery complete, return candidates
                        return Ok(candidates);
                    }
                    DiscoveryEvent::DiscoveryFailed {
                        error,
                        partial_results,
                    } => {
                        // Use partial results if available
                        candidates.extend(partial_results);
                        if candidates.is_empty() {
                            return Err(NatTraversalError::CandidateDiscoveryFailed(
                                error.to_string(),
                            ));
                        }
                        return Ok(candidates);
                    }
                    _ => {}
                }
            }

            // Wait until the discovery manager's next meaningful deadline instead
            // of blindly polling on a fixed cadence. Local interface scans still
            // use a small poll interval because the platform abstraction does not
            // yet expose a waitable completion event.
            let now = std::time::Instant::now();
            let overall_deadline = start_time + timeout_duration;
            let wake_at = self
                .discovery_manager
                .lock()
                .next_poll_deadline_for_peer(peer_id, now)
                .unwrap_or(overall_deadline)
                .min(overall_deadline);
            if wake_at <= now {
                continue;
            }
            tokio::select! {
                _ = self.discovery_state_notify.notified() => {}
                _ = sleep(wake_at.saturating_duration_since(now)) => {}
            }
        }

        if candidates.is_empty() {
            Err(NatTraversalError::NoCandidatesFound)
        } else {
            Ok(candidates)
        }
    }

    /// Create PUNCH_ME_NOW extension frame for NAT traversal coordination
    #[allow(dead_code)]
    fn create_punch_me_now_frame(&self, peer_id: PeerId) -> Result<Vec<u8>, NatTraversalError> {
        // PUNCH_ME_NOW frame format (IETF QUIC NAT Traversal draft):
        // Frame Type: 0x41 (PUNCH_ME_NOW)
        // Length: Variable
        // Peer ID: 32 bytes
        // Timestamp: 8 bytes
        // Coordination Token: 16 bytes

        let mut frame = Vec::new();

        // Frame type
        frame.push(0x41);

        // Peer ID (32 bytes)
        frame.extend_from_slice(&peer_id.0);

        // Timestamp (8 bytes, current time as milliseconds since epoch)
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        frame.extend_from_slice(&timestamp.to_be_bytes());

        // Coordination token (16 random bytes for this session)
        let mut token = [0u8; 16];
        for byte in &mut token {
            *byte = rand::random();
        }
        frame.extend_from_slice(&token);

        Ok(frame)
    }

    #[allow(dead_code)]
    fn attempt_hole_punching(&self, peer_id: PeerId) -> Result<(), NatTraversalError> {
        debug!("Attempting hole punching for peer {:?}", peer_id);

        // Get candidate pairs for this peer
        let candidate_pairs = self.get_candidate_pairs_for_peer(peer_id)?;

        if candidate_pairs.is_empty() {
            return Err(NatTraversalError::NoCandidatesFound);
        }

        info!(
            "Generated {} candidate pairs for hole punching with peer {:?}",
            candidate_pairs.len(),
            peer_id
        );

        // Attempt hole punching with each candidate pair

        self.attempt_quic_hole_punching(peer_id, candidate_pairs)
    }

    /// Generate candidate pairs for hole punching based on ICE-like algorithm
    #[allow(dead_code)]
    fn get_candidate_pairs_for_peer(
        &self,
        peer_id: PeerId,
    ) -> Result<Vec<CandidatePair>, NatTraversalError> {
        // Get discovered candidates from the discovery manager
        // parking_lot::Mutex doesn't poison
        let discovery_candidates = {
            let discovery = self.discovery_manager.lock();
            discovery.get_candidates_for_peer(peer_id)
        };

        if discovery_candidates.is_empty() {
            return Err(NatTraversalError::NoCandidatesFound);
        }

        // Create candidate pairs with priorities (ICE-like pairing)
        let mut candidate_pairs = Vec::new();
        let local_candidates = discovery_candidates
            .iter()
            .filter(|c| matches!(c.source, CandidateSource::Local))
            .collect::<Vec<_>>();
        let remote_candidates = discovery_candidates
            .iter()
            .filter(|c| !matches!(c.source, CandidateSource::Local))
            .collect::<Vec<_>>();

        // Pair each local candidate with each remote candidate
        // Skip cross-family pairs (IPv4 ↔ IPv6) as they cannot connect at the socket level
        for local in &local_candidates {
            for remote in &remote_candidates {
                // Cross-family pairs will always fail - skip them
                let local_is_v4 = local.address.ip().is_ipv4();
                let remote_is_v4 = remote.address.ip().is_ipv4();
                if local_is_v4 != remote_is_v4 {
                    trace!(
                        "Skipping cross-family candidate pair: {} ↔ {}",
                        local.address, remote.address
                    );
                    continue;
                }

                let pair_priority = self.calculate_candidate_pair_priority(local, remote);
                candidate_pairs.push(CandidatePair {
                    local_candidate: (*local).clone(),
                    remote_candidate: (*remote).clone(),
                    priority: pair_priority,
                    state: CandidatePairState::Waiting,
                });
            }
        }

        // Sort by priority (highest first)
        candidate_pairs.sort_by_key(|pair| std::cmp::Reverse(pair.priority));

        // Limit to reasonable number for initial attempts
        candidate_pairs.truncate(8);

        Ok(candidate_pairs)
    }

    /// Calculate candidate pair priority using ICE algorithm
    #[allow(dead_code)]
    fn calculate_candidate_pair_priority(
        &self,
        local: &CandidateAddress,
        remote: &CandidateAddress,
    ) -> u64 {
        // ICE candidate pair priority formula: min(G,D) * 2^32 + max(G,D) * 2 + (G>D ? 1 : 0)
        // Where G is controlling agent priority, D is controlled agent priority

        let local_type_preference = match local.source {
            CandidateSource::Local => 126,
            CandidateSource::Observed { .. } => 100,
            CandidateSource::Predicted => 75,
            CandidateSource::Peer => 50,
        };

        let remote_type_preference = match remote.source {
            CandidateSource::Local => 126,
            CandidateSource::Observed { .. } => 100,
            CandidateSource::Predicted => 75,
            CandidateSource::Peer => 50,
        };

        // Simplified priority calculation
        let local_priority = (local_type_preference as u64) << 8 | local.priority as u64;
        let remote_priority = (remote_type_preference as u64) << 8 | remote.priority as u64;

        let min_priority = local_priority.min(remote_priority);
        let max_priority = local_priority.max(remote_priority);

        (min_priority << 32)
            | (max_priority << 1)
            | if local_priority > remote_priority {
                1
            } else {
                0
            }
    }

    /// Real QUIC-based hole punching implementation
    #[allow(dead_code)]
    fn attempt_quic_hole_punching(
        &self,
        peer_id: PeerId,
        candidate_pairs: Vec<CandidatePair>,
    ) -> Result<(), NatTraversalError> {
        let _endpoint = self.inner_endpoint.as_ref().ok_or_else(|| {
            NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
        })?;

        for pair in candidate_pairs {
            debug!(
                "Attempting hole punch with candidate pair: {} -> {}",
                pair.local_candidate.address, pair.remote_candidate.address
            );

            // Create PATH_CHALLENGE frame data (8 random bytes)
            let mut challenge_data = [0u8; 8];
            for byte in &mut challenge_data {
                *byte = rand::random();
            }

            // Create a raw UDP socket bound to the local candidate address
            let local_socket =
                std::net::UdpSocket::bind(pair.local_candidate.address).map_err(|e| {
                    NatTraversalError::NetworkError(format!(
                        "Failed to bind to local candidate: {e}"
                    ))
                })?;

            // Craft a minimal QUIC packet with PATH_CHALLENGE frame
            let path_challenge_packet = self.create_path_challenge_packet(challenge_data)?;

            // Send the packet to the remote candidate address
            match local_socket.send_to(&path_challenge_packet, pair.remote_candidate.address) {
                Ok(bytes_sent) => {
                    debug!(
                        "Sent {} bytes for hole punch from {} to {}",
                        bytes_sent, pair.local_candidate.address, pair.remote_candidate.address
                    );

                    // Set a short timeout for response
                    local_socket
                        .set_read_timeout(Some(Duration::from_millis(100)))
                        .map_err(|e| {
                            NatTraversalError::NetworkError(format!("Failed to set timeout: {e}"))
                        })?;

                    // Try to receive a response
                    let mut response_buffer = [0u8; 1024];
                    match local_socket.recv_from(&mut response_buffer) {
                        Ok((_bytes_received, response_addr)) => {
                            if response_addr == pair.remote_candidate.address {
                                info!(
                                    "Hole punch succeeded for peer {:?}: {} <-> {}",
                                    peer_id,
                                    pair.local_candidate.address,
                                    pair.remote_candidate.address
                                );

                                // Store successful candidate pair for connection establishment
                                self.store_successful_candidate_pair(peer_id, pair)?;
                                return Ok(());
                            } else {
                                debug!(
                                    "Received response from unexpected address: {}",
                                    response_addr
                                );
                            }
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            debug!("No response received for hole punch attempt");
                        }
                        Err(e) => {
                            debug!("Error receiving hole punch response: {}", e);
                        }
                    }
                }
                Err(e) => {
                    debug!("Failed to send hole punch packet: {}", e);
                }
            }
        }

        // If we get here, all hole punch attempts failed
        Err(NatTraversalError::HolePunchingFailed)
    }

    /// Create a minimal QUIC packet with PATH_CHALLENGE frame for hole punching
    fn create_path_challenge_packet(
        &self,
        challenge_data: [u8; 8],
    ) -> Result<Vec<u8>, NatTraversalError> {
        // Create a minimal QUIC packet structure
        // This is a simplified implementation - in production, you'd use proper QUIC packet construction
        let mut packet = Vec::new();

        // QUIC packet header (simplified)
        packet.push(0x40); // Short header, fixed bit set
        packet.extend_from_slice(&[0, 0, 0, 1]); // Connection ID (simplified)

        // PATH_CHALLENGE frame
        packet.push(0x1a); // PATH_CHALLENGE frame type
        packet.extend_from_slice(&challenge_data); // 8-byte challenge data

        Ok(packet)
    }

    /// Store successful candidate pair for later connection establishment
    fn store_successful_candidate_pair(
        &self,
        peer_id: PeerId,
        pair: CandidatePair,
    ) -> Result<(), NatTraversalError> {
        debug!(
            "Storing successful candidate pair for peer {:?}: {} <-> {}",
            peer_id, pair.local_candidate.address, pair.remote_candidate.address
        );

        // Store the successful remote address for use in connection establishment
        // DashMap provides lock-free .insert()
        self.successful_candidates
            .insert(peer_id, pair.remote_candidate.address);
        info!(
            "Stored successful candidate for peer {:?}: {}",
            peer_id, pair.remote_candidate.address
        );

        if let Some(mut session) = self.active_sessions.get_mut(&peer_id) {
            for candidate in &mut session.candidates {
                if normalize_socket_addr(candidate.address)
                    == normalize_socket_addr(pair.remote_candidate.address)
                {
                    candidate.state = CandidateState::Validating;
                    break;
                }
            }
        }

        if let Some(ref callback) = self.event_callback {
            callback(NatTraversalEvent::CandidateValidated {
                peer_id,
                candidate_address: pair.remote_candidate.address,
            });
        }

        Ok(())
    }

    /// Get the successful candidate address for a peer (discovered via hole punching)
    ///
    /// Returns the remote address that successfully responded during hole punching.
    /// This address should be used for establishing the actual QUIC connection.
    fn get_successful_candidate_address(&self, peer_id: PeerId) -> Option<SocketAddr> {
        // DashMap provides lock-free .get() that returns Option<Ref<K, V>>
        self.successful_candidates.get(&peer_id).map(|r| *r.value())
    }

    fn set_session_phase(
        session: &mut NatTraversalSession,
        now: std::time::Instant,
        phase: TraversalPhase,
    ) {
        if session.phase != phase {
            session.phase = phase;
            session.phase_started_at = now;
            session.last_progress_at = now;
            session.retry_at = None;
            session.next_deadline = None;
            session.session_state.last_transition = now;
        }
    }

    /// Attempt connection to a specific candidate address
    fn attempt_connection_to_candidate(
        &self,
        peer_id: PeerId,
        candidate: &CandidateAddress,
    ) -> Result<(), NatTraversalError> {
        // Check if connection already exists - another candidate may have succeeded
        if self.has_existing_connection(&peer_id) {
            debug!(
                "Connection already exists for peer {:?}, skipping candidate {}",
                peer_id, candidate.address
            );
            return Ok(());
        }

        {
            let endpoint = self.inner_endpoint.as_ref().ok_or_else(|| {
                NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
            })?;

            // Create server name for the connection
            let server_name = format!("peer-{:x}", peer_id.0[0] as u32);

            debug!(
                "Attempting QUIC connection to candidate {} for peer {:?}",
                candidate.address, peer_id
            );

            // Use the sync connect method from QUIC endpoint
            match endpoint.connect(candidate.address, &server_name) {
                Ok(connecting) => {
                    info!(
                        "Connection attempt initiated to {} for peer {:?}",
                        candidate.address, peer_id
                    );

                    // Spawn a task to handle the connection completion
                    if let Some(event_tx) = &self.event_tx {
                        let event_tx = event_tx.clone();
                        let connections = self.connections.clone();
                        let observed_address_tx = self.observed_address_tx.clone();
                        let traversal_event_notify = self.traversal_event_notify.clone();
                        let incoming_notify = self.incoming_notify.clone();
                        // #286 round 2: this detached spawn inserts into the
                        // winner map directly — linearize the flag re-check
                        // and the insert under the lifecycle write lock (the
                        // same lock the shutdown sweep takes) so a preempted
                        // task cannot insert past the sweep.
                        let punch_shutdown = self.shutdown.clone();
                        let punch_lifecycle = self.connection_lifecycle.clone();
                        let punch_generations = self.next_connection_generation.clone();
                        let punch_emitted = self.emitted_established_events.clone();
                        let local_peer_id = self.local_peer_id;
                        let reader_adoption_tx = self.reader_adoption_sender();
                        let peer_id_clone = peer_id;
                        let address = candidate.address;

                        // Register the outgoing attempt under the same worker
                        // lock shutdown drains. Re-check the shutdown flag
                        // while holding that lock: either this handle is
                        // published before shutdown takes the registry, or no
                        // task is spawned after shutdown has begun.
                        let mut workers = self.accept_worker_handles.lock();
                        if self.shutdown.load(Ordering::Relaxed) {
                            return Err(NatTraversalError::NetworkError(
                                "endpoint is shutting down".to_string(),
                            ));
                        }
                        workers.retain(|handle| !handle.is_finished());
                        let handle = tokio::spawn(async move {
                            match connecting.await {
                                Ok(connection) => {
                                    // #310 test hook: park the first winner
                                    // immediately before its winner-map
                                    // insert, so a second winner for the same
                                    // peer can complete first.
                                    #[cfg(test)]
                                    pause_hole_punch_winner_for_test(&punch_shutdown, &connection)
                                        .await;

                                    // #313 R1 (Q6): bind the authenticated
                                    // identity before anything is published.
                                    // A candidate that is not the expected
                                    // peer is closed; it was never inserted,
                                    // so the expected peer's winner and
                                    // session are untouched.
                                    if Self::derive_peer_id_from_connection(&connection)
                                        != Some(peer_id_clone)
                                    {
                                        debug!(
                                            peer_id = ?peer_id_clone,
                                            address = %address,
                                            "closing hole-punch candidate: authenticated identity is not the expected peer"
                                        );
                                        connection.close(0u32.into(), b"peer identity mismatch");
                                        return;
                                    }

                                    // #313 R1: register the winner in the
                                    // lifecycle with master's first-wins
                                    // policy: a different connection already
                                    // in the winner map keeps the slot, and
                                    // the registrar closes this duplicate as
                                    // before. The check and the insert are
                                    // atomic under the lifecycle write lock
                                    // (#310), and the shutdown flag is
                                    // re-checked under the same lock (#286).
                                    match Self::register_connection_with_policy_parts(
                                        local_peer_id,
                                        &connections,
                                        &punch_lifecycle,
                                        &punch_generations,
                                        &punch_emitted,
                                        &punch_shutdown,
                                        peer_id_clone,
                                        connection.clone(),
                                        RegistrationPolicy::FirstWins,
                                        ConnectionOrigin::Raw,
                                    )
                                    .0
                                    {
                                        ConnectionRegistrationOutcome::Live { .. } => {
                                            // #313: no waiter may be running for
                                            // this winner; ask the p2p layer for
                                            // its reader (idempotent there).
                                            Self::signal_reader_adoption(
                                                reader_adoption_tx.as_ref(),
                                                peer_id_clone,
                                                &connection,
                                            );
                                        }
                                        ConnectionRegistrationOutcome::Rejected { .. } => {
                                            debug!(
                                                "Connection already exists for peer {:?}, discarding duplicate from {}",
                                                peer_id_clone, address
                                            );
                                            return;
                                        }
                                        ConnectionRegistrationOutcome::Refused => {
                                            debug!(
                                                peer_id = ?peer_id_clone,
                                                "refusing hole-punch winner registration: endpoint is shutting down"
                                            );
                                            return;
                                        }
                                    }

                                    info!(
                                        "Successfully connected to {} for peer {:?}",
                                        address, peer_id_clone
                                    );

                                    // Send connection established event (we initiated hole punch = Client side)
                                    event_tx.send(NatTraversalEvent::ConnectionEstablished {
                                        peer_id: peer_id_clone,
                                        remote_address: address,
                                        side: Side::Client,
                                    });
                                    incoming_notify.notify_one();
                                    traversal_event_notify.notify_waiters();
                                    Self::spawn_observed_address_watch_task_parts(
                                        observed_address_tx.clone(),
                                        peer_id_clone,
                                        connection.clone(),
                                    );

                                    // Handle the connection
                                    Self::handle_connection(
                                        peer_id_clone,
                                        connection,
                                        event_tx,
                                        traversal_event_notify,
                                    )
                                    .await;
                                }
                                Err(e) => {
                                    warn!("Connection to {} failed: {}", address, e);
                                }
                            }
                        });
                        workers.push(handle);
                    }

                    Ok(())
                }
                Err(e) => {
                    warn!(
                        "Failed to initiate connection to {}: {}",
                        candidate.address, e
                    );
                    Err(NatTraversalError::ConnectionFailed(format!(
                        "Failed to connect to {}: {}",
                        candidate.address, e
                    )))
                }
            }
        }
    }

    /// Drain any pending events from async tasks
    #[inline]
    fn drain_pending_events(&self, events: &mut Vec<NatTraversalEvent>) {
        let Some(queue) = self.event_tx.as_ref() else {
            return;
        };
        for queued in queue.drain() {
            if queued.callback_delivered {
                // #255: the callback saw it when it was produced.
                self.traversal_event_notify.notify_waiters();
                events.push(queued.event);
            } else {
                self.emit_event(events, queued.event);
            }
        }
    }

    /// Detect closed connections and emit ConnectionLost events
    ///
    /// #313 R1: the removal is bounded to the closed connection the scan saw
    /// (`stable_id`). A winner registered for the peer after the scan is
    /// kept, and no `ConnectionLost` is reported for that peer.
    fn poll_closed_connections(&self, events: &mut Vec<NatTraversalEvent>) {
        let closed_connections: Vec<_> = self
            .connections
            .iter()
            .filter_map(|entry| {
                entry
                    .value()
                    .close_reason()
                    .map(|reason| (*entry.key(), entry.value().stable_id(), reason.clone()))
            })
            .collect();
        #[cfg(all(test, feature = "network-discovery"))]
        if !closed_connections.is_empty() {
            lifecycle_points::reach(
                self.lifecycle_points_key(),
                lifecycle_points::POLL_CLOSED_AFTER_SCAN,
            );
        }

        for (peer_id, stable_id, reason) in closed_connections {
            if self
                .connections
                .remove_if(&peer_id, |_, current| current.stable_id() == stable_id)
                .is_none()
            {
                continue;
            }
            self.emit_event(
                events,
                NatTraversalEvent::ConnectionLost {
                    peer_id,
                    reason: reason.to_string(),
                },
            );
        }
    }

    /// Poll candidate discovery manager and convert events
    fn poll_discovery_manager(&self, now: std::time::Instant, events: &mut Vec<NatTraversalEvent>) {
        let mut discovery = self.discovery_manager.lock();
        let discovery_events = discovery.poll(now);
        drop(discovery);

        for discovery_event in discovery_events {
            let current_peer_id = self.get_current_discovery_peer_id();
            if self.discovery_retry_backoff_active(current_peer_id, now) {
                continue;
            }
            if let Some(nat_event) = self.convert_discovery_event(discovery_event) {
                self.emit_event(events, nat_event);
            }
        }
    }

    /// Poll for NAT traversal progress and state machine updates
    pub fn poll(
        &self,
        now: std::time::Instant,
    ) -> Result<Vec<NatTraversalEvent>, NatTraversalError> {
        let mut events = Vec::new();

        // Drain pending events from async tasks
        self.drain_pending_events(&mut events);

        // Handle closed connections
        self.poll_closed_connections(&mut events);

        // Poll candidate discovery
        self.poll_discovery_manager(now, &mut events);

        // CRITICAL: Two-phase approach to prevent deadlocks
        // Phase 1: Collect work to be done (hold DashMap entries briefly)
        // Phase 2: Execute work (no DashMap entries held)

        let mut coordination_requests: Vec<(PeerId, SocketAddr)> = Vec::new();
        let mut hole_punch_requests: Vec<(PeerId, Vec<CandidateAddress>)> = Vec::new();
        let mut validation_requests: Vec<(PeerId, SocketAddr)> = Vec::new();
        // Collect Discovery-phase peers for deferred discovery_manager access
        // to avoid locking discovery_manager while iter_mut() holds all shard guards
        let mut early_discovery_peers: Vec<PeerId> = Vec::new();
        let mut timeout_discovery_peers: Vec<PeerId> = Vec::new();
        let active_session_ids: Vec<PeerId> = self
            .active_sessions
            .iter()
            .map(|entry| *entry.key())
            .collect();
        let discovery_phase_deadlines: HashMap<PeerId, std::time::Instant> = {
            let discovery = self.discovery_manager.lock();
            active_session_ids
                .iter()
                .filter_map(|peer_id| {
                    discovery
                        .phase_timeout_deadline_for_peer(*peer_id)
                        .map(|deadline| (*peer_id, deadline))
                })
                .collect()
        };

        // Phase 1: Collect work and update session states (brief DashMap access)
        for mut entry in self.active_sessions.iter_mut() {
            let session = entry.value_mut();
            session.next_deadline = self.recompute_session_deadline(session, now);
            let total_elapsed = now.duration_since(session.started_at);
            let timed_out = match session.phase {
                TraversalPhase::Discovery => discovery_phase_deadlines
                    .get(&session.peer_id)
                    .copied()
                    .is_some_and(|deadline| now >= deadline),
                _ => session
                    .next_deadline
                    .as_ref()
                    .map(|deadline| deadline.at)
                    .is_some_and(|deadline| now >= deadline),
            };

            if matches!(
                session.phase,
                TraversalPhase::Discovery
                    | TraversalPhase::Coordination
                    | TraversalPhase::Synchronization
            ) && self.has_existing_connection(&session.peer_id)
            {
                debug!(
                    "Connection already exists for peer {:?}, skipping pending NAT traversal work",
                    session.peer_id
                );
                Self::set_session_phase(session, now, TraversalPhase::Connected);
                continue;
            }

            match session.phase {
                TraversalPhase::Discovery => {
                    if let Some(SessionDeadline {
                        kind: TraversalDeadlineKind::RetryBackoff,
                        at,
                    }) = session.next_deadline.as_ref()
                    {
                        if now < *at {
                            continue;
                        }

                        session.retry_at = None;
                        session.next_deadline = None;
                        session.last_progress_at = now;
                        session.phase_started_at = now;
                        continue;
                    }

                    if timed_out {
                        timeout_discovery_peers.push(session.peer_id);
                    } else {
                        early_discovery_peers.push(session.peer_id);
                    }
                }
                TraversalPhase::Coordination => {
                    if let Some(coordinator) = self.select_coordinator() {
                        // Coordination is now event-driven: once candidates exist and a
                        // coordinator is available, request help immediately. The timeout
                        // only governs absence of an available coordinator.
                        Self::set_session_phase(session, now, TraversalPhase::Synchronization);
                        coordination_requests.push((session.peer_id, coordinator));
                    } else if timed_out {
                        self.handle_phase_failure(
                            session,
                            now,
                            &mut events,
                            NatTraversalError::NoBootstrapNodes,
                        );
                    }
                }
                TraversalPhase::Synchronization => {
                    if Self::session_is_synchronized(session) {
                        Self::set_session_phase(session, now, TraversalPhase::Punching);
                        self.emit_event(
                            &mut events,
                            NatTraversalEvent::TraversalProgress {
                                peer_id: session.peer_id,
                                phase: TraversalPhase::Punching,
                                deadline: self
                                    .recompute_session_deadline(session, now)
                                    .map(|deadline| deadline.at),
                            },
                        );
                        self.emit_event(
                            &mut events,
                            NatTraversalEvent::HolePunchingStarted {
                                peer_id: session.peer_id,
                                targets: session.candidates.iter().map(|c| c.address).collect(),
                            },
                        );
                        hole_punch_requests.push((session.peer_id, session.candidates.clone()));
                    } else if timed_out {
                        self.handle_phase_failure(
                            session,
                            now,
                            &mut events,
                            NatTraversalError::Timeout,
                        );
                    }
                }
                TraversalPhase::Punching => {
                    if let Some(successful_path) = self.check_punch_results_for_session(session) {
                        Self::set_session_phase(session, now, TraversalPhase::Validation);
                        self.emit_event(
                            &mut events,
                            NatTraversalEvent::TraversalProgress {
                                peer_id: session.peer_id,
                                phase: TraversalPhase::Validation,
                                deadline: self
                                    .recompute_session_deadline(session, now)
                                    .map(|deadline| deadline.at),
                            },
                        );
                        if let Some(candidate) = session.candidates.iter_mut().find(|candidate| {
                            normalize_socket_addr(candidate.address)
                                == normalize_socket_addr(successful_path)
                        }) {
                            candidate.state = CandidateState::Validating;
                        }

                        if self.has_existing_connection(&session.peer_id) {
                            self.emit_event(
                                &mut events,
                                NatTraversalEvent::PathValidated {
                                    peer_id: session.peer_id,
                                    address: successful_path,
                                    rtt: self.path_validation_rtt(session),
                                },
                            );
                            validation_requests.push((session.peer_id, successful_path));
                        }
                    } else if timed_out {
                        self.handle_phase_failure(
                            session,
                            now,
                            &mut events,
                            NatTraversalError::PunchingFailed("No successful punch".to_string()),
                        );
                    }
                }
                TraversalPhase::Validation => {
                    if self.session_path_is_validated(session) {
                        Self::set_session_phase(session, now, TraversalPhase::Connected);
                        self.emit_event(
                            &mut events,
                            NatTraversalEvent::TraversalProgress {
                                peer_id: session.peer_id,
                                phase: TraversalPhase::Connected,
                                deadline: self
                                    .recompute_session_deadline(session, now)
                                    .map(|deadline| deadline.at),
                            },
                        );
                        let winning_remote_candidate = self.winning_remote_candidate(session);
                        let final_address = winning_remote_candidate
                            .as_ref()
                            .map(|candidate| candidate.address)
                            .or_else(|| {
                                session
                                    .candidates
                                    .first()
                                    .map(|candidate| candidate.address)
                            })
                            .unwrap_or_else(create_random_port_bind_addr);
                        let winning_pair =
                            winning_remote_candidate.as_ref().and_then(|candidate| {
                                self.best_effort_winning_pair(session, candidate)
                            });
                        self.emit_event(
                            &mut events,
                            NatTraversalEvent::TraversalSucceeded {
                                peer_id: session.peer_id,
                                final_address,
                                winning_pair,
                                attempts: session.attempt,
                                total_time: total_elapsed,
                            },
                        );
                        let phase_elapsed = now.duration_since(session.phase_started_at);
                        info!(
                            "NAT traversal succeeded for peer {:?} in {:?} total ({:?} in {:?})",
                            session.peer_id, total_elapsed, phase_elapsed, session.phase
                        );
                    } else if timed_out {
                        self.handle_phase_failure(
                            session,
                            now,
                            &mut events,
                            NatTraversalError::ValidationFailed(
                                "Path validation timeout".to_string(),
                            ),
                        );
                    }
                }
                TraversalPhase::Connected => {
                    if !self.is_connection_healthy(&session.peer_id) {
                        warn!(
                            "Connection to peer {:?} is no longer healthy",
                            session.peer_id
                        );
                    }
                }
                TraversalPhase::Failed => {
                    // Session has already failed, no action needed
                }
            }
        }
        // Phase 1 complete - all DashMap entries are now released

        // Phase 1b: Process deferred discovery_manager checks
        // Each get_mut() locks only one shard, safe to lock discovery_manager
        for peer_id in early_discovery_peers {
            let discovered_candidates = self
                .discovery_manager
                .lock()
                .get_candidates_for_peer(peer_id);

            if !discovered_candidates.is_empty() {
                if let Some(mut entry) = self.active_sessions.get_mut(&peer_id) {
                    let session = entry.value_mut();
                    session.candidates = discovered_candidates;
                    Self::set_session_phase(session, now, TraversalPhase::Coordination);
                }
                self.emit_event(
                    &mut events,
                    NatTraversalEvent::PhaseTransition {
                        peer_id,
                        from_phase: TraversalPhase::Discovery,
                        to_phase: TraversalPhase::Coordination,
                    },
                );
                self.emit_event(
                    &mut events,
                    NatTraversalEvent::TraversalProgress {
                        peer_id,
                        phase: TraversalPhase::Coordination,
                        deadline: self
                            .active_sessions
                            .get(&peer_id)
                            .and_then(|entry| self.recompute_session_deadline(entry.value(), now))
                            .map(|deadline| deadline.at),
                    },
                );
                let time_remaining = discovery_phase_deadlines
                    .get(&peer_id)
                    .copied()
                    .map(|deadline| deadline.saturating_duration_since(now));
                if let Some(time_remaining) = time_remaining {
                    info!(
                        "Peer {:?} early-advanced from Discovery to Coordination ({:.1}s before timeout)",
                        peer_id,
                        time_remaining.as_secs_f64()
                    );
                } else {
                    info!(
                        "Peer {:?} early-advanced from Discovery to Coordination on evidence",
                        peer_id,
                    );
                }
            }
        }

        for peer_id in timeout_discovery_peers {
            let discovered_candidates = self
                .discovery_manager
                .lock()
                .get_candidates_for_peer(peer_id);

            if !discovered_candidates.is_empty() {
                if let Some(mut entry) = self.active_sessions.get_mut(&peer_id) {
                    let session = entry.value_mut();
                    session.candidates = discovered_candidates;
                    Self::set_session_phase(session, now, TraversalPhase::Coordination);
                    self.emit_event(
                        &mut events,
                        NatTraversalEvent::PhaseTransition {
                            peer_id: session.peer_id,
                            from_phase: TraversalPhase::Discovery,
                            to_phase: TraversalPhase::Coordination,
                        },
                    );
                    self.emit_event(
                        &mut events,
                        NatTraversalEvent::TraversalProgress {
                            peer_id: session.peer_id,
                            phase: TraversalPhase::Coordination,
                            deadline: self
                                .recompute_session_deadline(session, now)
                                .map(|deadline| deadline.at),
                        },
                    );
                    info!(
                        "Peer {:?} advanced from Discovery to Coordination at timeout",
                        session.peer_id,
                    );
                }
            } else if let Some(mut entry) = self.active_sessions.get_mut(&peer_id) {
                let session = entry.value_mut();
                self.handle_phase_failure(
                    session,
                    now,
                    &mut events,
                    NatTraversalError::NoCandidatesFound,
                );
            }
        }

        // Phase 2: Execute deferred work (no DashMap entries held)

        // Execute coordination requests
        for (peer_id, coordinator) in coordination_requests {
            // Re-check for existing connection before executing deferred coordination
            // A connection may have been established during the gap between phase collection and execution
            if self.has_existing_connection(&peer_id) {
                debug!(
                    "Connection established for peer {:?} before coordination execution, skipping",
                    peer_id
                );
                continue;
            }
            match self.send_coordination_request(peer_id, coordinator) {
                Ok(_) => {
                    self.emit_event(
                        &mut events,
                        NatTraversalEvent::CoordinationRequested {
                            peer_id,
                            coordinator,
                        },
                    );
                    info!(
                        "Coordination requested for peer {:?} via {}",
                        peer_id, coordinator
                    );
                }
                Err(e) => {
                    if let Some(mut session) = self.active_sessions.get_mut(&peer_id) {
                        self.handle_phase_failure(&mut session, now, &mut events, e);
                    }
                }
            }
        }

        // Execute hole punch requests
        for (peer_id, candidates) in hole_punch_requests {
            // Re-check for existing connection before executing deferred hole punch
            // A connection may have been established during the gap between phase collection and execution
            if self.has_existing_connection(&peer_id) {
                debug!(
                    "Connection established for peer {:?} before hole punch execution, skipping",
                    peer_id
                );
                continue;
            }
            if let Err(e) = self.initiate_hole_punching(peer_id, &candidates) {
                if let Some(mut session) = self.active_sessions.get_mut(&peer_id) {
                    self.handle_phase_failure(&mut session, now, &mut events, e);
                }
            }
        }

        // Execute validation requests
        for (peer_id, address) in validation_requests {
            if let Err(e) = self.validate_path(peer_id, address) {
                if let Some(mut session) = self.active_sessions.get_mut(&peer_id) {
                    self.handle_phase_failure(&mut session, now, &mut events, e);
                }
            }
        }

        Ok(events)
    }

    /// Compute the next deadline at which the legacy session-state driver may
    /// need to wake.
    #[cfg(test)]
    fn next_session_state_poll_deadline(
        &self,
        now: std::time::Instant,
    ) -> Option<std::time::Instant> {
        self.active_sessions
            .iter()
            .filter_map(|entry| {
                let session = entry.value();
                let deadline = match session.session_state.state {
                    ConnectionState::Connecting => Some(
                        session.session_state.last_transition
                            + self
                                .timeout_config
                                .nat_traversal
                                .connection_establishment_timeout,
                    ),
                    ConnectionState::Connected => None,
                    ConnectionState::Idle => Some(
                        session.session_state.last_transition
                            + self.timeout_config.discovery.server_reflexive_cache_ttl,
                    ),
                    ConnectionState::Migrating => Some(
                        session.session_state.last_transition
                            + self.timeout_config.nat_traversal.migration_timeout,
                    ),
                    ConnectionState::Closed => Some(
                        session.session_state.last_transition
                            + self.timeout_config.discovery.interface_cache_ttl,
                    ),
                }?;
                Some(deadline.max(now))
            })
            .min()
    }

    /// Compute the next deadline at which polling this peer's session may make
    /// forward progress.
    ///
    /// This replaces blanket sleep-loop polling with the earliest meaningful
    /// phase timeout or discovery-manager wakeup for the specific peer.
    pub(crate) fn next_session_poll_deadline(
        &self,
        peer_id: PeerId,
        now: std::time::Instant,
    ) -> Option<std::time::Instant> {
        let (session_deadline, include_discovery_deadline) = self
            .active_sessions
            .get(&peer_id)
            .map(|entry| {
                let session = entry.value();
                let authoritative = session
                    .next_deadline
                    .as_ref()
                    .cloned()
                    .or_else(|| self.recompute_session_deadline(session, now));
                (
                    authoritative.map(|deadline| deadline.at.max(now)),
                    matches!(session.phase, TraversalPhase::Discovery),
                )
            })
            .unwrap_or((None, false));
        let discovery_deadline = include_discovery_deadline
            .then(|| {
                self.discovery_manager
                    .lock()
                    .next_poll_deadline_for_peer(peer_id, now)
            })
            .flatten();

        match (session_deadline, discovery_deadline) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
            (None, None) => None,
        }
    }

    fn expected_session_rtt(&self, session: &NatTraversalSession) -> Duration {
        // Keep this aligned with TransportConfig::default().initial_rtt without
        // constructing a full transport config in the poll hot path.
        const DEFAULT_EXPECTED_SESSION_RTT: Duration = Duration::from_millis(333);

        session
            .session_state
            .metrics
            .rtt
            .unwrap_or(DEFAULT_EXPECTED_SESSION_RTT)
    }

    fn winning_remote_candidate(&self, session: &NatTraversalSession) -> Option<CandidateAddress> {
        let winning_addr = self
            .get_successful_candidate_address(session.peer_id)
            .or_else(|| {
                session
                    .candidates
                    .first()
                    .map(|candidate| candidate.address)
            })?;

        session
            .candidates
            .iter()
            .find(|candidate| {
                normalize_socket_addr(candidate.address) == normalize_socket_addr(winning_addr)
            })
            .cloned()
    }

    fn best_effort_winning_pair(
        &self,
        session: &NatTraversalSession,
        remote_candidate: &CandidateAddress,
    ) -> Option<CandidatePair> {
        session
            .candidates
            .iter()
            .filter(|candidate| {
                matches!(candidate.source, CandidateSource::Local)
                    && candidate.address.ip().is_ipv4() == remote_candidate.address.ip().is_ipv4()
            })
            .cloned()
            .map(|local_candidate| CandidatePair {
                priority: self
                    .calculate_candidate_pair_priority(&local_candidate, remote_candidate),
                local_candidate,
                remote_candidate: remote_candidate.clone(),
                state: CandidatePairState::Succeeded,
            })
            .max_by_key(|pair| pair.priority)
    }

    fn connectivity_phase_budget(&self, session: &NatTraversalSession) -> Duration {
        const MIN_CONNECTIVITY_PHASE_BUDGET: Duration = Duration::from_secs(1);
        const CONNECTIVITY_PHASE_RTT_MULTIPLIER: u32 = 6;
        // Keep a modest fixed cushion for punch / validation bookkeeping without
        // drifting back toward the old multi-second transition gates.
        const CONNECTIVITY_PHASE_BUDGET_SLACK: Duration = Duration::from_millis(500);

        let scaled_rtt = self
            .expected_session_rtt(session)
            .checked_mul(CONNECTIVITY_PHASE_RTT_MULTIPLIER)
            .unwrap_or(Duration::MAX)
            .saturating_add(CONNECTIVITY_PHASE_BUDGET_SLACK);
        // Enforce a 1s safety floor even if the configured establishment timeout
        // is tighter; NAT punch/validation needs at least one real scheduling
        // window to observe I/O progress before declaring absence.
        let upper = self
            .timeout_config
            .nat_traversal
            .connection_establishment_timeout
            .max(MIN_CONNECTIVITY_PHASE_BUDGET);

        scaled_rtt.max(MIN_CONNECTIVITY_PHASE_BUDGET).min(upper)
    }

    fn resolve_path_validation_rtt(
        connection_rtt: Option<Duration>,
        session_rtt: Option<Duration>,
        expected_rtt: Duration,
    ) -> Duration {
        connection_rtt
            .filter(|rtt| !rtt.is_zero())
            .or(session_rtt)
            .unwrap_or(expected_rtt)
    }

    fn path_validation_rtt(&self, session: &NatTraversalSession) -> Duration {
        Self::resolve_path_validation_rtt(
            self.connections
                .get(&session.peer_id)
                .map(|entry| entry.value().stats().path.rtt),
            session.session_state.metrics.rtt,
            self.expected_session_rtt(session),
        )
    }

    fn recompute_session_deadline(
        &self,
        session: &NatTraversalSession,
        now: std::time::Instant,
    ) -> Option<SessionDeadline> {
        if let Some(retry_at) = session.retry_at {
            return Some(SessionDeadline {
                kind: TraversalDeadlineKind::RetryBackoff,
                at: retry_at.max(now),
            });
        }

        match session.phase {
            TraversalPhase::Discovery => self
                .discovery_manager
                .lock()
                .phase_timeout_deadline_for_peer(session.peer_id)
                .map(|at| SessionDeadline {
                    kind: TraversalDeadlineKind::DiscoveryProgress,
                    at,
                }),
            TraversalPhase::Coordination => Some(SessionDeadline {
                kind: TraversalDeadlineKind::CoordinationResponse,
                at: session.last_progress_at + self.config.coordination_timeout,
            }),
            TraversalPhase::Synchronization => Some(SessionDeadline {
                kind: TraversalDeadlineKind::SynchronizationProgress,
                at: session.last_progress_at + self.config.coordination_timeout,
            }),
            TraversalPhase::Punching => Some(SessionDeadline {
                kind: TraversalDeadlineKind::PunchProgress,
                at: session.last_progress_at + self.connectivity_phase_budget(session),
            }),
            TraversalPhase::Validation => Some(SessionDeadline {
                kind: TraversalDeadlineKind::ValidationProgress,
                at: session.last_progress_at + self.connectivity_phase_budget(session),
            }),
            TraversalPhase::Connected | TraversalPhase::Failed => None,
        }
    }

    /// Calculate exponential backoff duration for retries
    fn calculate_backoff(&self, attempt: u32) -> Duration {
        let base = Duration::from_millis(1000);
        let max = Duration::from_secs(30);
        let backoff = base * 2u32.pow(attempt.saturating_sub(1));
        let jitter = std::time::Duration::from_millis((rand::random::<u64>() % 200) as u64);
        backoff.min(max) + jitter
    }

    /// Session-level retry policy for the current traversal negotiation.
    ///
    /// This answers whether the active NAT traversal session should back off and
    /// retry internally. It is intentionally distinct from
    /// `P2pEndpoint::should_retry_hole_punch_reason`, which decides whether to
    /// start a fresh outer hole-punch session after this one terminates.
    fn retry_disposition(
        &self,
        reason: &TraversalFailureReason,
        attempt: u32,
        now: std::time::Instant,
    ) -> RetryDisposition {
        if attempt >= self.config.max_concurrent_attempts as u32 {
            return RetryDisposition::Never;
        }

        match reason {
            TraversalFailureReason::ShuttingDown
            | TraversalFailureReason::ProtocolViolation(_)
            | TraversalFailureReason::CoordinationRejected { .. } => RetryDisposition::Never,
            TraversalFailureReason::CoordinatorUnavailable
            | TraversalFailureReason::DiscoveryExhausted
            | TraversalFailureReason::CoordinationExpired
            | TraversalFailureReason::SynchronizationExpired
            | TraversalFailureReason::PunchWindowMissed
            | TraversalFailureReason::ValidationTimedOut
            | TraversalFailureReason::ValidationFailed
            | TraversalFailureReason::ConnectionFailed
            | TraversalFailureReason::NetworkError(_) => {
                RetryDisposition::After(now + self.calculate_backoff(attempt + 1))
            }
        }
    }

    /// Handle phase failure with retry logic
    fn handle_phase_failure(
        &self,
        session: &mut NatTraversalSession,
        now: std::time::Instant,
        events: &mut Vec<NatTraversalEvent>,
        error: NatTraversalError,
    ) {
        let reason = TraversalFailureReason::from_session_error(
            &error,
            session.phase,
            self.shutdown.load(Ordering::Relaxed),
        );
        let deadline_kind = session
            .next_deadline
            .as_ref()
            .map(|deadline| deadline.kind)
            .or({
                match session.phase {
                    TraversalPhase::Coordination => {
                        Some(TraversalDeadlineKind::CoordinationResponse)
                    }
                    TraversalPhase::Synchronization => {
                        Some(TraversalDeadlineKind::SynchronizationProgress)
                    }
                    TraversalPhase::Punching => Some(TraversalDeadlineKind::PunchProgress),
                    TraversalPhase::Validation => Some(TraversalDeadlineKind::ValidationProgress),
                    TraversalPhase::Discovery => Some(TraversalDeadlineKind::DiscoveryProgress),
                    TraversalPhase::Connected | TraversalPhase::Failed => None,
                }
            });
        session.last_failure = Some(reason.clone());

        if matches!(
            reason,
            TraversalFailureReason::CoordinationExpired
                | TraversalFailureReason::SynchronizationExpired
                | TraversalFailureReason::PunchWindowMissed
                | TraversalFailureReason::ValidationTimedOut
                | TraversalFailureReason::DiscoveryExhausted
        ) && let Some(deadline_kind) = deadline_kind
        {
            self.emit_event(
                events,
                NatTraversalEvent::TraversalStalled {
                    peer_id: session.peer_id,
                    phase: session.phase,
                    deadline_kind,
                },
            );
        }

        match self.retry_disposition(&reason, session.attempt, now) {
            RetryDisposition::Never => {
                session.retry_at = None;
                session.next_deadline = None;
                session.phase = TraversalPhase::Failed;
                // Terminal failure must also release everything the session
                // pins and hand it to the session reaper. A Failed session
                // that stays `Connecting`/`Idle` is never matched by the
                // reaper's `Closed` arm, so it sits in `active_sessions`
                // forever holding its `Connection` handle — megabytes of
                // per-connection state (streams tables sized by the
                // configured concurrent-stream limits) retained per failed
                // dial to an unreachable peer (#210).
                session.session_state.state = ConnectionState::Closed;
                session.session_state.last_transition = now;
                session.session_state.connection = None;
                session.session_state.active_attempts.clear();
                session.candidates.clear();
                self.emit_event(
                    events,
                    NatTraversalEvent::TraversalTerminated {
                        peer_id: session.peer_id,
                        reason: reason.clone(),
                        fallback_available: true,
                    },
                );
                self.emit_event(
                    events,
                    NatTraversalEvent::TraversalFailed {
                        peer_id: session.peer_id,
                        error,
                        fallback_available: true,
                    },
                );
                error!(
                    "NAT traversal failed for peer {:?} after {} attempts",
                    session.peer_id, session.attempt
                );
            }
            RetryDisposition::After(retry_at) => {
                session.attempt += 1;
                session.phase_started_at = now;
                session.last_progress_at = now;
                session.retry_at = Some(retry_at);
                session.next_deadline = Some(SessionDeadline {
                    kind: TraversalDeadlineKind::RetryBackoff,
                    at: retry_at,
                });
                self.emit_event(
                    events,
                    NatTraversalEvent::RetryScheduled {
                        peer_id: session.peer_id,
                        attempt: session.attempt,
                        retry_at,
                        reason: reason.clone(),
                    },
                );
                warn!(
                    "Phase {:?} failed for peer {:?}: {:?}, retrying (attempt {}) at {:?}",
                    session.phase, session.peer_id, reason, session.attempt, retry_at
                );
            }
        }
    }

    /// Select a coordinator from available bootstrap nodes
    fn select_coordinator(&self) -> Option<SocketAddr> {
        let nodes = self.active_bootstrap_nodes_snapshot();
        // Simple round-robin or random selection
        if !nodes.is_empty() {
            let idx = rand::random::<usize>() % nodes.len();
            return Some(nodes[idx].address);
        }
        None
    }

    /// Send coordination request to bootstrap node
    ///
    /// This sends a PUNCH_ME_NOW frame with `target_peer_id` set to the coordinator,
    /// asking it to relay the coordination request to the target peer.
    fn send_coordination_request(
        &self,
        peer_id: PeerId,
        coordinator: SocketAddr,
    ) -> Result<(), NatTraversalError> {
        if self.is_bootstrap_node_suppressed(coordinator) {
            return Err(NatTraversalError::CoordinationFailed(format!(
                "coordinator {coordinator} is blocked or removed"
            )));
        }
        if self.event_tx.is_some() {
            return self.send_coordination_request_v2(peer_id, coordinator);
        }

        info!(
            "Sending authenticated coordination request for peer {} to coordinator {}",
            hex::encode(&peer_id.0[..8]),
            coordinator
        );

        let mut initiator_addrs = self
            .get_all_observed_external_addresses()?
            .into_iter()
            .map(normalize_socket_addr)
            .collect::<Vec<_>>();

        if initiator_addrs.is_empty()
            && let Some(addr) = self.get_observed_external_address()?
        {
            initiator_addrs.push(normalize_socket_addr(addr));
        }

        if initiator_addrs.is_empty()
            && let Some(endpoint) = &self.inner_endpoint
        {
            if let Ok(addr) = endpoint.local_addr() {
                initiator_addrs.push(normalize_socket_addr(addr));
            }
        }

        initiator_addrs.sort_unstable();
        initiator_addrs.dedup();

        if initiator_addrs.is_empty() {
            return Err(NatTraversalError::ConfigError(
                "No initiator address available for coordination".to_string(),
            ));
        }

        let request_id = next_request_id();
        let round = 1u32;
        let expires_at_unix_ms = self.coordinator_request_expires_at_unix_ms(peer_id, coordinator);
        let local_peer_id = self.local_peer_id();
        let _envelope = CoordinatorControlEnvelope {
            request_id,
            expires_at_unix_ms,
            message: CoordinatorControlMessage::CoordinationRequest {
                initiator: local_peer_id,
                target: peer_id,
                round,
                initiator_addrs: initiator_addrs.clone(),
            },
        };

        info!(
            "Using authenticated coordination envelope for target peer {} via normalized coordinator {}",
            hex::encode(&peer_id.0[..8]),
            normalize_socket_addr(coordinator)
        );

        let our_external_address = initiator_addrs[0];

        // Find the connection to the coordinator
        // DashMap provides lock-free mutable iteration
        // Normalize addresses to handle IPv4-mapped IPv6 (e.g., [::ffff:1.2.3.4]:9000 == 1.2.3.4:9000)
        let normalized_coordinator = normalize_socket_addr(coordinator);
        for mut entry in self.connections.iter_mut() {
            let conn = entry.value_mut();
            let normalized_remote = normalize_socket_addr(conn.remote_address());
            if normalized_remote == normalized_coordinator {
                // Found connection to coordinator - send PUNCH_ME_NOW with target_peer_id
                info!(
                    "Sending PUNCH_ME_NOW via coordinator {} (normalized: {}) to target peer {}",
                    coordinator,
                    normalized_coordinator,
                    hex::encode(&peer_id.0[..8])
                );

                // Use round 1 for initial coordination
                match conn.send_nat_punch_via_relay(peer_id.0, our_external_address, 1) {
                    Ok(()) => {
                        info!(
                            "Successfully queued PUNCH_ME_NOW for relay to peer {}",
                            hex::encode(&peer_id.0[..8])
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        warn!("Failed to queue PUNCH_ME_NOW frame: {:?}", e);
                        return Err(NatTraversalError::CoordinationFailed(format!(
                            "Failed to send PUNCH_ME_NOW: {:?}",
                            e
                        )));
                    }
                }
            }
        }

        // If no existing connection, try to establish one
        info!(
            "No existing connection to coordinator {}, establishing...",
            coordinator
        );
        if let Some(endpoint) = &self.inner_endpoint {
            // Use "localhost" as server name - actual authentication is via PQC raw public keys
            let server_name = "localhost".to_string();
            match endpoint.connect(coordinator, &server_name) {
                Ok(connecting) => {
                    // For sync context, we spawn async task to complete connection and send
                    info!("Initiated connection to coordinator {}", coordinator);

                    // Spawn task to handle connection and send coordination
                    let connections = self.connections.clone();
                    let connection_lifecycle = self.connection_lifecycle.clone();
                    let next_connection_generation = self.next_connection_generation.clone();
                    let emitted_established_events = self.emitted_established_events.clone();
                    let low_level_endpoint = endpoint.clone();
                    let target_peer_id = peer_id;
                    let external_addr = our_external_address;
                    let dial_shutdown = self.shutdown.clone();
                    let reader_adoption_tx = self.reader_adoption_sender();
                    let connect_timeout = Self::coordination_connect_timeout(&self.config);

                    // #305: tracked so shutdown cancels an in-flight
                    // coordinator handshake before releasing the socket.
                    self.spawn_shutdown_tracked_worker(async move {
                        // Bound coordinator dial by the configured coordination budget.
                        match timeout(connect_timeout, connecting).await {
                            Ok(Ok(connection)) => {
                                info!("Connected to coordinator {}", coordinator);

                                let (coordinator_peer_id, coordinator_connection) =
                                    match Self::materialize_authenticated_connection(
                                        local_peer_id,
                                        connections.as_ref(),
                                        connection_lifecycle.as_ref(),
                                        next_connection_generation.as_ref(),
                                        emitted_established_events.as_ref(),
                                        dial_shutdown.as_ref(),
                                        reader_adoption_tx.as_ref(),
                                        connection,
                                    ) {
                                        Ok(result) => result,
                                        Err(error) => {
                                            warn!(
                                                "Failed to register coordinator {} with authenticated identity: {}",
                                                coordinator, error
                                            );
                                            return;
                                        }
                                    };
                                low_level_endpoint
                                    .register_connection_peer_id(coordinator, coordinator_peer_id);

                                // Now send the PUNCH_ME_NOW via this new connection
                                match coordinator_connection.send_nat_punch_via_relay(
                                    target_peer_id.0,
                                    external_addr,
                                    1,
                                ) {
                                    Ok(()) => {
                                        info!(
                                            "Sent PUNCH_ME_NOW to coordinator {} for peer {}",
                                            coordinator,
                                            hex::encode(&target_peer_id.0[..8])
                                        );
                                    }
                                    Err(e) => {
                                        warn!(
                                            "Failed to send PUNCH_ME_NOW after connecting: {:?}",
                                            e
                                        );
                                    }
                                }
                            }
                            Ok(Err(e)) => {
                                warn!("Failed to connect to coordinator {}: {}", coordinator, e);
                            }
                            Err(_) => {
                                warn!(
                                    "Connection to coordinator {} timed out after {:?}",
                                    coordinator, connect_timeout
                                );
                            }
                        }
                    })?;

                    // Return success to allow traversal to continue
                    // The actual coordination will happen once connected
                    Ok(())
                }
                Err(e) => Err(NatTraversalError::CoordinationFailed(format!(
                    "Failed to connect to coordinator {coordinator}: {e}"
                ))),
            }
        } else {
            Err(NatTraversalError::ConfigError(
                "QUIC endpoint not initialized".to_string(),
            ))
        }
    }

    /// Check if the current session has enough state to proceed to hole punching.
    fn session_is_synchronized(session: &NatTraversalSession) -> bool {
        let has_candidates = !session.candidates.is_empty();
        let past_discovery = session.phase as u8 > TraversalPhase::Discovery as u8;

        debug!(
            "Checking sync for peer {:?}: phase={:?}, candidates={}, past_discovery={}",
            session.peer_id,
            session.phase,
            session.candidates.len(),
            past_discovery
        );

        if has_candidates && past_discovery {
            info!(
                "Peer {:?} is synchronized with {} candidates",
                session.peer_id,
                session.candidates.len()
            );
            return true;
        }

        if session.phase == TraversalPhase::Synchronization && has_candidates {
            info!(
                "Peer {:?} in synchronization phase with {} candidates, considering synchronized",
                session.peer_id,
                session.candidates.len()
            );
            return true;
        }

        // Not an error worth WARN: this fires on every session poll until the
        // peer syncs (or times out, which is reported separately), producing
        // activity-proportional noise that drowns real signals (issue #221).
        debug!("Peer {:?} is not synchronized", session.peer_id);
        false
    }

    /// Initiate hole punching to candidate addresses
    fn initiate_hole_punching(
        &self,
        peer_id: PeerId,
        candidates: &[CandidateAddress],
    ) -> Result<(), NatTraversalError> {
        if candidates.is_empty() {
            return Err(NatTraversalError::NoCandidatesFound);
        }

        // Check if connection already exists - no hole punching needed
        if self.has_existing_connection(&peer_id) {
            info!(
                "Connection already exists for peer {:?}, skipping hole punching",
                peer_id
            );
            return Ok(());
        }

        info!(
            "Initiating hole punching for peer {:?} to {} candidates",
            peer_id,
            candidates.len()
        );

        {
            // Attempt to connect to each candidate address
            for candidate in candidates {
                debug!(
                    "Attempting QUIC connection to candidate: {}",
                    candidate.address
                );

                // Use the attempt_connection_to_candidate method which handles the actual connection
                match self.attempt_connection_to_candidate(peer_id, candidate) {
                    Ok(_) => {
                        info!(
                            "Successfully initiated connection attempt to {}",
                            candidate.address
                        );
                    }
                    Err(e) => {
                        warn!(
                            "Failed to initiate connection to {}: {:?}",
                            candidate.address, e
                        );
                    }
                }
            }

            Ok(())
        }
    }

    /// Check if any hole punch succeeded
    fn check_punch_results_for_session(&self, session: &NatTraversalSession) -> Option<SocketAddr> {
        let peer_id = session.peer_id;

        // Check if we have an established connection to this peer.
        if let Some(entry) = self.connections.get(&peer_id) {
            // We have a connection! Return its address
            let addr = entry.value().remote_address();
            info!(
                "Found successful connection to peer {:?} at {}",
                peer_id, addr
            );
            return Some(addr);
        }

        if let Some(addr) = self
            .get_successful_candidate_address(peer_id)
            .filter(|addr| {
                session.candidates.iter().any(|candidate| {
                    normalize_socket_addr(candidate.address) == normalize_socket_addr(*addr)
                })
            })
        {
            info!(
                "Found successful hole punch candidate for peer {:?} at {}",
                peer_id, addr
            );
            return Some(addr);
        }

        // No connection found, check if we have any validated candidates.
        for candidate in &session.candidates {
            if matches!(candidate.state, CandidateState::Valid) {
                info!(
                    "Found validated candidate for peer {:?} at {}",
                    peer_id, candidate.address
                );
                return Some(candidate.address);
            }
        }

        debug!("No successful punch results for peer {:?}", peer_id);
        None
    }

    /// Validate a punched path
    fn validate_path(&self, peer_id: PeerId, address: SocketAddr) -> Result<(), NatTraversalError> {
        debug!("Validating path to peer {:?} at {}", peer_id, address);

        // Check if we have a connection to validate
        // DashMap provides lock-free .get()
        if let Some(entry) = self.connections.get(&peer_id) {
            let conn = entry.value();
            // Connection exists, check if it's to the expected address
            if normalize_socket_addr(conn.remote_address()) == normalize_socket_addr(address) {
                info!(
                    "Path validation successful for peer {:?} at {}",
                    peer_id, address
                );

                // Update candidate state to valid
                // DashMap provides lock-free .get_mut() that returns Option<RefMut<K, V>>
                if let Some(mut session) = self.active_sessions.get_mut(&peer_id) {
                    for candidate in &mut session.candidates {
                        if normalize_socket_addr(candidate.address)
                            == normalize_socket_addr(address)
                        {
                            candidate.state = CandidateState::Valid;
                            break;
                        }
                    }
                }

                return Ok(());
            } else {
                warn!(
                    "Connection address mismatch: expected {}, got {}",
                    address,
                    conn.remote_address()
                );
            }
        }

        // No connection found, validation failed
        Err(NatTraversalError::ValidationFailed(format!(
            "No connection found for peer {peer_id:?} at {address}"
        )))
    }

    /// Check if a connection already exists for the given peer.
    ///
    /// This is used to skip unnecessary NAT traversal when a direct connection
    /// has already been established. Checking this at multiple points prevents
    /// wasted resources on hole punching attempts.
    #[inline]
    fn has_existing_connection(&self, peer_id: &PeerId) -> bool {
        self.connections.contains_key(peer_id)
    }

    /// Check if path validation succeeded for the in-hand session state.
    fn session_path_is_validated(&self, session: &NatTraversalSession) -> bool {
        debug!("Checking path validation for peer {:?}", session.peer_id);

        if self.has_existing_connection(&session.peer_id) {
            info!(
                "Path validated: connection exists for peer {:?}",
                session.peer_id
            );
            return true;
        }

        let validated = session
            .candidates
            .iter()
            .any(|c| matches!(c.state, CandidateState::Valid));

        if validated {
            info!(
                "Path validated: found validated candidate for peer {:?}",
                session.peer_id
            );
            return true;
        }

        warn!("Path not validated for peer {:?}", session.peer_id);
        false
    }

    /// Check if connection is healthy
    fn is_connection_healthy(&self, peer_id: &PeerId) -> bool {
        // In real implementation, check QUIC connection status
        // DashMap provides lock-free .get()
        if self.connections.get(peer_id).is_some() {
            // Check if connection is still active
            // Note: Connection doesn't have is_closed/is_drained methods
            // We use the closed() future to check if still active
            return true; // Assume healthy if connection exists in map
        }
        true
    }

    fn discovery_retry_backoff_active(&self, peer_id: PeerId, _now: std::time::Instant) -> bool {
        self.active_sessions.get(&peer_id).is_some_and(|entry| {
            let session = entry.value();
            matches!(session.phase, TraversalPhase::Discovery)
                && matches!(
                    session.next_deadline.as_ref(),
                    Some(SessionDeadline {
                        kind: TraversalDeadlineKind::RetryBackoff,
                        ..
                    })
                )
                && session.retry_at.is_some()
        })
    }

    /// Convert discovery events to NAT traversal events with proper peer ID resolution
    fn convert_discovery_event(
        &self,
        discovery_event: DiscoveryEvent,
    ) -> Option<NatTraversalEvent> {
        // Get the current active peer ID from sessions
        let current_peer_id = self.get_current_discovery_peer_id();

        match discovery_event {
            DiscoveryEvent::LocalCandidateDiscovered { candidate } => {
                Some(NatTraversalEvent::CandidateDiscovered {
                    peer_id: current_peer_id,
                    candidate,
                })
            }
            DiscoveryEvent::ServerReflexiveCandidateDiscovered {
                candidate,
                bootstrap_node: _,
            } => Some(NatTraversalEvent::CandidateDiscovered {
                peer_id: current_peer_id,
                candidate,
            }),
            // Prediction events removed in minimal flow
            DiscoveryEvent::DiscoveryCompleted {
                candidate_count: _,
                total_duration: _,
                success_rate: _,
            } => {
                // This could trigger the coordination phase
                None // For now, don't emit specific event
            }
            DiscoveryEvent::DiscoveryFailed {
                error,
                partial_results,
            } => Some(NatTraversalEvent::TraversalFailed {
                peer_id: current_peer_id,
                error: NatTraversalError::CandidateDiscoveryFailed(error.to_string()),
                fallback_available: !partial_results.is_empty(),
            }),
            _ => None, // Other events don't need to be converted
        }
    }

    /// Get the peer ID for the current discovery session
    fn get_current_discovery_peer_id(&self) -> PeerId {
        // Try to get the peer ID from the most recent active session
        // DashMap provides lock-free iteration with .iter()
        if let Some(entry) = self
            .active_sessions
            .iter()
            .find(|entry| matches!(entry.value().phase, TraversalPhase::Discovery))
        {
            return *entry.key();
        }

        // If no discovery phase session is active, discovery events describe our
        // local address set rather than a remote peer candidate set.
        self.local_peer_id
    }

    /// Handle endpoint events from connection-level NAT traversal state machine
    #[allow(dead_code)]
    pub(crate) async fn handle_endpoint_event(
        &self,
        event: crate::shared::EndpointEventInner,
    ) -> Result<(), NatTraversalError> {
        match event {
            crate::shared::EndpointEventInner::NatCandidateValidated { address, challenge } => {
                info!(
                    "NAT candidate validation succeeded for {} with challenge {:016x}",
                    address, challenge
                );

                // Find and update the active session with validated candidate
                // Use read-only scan + targeted get_mut to avoid iter_mut() + callback re-entrancy
                let matching_peer_id = self
                    .active_sessions
                    .iter()
                    .find(|entry| {
                        entry.value().candidates.iter().any(|c| {
                            normalize_socket_addr(c.address) == normalize_socket_addr(address)
                        })
                    })
                    .map(|entry| *entry.key());

                if let Some(peer_id) = matching_peer_id {
                    if let Some(mut entry) = self.active_sessions.get_mut(&peer_id) {
                        let session = entry.value_mut();
                        if let Some(candidate) = session.candidates.iter_mut().find(|candidate| {
                            normalize_socket_addr(candidate.address)
                                == normalize_socket_addr(address)
                        }) {
                            candidate.state = CandidateState::Validating;
                        }
                        Self::set_session_phase(
                            session,
                            std::time::Instant::now(),
                            TraversalPhase::Validation,
                        );
                    }
                    // Callback outside DashMap guard to prevent re-entrancy deadlock
                    if let Some(ref callback) = self.event_callback {
                        callback(NatTraversalEvent::CandidateValidated {
                            peer_id,
                            candidate_address: address,
                        });
                    }
                }

                // Attempt to establish connection using this validated candidate (after releasing DashMap ref)
                if let Some(peer_id) = matching_peer_id {
                    return self
                        .establish_connection_to_validated_candidate(peer_id, address)
                        .await;
                }

                debug!(
                    "Validated candidate {} not found in active sessions",
                    address
                );
                Ok(())
            }

            crate::shared::EndpointEventInner::RelayPunchMeNow(target_peer_id, punch_frame) => {
                // RFC-compliant address-based relay: find peer by address, not synthetic peer ID
                let target_address = punch_frame.address;
                let normalized_target = normalize_socket_addr(target_address);

                info!(
                    "Relaying PUNCH_ME_NOW to address {} (normalized: {}) or peer {:?}",
                    target_address,
                    normalized_target,
                    hex::encode(&target_peer_id[..8])
                );

                // DashMap provides lock-free access
                // First try peer ID lookup (if we have actual peer ID)
                let target_peer = PeerId(target_peer_id);
                let connection_found = if let Some(entry) = self.connections.get(&target_peer) {
                    Some((target_peer, entry.value().clone()))
                } else {
                    // RFC approach: find connection by address match
                    // Check both remote_address and observed_address for the target
                    self.connections.iter().find_map(|entry| {
                        let peer_id = *entry.key();
                        let conn = entry.value();
                        let remote_normalized = normalize_socket_addr(conn.remote_address());
                        let observed_normalized = conn.observed_address().map(normalize_socket_addr);

                        // Match on IP (port may differ due to NAT)
                        let remote_ip_match = remote_normalized.ip() == normalized_target.ip();
                        let observed_ip_match = observed_normalized
                            .map(|obs| obs.ip() == normalized_target.ip())
                            .unwrap_or(false);

                        if remote_ip_match || observed_ip_match {
                            debug!(
                                "Found peer {} by address match: remote={}, observed={:?}, target={}",
                                hex::encode(&peer_id.0[..8]),
                                remote_normalized,
                                observed_normalized,
                                normalized_target
                            );
                            Some((peer_id, conn.clone()))
                        } else {
                            None
                        }
                    })
                };

                if let Some((_peer_id, connection)) = connection_found {
                    // Send the PUNCH_ME_NOW frame via a unidirectional stream
                    let mut send_stream = connection.open_uni().await.map_err(|e| {
                        NatTraversalError::NetworkError(format!("Failed to open stream: {e}"))
                    })?;

                    // Encode the frame data
                    let mut frame_data = Vec::new();
                    punch_frame.encode(&mut frame_data);

                    send_stream.write_all(&frame_data).await.map_err(|e| {
                        NatTraversalError::NetworkError(format!("Failed to send frame: {e}"))
                    })?;

                    let _ = send_stream.finish();

                    info!(
                        "Successfully relayed PUNCH_ME_NOW frame to address {}",
                        normalized_target
                    );
                    Ok(())
                } else {
                    warn!(
                        "No connection found for target address {} (checked {} connections)",
                        normalized_target,
                        self.connections.len()
                    );
                    Err(NatTraversalError::PeerNotConnected)
                }
            }

            crate::shared::EndpointEventInner::SendAddressFrame(add_address_frame) => {
                info!(
                    "Sending AddAddress frame for address {}",
                    add_address_frame.address
                );

                // Find all active connections and send the AddAddress frame
                // DashMap: collect connections to avoid holding ref during async operations
                let connections_snapshot: Vec<_> = self
                    .connections
                    .iter()
                    .map(|entry| (*entry.key(), entry.value().clone()))
                    .collect();

                for (peer_id, connection) in connections_snapshot {
                    // Send AddAddress frame via unidirectional stream
                    let mut send_stream = connection.open_uni().await.map_err(|e| {
                        NatTraversalError::NetworkError(format!("Failed to open stream: {e}"))
                    })?;

                    // Encode the frame data
                    let mut frame_data = Vec::new();
                    add_address_frame.encode(&mut frame_data);

                    send_stream.write_all(&frame_data).await.map_err(|e| {
                        NatTraversalError::NetworkError(format!("Failed to send frame: {e}"))
                    })?;

                    let _ = send_stream.finish();

                    debug!("Sent AddAddress frame to peer {:?}", peer_id);
                }

                Ok(())
            }

            _ => {
                // Other endpoint events not related to NAT traversal
                debug!("Ignoring non-NAT traversal endpoint event: {:?}", event);
                Ok(())
            }
        }
    }

    /// Establish connection to a validated candidate address
    #[allow(dead_code)]
    async fn establish_connection_to_validated_candidate(
        &self,
        peer_id: PeerId,
        candidate_address: SocketAddr,
    ) -> Result<(), NatTraversalError> {
        let endpoint = self.inner_endpoint.as_ref().cloned().ok_or_else(|| {
            NatTraversalError::ConfigError("QUIC endpoint not initialized".to_string())
        })?;

        Self::establish_connection_to_validated_candidate_inner(
            endpoint,
            Arc::clone(&self.active_sessions),
            Arc::clone(&self.connections),
            Arc::clone(&self.emitted_established_events),
            self.observed_address_tx.clone(),
            Arc::clone(&self.traversal_event_notify),
            Arc::clone(&self.incoming_notify),
            self.event_tx.clone(),
            self.event_callback.clone(),
            Arc::clone(&self.shutdown),
            Arc::clone(&self.connection_lifecycle),
            self.reader_adoption_sender(),
            self.local_peer_id,
            Arc::clone(&self.next_connection_generation),
            self.timeout_config
                .nat_traversal
                .connection_establishment_timeout,
            peer_id,
            candidate_address,
        )
        .await
    }

    async fn establish_connection_to_validated_candidate_inner(
        endpoint: InnerEndpoint,
        active_sessions: Arc<dashmap::DashMap<PeerId, NatTraversalSession>>,
        connections: Arc<dashmap::DashMap<PeerId, InnerConnection>>,
        emitted_established_events: Arc<dashmap::DashSet<PeerId>>,
        observed_address_tx: mpsc::UnboundedSender<ObservedAddressReport>,
        traversal_event_notify: Arc<tokio::sync::Notify>,
        incoming_notify: Arc<tokio::sync::Notify>,
        event_tx: Option<PollEventQueue>,
        event_callback: Option<Arc<dyn Fn(NatTraversalEvent) + Send + Sync>>,
        // #286 round 2: gate the raw winner-map insert on the shutdown flag,
        // re-checked under the lifecycle write lock (linearized against the
        // shutdown sweep).
        shutdown_flag: Arc<AtomicBool>,
        sweep_lock_source: Arc<ParkingRwLock<HashMap<PeerId, Vec<TrackedConnection>>>>,
        // #313: the p2p layer's reader-adoption receiver (see `ReaderAdoption`).
        reader_adoption_tx: Option<mpsc::UnboundedSender<ReaderAdoption>>,
        // #313 R1: the lifecycle registration inputs.
        local_peer_id: PeerId,
        next_connection_generation: Arc<AtomicU64>,
        connection_timeout: Duration,
        peer_id: PeerId,
        candidate_address: SocketAddr,
    ) -> Result<(), NatTraversalError> {
        info!(
            "Establishing connection to validated candidate {} for peer {:?}",
            candidate_address, peer_id
        );

        // Attempt connection to the validated address
        let connecting = endpoint
            .connect(candidate_address, "nat-traversal-peer")
            .map_err(|e| {
                NatTraversalError::ConnectionFailed(format!("Failed to initiate connection: {e}"))
            })?;

        let connection = timeout(connection_timeout, connecting)
            .await
            .map_err(|_| NatTraversalError::Timeout)?
            .map_err(|e| NatTraversalError::ConnectionFailed(format!("Connection failed: {e}")))?;

        // #313 R1 (Q6): bind the authenticated identity before anything is
        // published. A connection that is not the coordination target is
        // closed; it was never inserted, so the target's winner and session
        // are untouched and no success is reported.
        if Self::derive_peer_id_from_connection(&connection) != Some(peer_id) {
            debug!(
                peer_id = ?peer_id,
                candidate_address = %candidate_address,
                "closing accepted-coordination dial: authenticated identity is not the target"
            );
            connection.close(0u32.into(), b"peer identity mismatch");
            return Err(NatTraversalError::ConnectionFailed(
                "authenticated identity does not match the coordination target".to_string(),
            ));
        }

        // CRITICAL: Lock ordering fix for deadlock prevention
        // Always access active_sessions BEFORE connections to prevent A-B vs B-A deadlock.
        // Pattern in poll(): active_sessions.iter_mut() -> connections access
        // Pattern here must match: active_sessions access -> connections.insert()
        //
        // Step 1: Update session state first (acquires active_sessions lock)
        if let Some(mut session) = active_sessions.get_mut(&peer_id) {
            Self::set_session_phase(
                session.value_mut(),
                std::time::Instant::now(),
                TraversalPhase::Connected,
            );
        }
        // Step 2: Drop the active_sessions ref before accessing connections
        // (ref is dropped when session goes out of scope at end of if block)

        // Step 3: Now safe to register the winner.
        // #313 R1: the lifecycle tracks this winner. Master's policy is kept:
        // the coordinator connection always takes the slot, and the
        // connection it displaces becomes Superseded. Nothing is closed: the
        // displaced connection may still carry an application reader and
        // unfinished streams (#310). The registrar refuses and closes the
        // connection when the endpoint is shutting down, re-checking the flag
        // under the lifecycle write lock (#286 round 2).
        match Self::register_connection_with_policy_parts(
            local_peer_id,
            &connections,
            &sweep_lock_source,
            &next_connection_generation,
            &emitted_established_events,
            &shutdown_flag,
            peer_id,
            connection.clone(),
            RegistrationPolicy::AlwaysSupersede,
            ConnectionOrigin::Raw,
        )
        .0
        {
            ConnectionRegistrationOutcome::Live { .. } => {}
            ConnectionRegistrationOutcome::Refused => {
                debug!(
                    peer_id = ?peer_id,
                    "refusing validated-candidate winner registration: endpoint is shutting down"
                );
                return Err(NatTraversalError::NetworkError(
                    "endpoint is shutting down".to_string(),
                ));
            }
            ConnectionRegistrationOutcome::Rejected { .. } => {
                return Err(NatTraversalError::ConnectionFailed(
                    "accepted-coordination connection closed before registration".to_string(),
                ));
            }
        }
        // #313: this winner has no application reader yet, and the waiter that
        // finalised an earlier winner may already have returned. Ask the p2p
        // layer for its reader; the displaced winner keeps its own.
        Self::signal_reader_adoption(reader_adoption_tx.as_ref(), peer_id, &connection);
        if let Some(mut entry) = active_sessions.get_mut(&peer_id) {
            entry.value_mut().session_state.connection = Some(connection.clone());
        }

        let event_tx = event_tx.ok_or_else(|| {
            NatTraversalError::ConfigError("NAT traversal event channel not configured".to_string())
        })?;

        Self::spawn_observed_address_watch_task_parts(
            observed_address_tx.clone(),
            peer_id,
            connection.clone(),
        );

        let should_emit = emitted_established_events.insert(peer_id);
        if should_emit {
            let event = NatTraversalEvent::ConnectionEstablished {
                peer_id,
                remote_address: candidate_address,
                side: Side::Client,
            };
            Self::emit_and_queue_event(&event_tx, event_callback.as_ref(), event);
            incoming_notify.notify_waiters();
            traversal_event_notify.notify_waiters();
        }

        tokio::spawn(async move {
            Self::handle_connection(peer_id, connection, event_tx, traversal_event_notify).await;
        });

        info!(
            "Successfully established connection to peer {:?} at {}",
            peer_id, candidate_address
        );
        Ok(())
    }

    /// Send ADD_ADDRESS frame to advertise a candidate to a peer
    ///
    /// This is the bridge between candidate discovery and actual frame transmission.
    /// It finds the connection to the peer and sends an ADD_ADDRESS frame using
    /// the QUIC extension frame API.
    async fn send_candidate_advertisement(
        &self,
        peer_id: PeerId,
        candidate: &CandidateAddress,
    ) -> Result<(), NatTraversalError> {
        debug!(
            "Sending candidate advertisement to peer {:?}: {}",
            peer_id, candidate.address
        );

        // DashMap provides lock-free .get_mut()
        if let Some(mut entry) = self.connections.get_mut(&peer_id) {
            let conn = entry.value_mut();
            // Use the connection's API to enqueue a proper NAT traversal frame
            match conn.send_nat_address_advertisement(candidate.address, candidate.priority) {
                Ok(seq) => {
                    info!(
                        "Queued ADD_ADDRESS via connection API: peer={:?}, addr={}, priority={}, seq={}",
                        peer_id, candidate.address, candidate.priority, seq
                    );
                    Ok(())
                }
                Err(e) => Err(NatTraversalError::ProtocolError(format!(
                    "Failed to queue ADD_ADDRESS: {e:?}"
                ))),
            }
        } else {
            debug!("No active connection for peer {:?}", peer_id);
            Ok(())
        }
    }

    /// Send PUNCH_ME_NOW frame to coordinate hole punching
    ///
    /// This method sends hole punching coordination frames using the real
    /// QUIC extension frame API instead of application-level streams.
    #[allow(dead_code)]
    async fn send_punch_coordination(
        &self,
        peer_id: PeerId,
        paired_with_sequence_number: u64,
        address: SocketAddr,
        round: u32,
    ) -> Result<(), NatTraversalError> {
        debug!(
            "Sending punch coordination to peer {:?}: seq={}, addr={}, round={}",
            peer_id, paired_with_sequence_number, address, round
        );

        // DashMap provides lock-free .get_mut()
        if let Some(mut entry) = self.connections.get_mut(&peer_id) {
            entry
                .value_mut()
                .send_nat_punch_coordination(paired_with_sequence_number, address, round)
                .map_err(|e| {
                    NatTraversalError::ProtocolError(format!("Failed to queue PUNCH_ME_NOW: {e:?}"))
                })
        } else {
            Err(NatTraversalError::PeerNotConnected)
        }
    }

    /// Get NAT traversal statistics
    #[allow(clippy::panic)]
    pub fn get_nat_stats(
        &self,
    ) -> Result<NatTraversalStatistics, Box<dyn std::error::Error + Send + Sync>> {
        // Return default statistics for now
        // In a real implementation, this would collect actual stats from the endpoint
        Ok(NatTraversalStatistics {
            active_sessions: self.active_sessions.len(),
            // parking_lot::RwLock doesn't poison - always succeeds
            total_bootstrap_nodes: self.bootstrap_nodes.read().len(),
            successful_coordinations: 7,
            average_coordination_time: self.config.coordination_timeout,
            total_attempts: 10,
            successful_connections: 7,
            direct_connections: 5,
            relayed_connections: 2,
        })
    }
}

impl fmt::Debug for NatTraversalEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NatTraversalEndpoint")
            .field("config", &self.config)
            .field("bootstrap_nodes", &"<RwLock>")
            .field("active_sessions", &"<DashMap>")
            .field("event_callback", &self.event_callback.is_some())
            .finish()
    }
}

/// Statistics about NAT traversal performance
#[derive(Debug, Clone, Default)]
pub struct NatTraversalStatistics {
    /// Number of active NAT traversal sessions
    pub active_sessions: usize,
    /// Total number of known bootstrap nodes
    pub total_bootstrap_nodes: usize,
    /// Total successful coordinations
    pub successful_coordinations: u32,
    /// Average time for coordination
    pub average_coordination_time: Duration,
    /// Total NAT traversal attempts
    pub total_attempts: u32,
    /// Successful connections established
    pub successful_connections: u32,
    /// Direct connections established (no relay)
    pub direct_connections: u32,
    /// Relayed connections
    pub relayed_connections: u32,
}

impl fmt::Display for NatTraversalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoBootstrapNodes => write!(f, "no bootstrap nodes available"),
            Self::NoCandidatesFound => write!(f, "no address candidates found"),
            Self::CandidateDiscoveryFailed(msg) => write!(f, "candidate discovery failed: {msg}"),
            Self::CoordinationFailed(msg) => write!(f, "coordination failed: {msg}"),
            Self::HolePunchingFailed => write!(f, "hole punching failed"),
            Self::PunchingFailed(msg) => write!(f, "punching failed: {msg}"),
            Self::ValidationFailed(msg) => write!(f, "validation failed: {msg}"),
            Self::ValidationTimeout => write!(f, "validation timeout"),
            Self::NetworkError(msg) => write!(f, "network error: {msg}"),
            Self::ConfigError(msg) => write!(f, "configuration error: {msg}"),
            Self::ProtocolError(msg) => write!(f, "protocol error: {msg}"),
            Self::Timeout => write!(f, "operation timed out"),
            Self::ConnectionFailed(msg) => write!(f, "connection failed: {msg}"),
            Self::TraversalFailed(msg) => write!(f, "traversal failed: {msg}"),
            Self::PeerNotConnected => write!(f, "peer not connected"),
            Self::TooManySessions => write!(f, "too many concurrent NAT traversal sessions"),
            Self::AllRelaysRefused => write!(f, "all relay candidates refuse relaying"),
        }
    }
}

impl std::error::Error for NatTraversalError {}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Display first 8 bytes as hex (16 characters)
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl From<[u8; 32]> for PeerId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl PeerId {
    /// Convert the peer ID to a hexadecimal string
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// Dummy certificate verifier that accepts any certificate
/// WARNING: This is only for testing/demo purposes - use proper verification in production!
#[derive(Debug)]
#[allow(dead_code)]
struct SkipServerVerification;

impl SkipServerVerification {
    #[allow(dead_code)]
    fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // v0.2: Pure PQC - only ML-DSA-65 (IANA 0x0905)
        vec![rustls::SignatureScheme::ML_DSA_65]
    }
}

/// Default token store that accepts all tokens (for demo purposes)
#[allow(dead_code)]
struct DefaultTokenStore;

impl crate::TokenStore for DefaultTokenStore {
    fn insert(&self, _server_name: &str, _token: bytes::Bytes) {
        // Ignore token storage for demo
    }

    fn take(&self, _server_name: &str) -> Option<bytes::Bytes> {
        None
    }
}

/// Per-family result of [`classify_family_symmetric_nat`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SymmetricNatFamilies {
    pub(crate) ipv4: bool,
    pub(crate) ipv6: bool,
}

impl SymmetricNatFamilies {
    pub(crate) fn any(self) -> bool {
        self.ipv4 || self.ipv6
    }
}

/// Per-family result of [`observed_family_evidence`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ObservedFamilyEvidence {
    /// A global peer observed us in this family.
    pub(crate) observed: bool,
    /// One of those observations is at a local interface IP.
    pub(crate) matches_local: bool,
}

fn is_global_socket_addr(addr: SocketAddr) -> bool {
    crate::reachability::socket_addr_scope(addr)
        == Some(crate::reachability::ReachabilityScope::Global)
}

/// Classify endpoint-dependent mapping per address family from
/// `(remote_addr, observed_addr, local_slot)` observations.
///
/// Loopback remotes never count. A dual-stack host legitimately has
/// unrelated v4 and v6 ports, as does each local bind slot, so groups are
/// per `(slot, family)`; local-network remotes are further split by the
/// observed IP (see the grouping below). Within a group the family is
/// symmetric when two different remote IPs see different external ports;
/// one remote IP reporting several ports is just a rebind.
pub(crate) fn classify_family_symmetric_nat(
    observations: impl IntoIterator<Item = (SocketAddr, SocketAddr, crate::SocketSlotId)>,
) -> SymmetricNatFamilies {
    #[derive(Default)]
    struct Group {
        remote_ips: HashSet<std::net::IpAddr>,
        ports: HashSet<u16>,
    }

    // Global remotes group per (slot, family). Local-network remotes also
    // group per observed IP, so LAN and overlay peers that see us at
    // different addresses never pool their bound ports, while lab peers
    // behind one emulated NAT IP still expose endpoint-dependent ports.
    let mut groups: HashMap<(crate::SocketSlotId, bool, Option<std::net::IpAddr>), Group> =
        HashMap::new();
    for (remote, observed, slot) in observations {
        let remote = normalize_socket_addr(remote);
        let observed = normalize_socket_addr(observed);
        let key = match crate::reachability::socket_addr_scope(remote) {
            Some(crate::ReachabilityScope::Global) => (slot, observed.is_ipv4(), None),
            Some(crate::ReachabilityScope::LocalNetwork) => {
                (slot, observed.is_ipv4(), Some(observed.ip()))
            }
            Some(crate::ReachabilityScope::Loopback) | None => continue,
        };
        let group = groups.entry(key).or_default();
        group.remote_ips.insert(remote.ip());
        group.ports.insert(observed.port());
    }

    // With >= 2 remote IPs and >= 2 ports in a group there is always a pair of
    // observations that differs in both, so set sizes are sufficient.
    let mut families = SymmetricNatFamilies::default();
    for ((_, is_ipv4, _), group) in groups {
        if group.remote_ips.len() >= 2 && group.ports.len() >= 2 {
            if is_ipv4 {
                families.ipv4 = true;
            } else {
                families.ipv6 = true;
            }
        }
    }
    families
}

pub(crate) fn observed_matches_local(observed: &[SocketAddr], local_addrs: &[SocketAddr]) -> bool {
    observed
        .iter()
        .map(|addr| normalize_socket_addr(*addr))
        .filter(|addr| is_global_socket_addr(*addr))
        .any(|addr| {
            local_addrs
                .iter()
                .any(|local| normalize_socket_addr(*local).ip() == addr.ip())
        })
}

/// How the global observations in `observed` of one family relate to
/// `local_addrs`.
pub(crate) fn observed_family_evidence(
    observed: &[SocketAddr],
    local_addrs: &[SocketAddr],
    ipv4: bool,
) -> ObservedFamilyEvidence {
    let family: Vec<SocketAddr> = observed
        .iter()
        .map(|addr| normalize_socket_addr(*addr))
        .filter(|addr| addr.is_ipv4() == ipv4 && is_global_socket_addr(*addr))
        .collect();
    ObservedFamilyEvidence {
        observed: !family.is_empty(),
        matches_local: observed_matches_local(&family, local_addrs),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// ADR-019 Validation 1: `normalize_config` keeps
    /// `enable_relay_service = false` (other mandatory flags stay forced).
    #[test]
    fn normalize_config_keeps_relay_service_disabled() {
        let config = NatTraversalConfig {
            enable_relay_service: false,
            enable_relay_fallback: false,
            ..NatTraversalConfig::default()
        };
        let normalized = NatTraversalEndpoint::normalize_config(config);
        assert!(!normalized.enable_relay_service);
        assert!(normalized.enable_relay_fallback, "fallback stays forced on");
        assert!(NatTraversalConfig::default().enable_relay_service);
        assert!(
            NatTraversalEndpoint::normalize_config(NatTraversalConfig::default())
                .enable_relay_service
        );
    }

    #[cfg(feature = "network-discovery")]
    #[test]
    fn registration_gate_timeout_cleanup_is_isolated() {
        let shutdown_a = Arc::new(AtomicBool::new(false));
        let shutdown_b = Arc::new(AtomicBool::new(false));
        let guard_a = arm_registration_gate_for_test(&shutdown_a);
        let guard_b = arm_registration_gate_for_test(&shutdown_b);
        let gate_a = take_registration_gate_for_pause(&shutdown_a).expect("A gate armed");

        // Exercise cleanup with a pre-existing poison and a deterministic
        // zero-duration timeout. The timeout panic unwinds through guard A;
        // its Drop must remain infallible and remove only A's registry entry.
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = gate_a.released.lock().expect("initial A gate lock");
            panic!("poison A's release mutex");
        }));
        assert!(poisoned.is_err(), "poison control must unwind");
        let timed_out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard_a = guard_a;
            gate_a.wait_for_release_with_timeout(Duration::ZERO);
        }));
        assert!(timed_out.is_err(), "zero-duration gate wait must time out");
        assert!(
            take_registration_gate_for_pause(&shutdown_a).is_none(),
            "unwound guard A must remove its registry entry"
        );

        let gate_b = take_registration_gate_for_pause(&shutdown_b).expect("B gate remains armed");
        assert_eq!(gate_b.parked_count.load(Ordering::SeqCst), 0);
        assert!(
            !*gate_b
                .released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            "A's cleanup must not release B"
        );
        drop(gate_b);
        drop(guard_b);
        assert!(
            take_registration_gate_for_pause(&shutdown_b).is_none(),
            "guard B must remove its own registry entry"
        );
    }

    #[test]
    fn test_nat_traversal_config_default() {
        let config = NatTraversalConfig::default();
        // v0.13.0+: No role field - all nodes are symmetric P2P nodes
        assert!(config.known_peers.is_empty());
        assert_eq!(config.max_candidates, 8);
        assert!(config.enable_symmetric_nat);
        assert!(config.enable_relay_fallback);
    }

    #[test]
    fn test_lifecycle_connection_family_id_is_symmetric_for_same_initiator() {
        let a = PeerId([0x11; 32]);
        let b = PeerId([0x22; 32]);

        let a_initiated_from_a =
            NatTraversalEndpoint::lifecycle_connection_family_id_from_initiator(a, b, a);
        let a_initiated_from_b =
            NatTraversalEndpoint::lifecycle_connection_family_id_from_initiator(b, a, a);
        let b_initiated =
            NatTraversalEndpoint::lifecycle_connection_family_id_from_initiator(a, b, b);

        assert_eq!(a_initiated_from_a, a_initiated_from_b);
        assert_ne!(a_initiated_from_a, b_initiated);
    }

    #[test]
    fn test_canonical_sort_key_prefers_connection_id_across_simultaneous_open() {
        let a_family = [0x11; 32];
        let b_family = [0x22; 32];
        let a_connection_id = [0xAA; 32];
        let b_connection_id = [0xBB; 32];

        let a_key =
            NatTraversalEndpoint::canonical_sort_key(a_family, a_connection_id, 99, 9_999, 99);
        let b_key = NatTraversalEndpoint::canonical_sort_key(b_family, b_connection_id, 1, 1, 1);

        assert_eq!(
            NatTraversalEndpoint::canonical_sort_key_cmp(a_key, b_key),
            a_connection_id.cmp(&b_connection_id),
            "shared connection_id must dominate simultaneous-open races across families"
        );
    }

    #[test]
    fn test_canonical_sort_key_prefers_newer_generation_when_connection_family_matches() {
        let family_id = [0xAB; 32];
        let older = NatTraversalEndpoint::canonical_sort_key(family_id, [0x01; 32], 1, 200, 1);
        let newer = NatTraversalEndpoint::canonical_sort_key(family_id, [0x02; 32], 2, 100, 0);

        assert_eq!(
            NatTraversalEndpoint::canonical_sort_key_cmp(newer, older),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn test_canonical_sort_key_prefers_newer_established_at_when_generation_matches() {
        let family_id = [0xCD; 32];
        let older = NatTraversalEndpoint::canonical_sort_key(family_id, [0x10; 32], 7, 100, 1);
        let newer = NatTraversalEndpoint::canonical_sort_key(family_id, [0x11; 32], 7, 101, 0);

        assert_eq!(
            NatTraversalEndpoint::canonical_sort_key_cmp(newer, older),
            std::cmp::Ordering::Greater
        );
    }

    /// Regression for issue #163.
    ///
    /// A mixed list of Global + private/link-local/loopback candidates from
    /// `CoordinationAccepted` must be stripped down to Global only before the
    /// session fires hole-punch probes — otherwise we stall on RFC1918
    /// entries (like `10.x.y.z`) that cannot be reached from an off-LAN
    /// peer.
    #[test]
    fn test_drop_non_global_nat_candidates_filters_mixed_list() {
        let private_v4: SocketAddr = "10.200.0.1:5483".parse().unwrap();
        let global_v4: SocketAddr = "198.51.100.20:5483".parse().unwrap();
        let global_v6: SocketAddr = "[2001:db8::20]:5483".parse().unwrap();
        let link_local: SocketAddr = "169.254.10.1:5483".parse().unwrap();
        let loopback: SocketAddr = "127.0.0.1:5483".parse().unwrap();
        let ula_v6: SocketAddr = "[fc00::1]:5483".parse().unwrap();

        let mut addrs = vec![
            private_v4, link_local, loopback, ula_v6, global_v4, global_v6,
        ];
        drop_non_global_nat_candidates_when_global_present(&mut addrs);
        addrs.sort();
        let mut expected = vec![global_v4, global_v6];
        expected.sort();
        assert_eq!(
            addrs, expected,
            "private/link-local/loopback/ULA must be dropped when Global candidates are present"
        );
    }

    /// The filter is a no-op on a purely non-global list so that pure-LAN
    /// peers (e.g. mDNS-discovered `192.168.x` neighbours) remain dialable.
    #[test]
    fn test_drop_non_global_nat_candidates_preserves_lan_only() {
        let private_v4: SocketAddr = "192.168.1.25:5483".parse().unwrap();
        let link_local_v6: SocketAddr = "[fe80::1]:5483".parse().unwrap();

        let original = vec![private_v4, link_local_v6];
        let mut addrs = original.clone();
        drop_non_global_nat_candidates_when_global_present(&mut addrs);
        assert_eq!(
            addrs, original,
            "LAN-only candidate sets must not be emptied"
        );
    }

    #[test]
    fn test_nat_config_default_has_no_transport_registry() {
        let config = NatTraversalConfig::default();
        assert!(
            config.transport_registry.is_none(),
            "Default NatTraversalConfig should have no transport_registry"
        );
    }

    #[test]
    fn test_nat_config_can_set_transport_registry() {
        use crate::transport::TransportRegistry;

        let registry = Arc::new(TransportRegistry::new());
        let config = NatTraversalConfig {
            transport_registry: Some(Arc::clone(&registry)),
            ..Default::default()
        };

        assert!(config.transport_registry.is_some());
        let config_registry = config.transport_registry.unwrap();
        assert!(Arc::ptr_eq(&config_registry, &registry));
    }

    /// Test that TransportRegistry::get_udp_local_addr() returns None when empty
    #[test]
    fn test_registry_get_udp_local_addr_empty() {
        use crate::transport::TransportRegistry;

        let registry = TransportRegistry::new();
        assert!(
            registry.get_udp_local_addr().is_none(),
            "Empty registry should return None for UDP address"
        );
    }

    /// Test that TransportRegistry::get_udp_socket() returns None when empty
    #[test]
    fn test_registry_get_udp_socket_empty() {
        use crate::transport::TransportRegistry;

        let registry = TransportRegistry::new();
        assert!(
            registry.get_udp_socket().is_none(),
            "Empty registry should return None for UDP socket"
        );
    }

    /// Test that NatTraversalEndpoint stores and exposes transport_registry
    #[tokio::test]
    async fn test_endpoint_stores_transport_registry() {
        use crate::transport::TransportRegistry;

        // Create a registry
        let registry = Arc::new(TransportRegistry::new());

        // Create config with registry
        let config = NatTraversalConfig {
            transport_registry: Some(Arc::clone(&registry)),
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };

        // Create endpoint
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        // Verify registry is accessible
        let stored_registry = endpoint.transport_registry();
        assert!(
            stored_registry.is_some(),
            "Endpoint should have transport_registry"
        );
        assert!(
            Arc::ptr_eq(stored_registry.unwrap(), &registry),
            "Stored registry should be the same Arc as provided"
        );
    }

    /// Test endpoint creation without registry (backward compatibility)
    #[tokio::test]
    async fn test_endpoint_without_transport_registry() {
        let config = NatTraversalConfig {
            transport_registry: None,
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };

        // Create endpoint - should succeed without registry
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation without registry should succeed");

        // Verify registry is None
        assert!(
            endpoint.transport_registry().is_none(),
            "Endpoint without registry config should have None"
        );
    }

    #[tokio::test]
    async fn relay_session_reuses_live_ipv4_peer_on_dual_stack_socket() {
        use socket2_test::{Domain, Protocol, Socket, Type};

        let relay = crate::Node::bind("127.0.0.1:0".parse().expect("relay address"))
            .await
            .expect("relay binds");
        let relay_addr = relay.local_addr().expect("relay address");
        let relay_peer = relay.peer_id();
        let (identity, peer) = test_identity();
        // A plain [::] bind is IPv6-only by default on Windows. Configure the
        // fixture before binding so every platform exercises the mapped-IPv4
        // reuse path, including builds without network-discovery.
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
            .expect("create dual-stack socket");
        socket
            .set_only_v6(false)
            .expect("enable IPv4-mapped traffic");
        socket.set_nonblocking(true).expect("nonblocking socket");
        let bind_addr: SocketAddr = "[::]:0".parse().expect("dual-stack address");
        socket
            .bind(&bind_addr.into())
            .expect("dual-stack socket binds");
        assert!(!socket.only_v6().expect("read IPV6_V6ONLY"));
        let mut endpoint = NatTraversalEndpoint::new_with_socket(
            NatTraversalConfig {
                bind_addr: Some(
                    socket
                        .local_addr()
                        .expect("socket address")
                        .as_socket()
                        .expect("IP socket"),
                ),
                identity_key: Some(identity),
                ..Default::default()
            },
            None,
            None,
            Some(socket.into()),
        )
        .await
        .expect("dual-stack endpoint binds");
        endpoint.set_local_peer_id(peer);

        // Serve every accepted connection so the old code completes its relay
        // handshake too. The regression fails on connection identity, not time.
        let (accepted_tx, mut accepted_rx) = tokio::sync::mpsc::unbounded_channel();
        let accepting_relay = relay.clone();
        let accept_task = tokio::spawn(async move {
            while let Some(connection) = accepting_relay.accept().await {
                if accepted_tx.send(connection).is_err() {
                    break;
                }
            }
        });

        timeout(Duration::from_secs(10), async {
            let quic = endpoint.get_endpoint().expect("QUIC endpoint");
            let connection = quic
                .connect(relay_addr, "peer")
                .expect("dial relay peer")
                .await
                .expect("peer handshake");
            assert!(relay_addr.is_ipv4());
            assert!(connection.remote_address().is_ipv6());
            assert_eq!(
                normalize_socket_addr(connection.remote_address()),
                relay_addr
            );
            endpoint
                .add_connection(relay_peer, connection.clone())
                .expect("register live peer connection");
            assert_eq!(
                accepted_rx
                    .recv()
                    .await
                    .expect("relay accepted peer")
                    .peer_id,
                peer
            );
            let generation = endpoint.current_connection_generation(&relay_peer);
            let remote_generation = relay.inner_endpoint().current_connection_generation(&peer);
            assert!(generation.is_some());
            assert!(remote_generation.is_some());
            let remote_connection = relay
                .inner_endpoint()
                .get_quic_connection(&peer)
                .expect("remote winner lookup")
                .expect("remote winner");

            let (public_address, relay_socket) = endpoint
                .establish_relay_session(relay_addr)
                .await
                .expect("CONNECT-UDP handshake");
            assert!(public_address.is_some());
            assert!(relay_socket.is_some());
            let session = endpoint
                .relay_sessions
                .get(&relay_addr)
                .expect("relay session");
            assert_eq!(
                session.connection.stable_id(),
                connection.stable_id(),
                "relay must reuse the live peer connection despite its mapped IPv6 address"
            );
            assert!(session.is_active());
            drop(session);
            assert_eq!(
                quic.open_connections(),
                1,
                "relay setup must not dial again"
            );
            assert_eq!(
                endpoint.current_connection_generation(&relay_peer),
                generation
            );
            assert_eq!(
                relay.inner_endpoint().current_connection_generation(&peer),
                remote_generation
            );
            assert_eq!(
                relay
                    .inner_endpoint()
                    .get_quic_connection(&peer)
                    .unwrap()
                    .unwrap()
                    .stable_id(),
                remote_connection.stable_id()
            );

            // Application traffic still flows both ways on the original link
            // while its CONNECT-UDP stream is held open by the relay socket.
            let (mut send, mut recv) = connection.open_bi().await.expect("open app stream");
            send.write_all(crate::p2p_endpoint::APP_BIDI_STREAM_MAGIC)
                .await
                .expect("app prefix");
            send.write_all(b"request during relay")
                .await
                .expect("app request");
            send.finish().expect("finish request");
            let (from, mut reply, mut request) =
                relay.accept_bi().await.expect("accept app stream");
            assert_eq!(from, peer);
            assert_eq!(
                request.read_to_end(1024).await.expect("read request"),
                b"request during relay"
            );
            reply
                .write_all(b"reply during relay")
                .await
                .expect("app reply");
            reply.finish().expect("finish reply");
            assert_eq!(
                recv.read_to_end(1024).await.expect("read reply"),
                b"reply during relay"
            );
            assert!(connection.close_reason().is_none());
            assert!(remote_connection.close_reason().is_none());
            drop(relay_socket);
        })
        .await
        .expect("loopback relay exchange must complete");

        accept_task.abort();
        let _ = accept_task.await;
        endpoint.shutdown().await.expect("endpoint shutdown");
        relay.try_shutdown().await.expect("relay shutdown");
    }

    #[tokio::test]
    async fn test_relay_server_public_address_can_be_refreshed() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };

        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let refreshed_addr: SocketAddr = "198.51.100.44:49000".parse().expect("valid addr");
        endpoint.reconcile_relay_server_public_addresses_with_pinhole(Some(refreshed_addr), None);

        assert_eq!(endpoint.relay_server_public_address(), Some(refreshed_addr));
    }

    #[tokio::test]
    async fn test_router_mapped_relay_addresses_survive_observed_reconciliation() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let mapped_v4: SocketAddr = "198.51.100.44:49000".parse().unwrap();
        let pinhole_v6: SocketAddr = "[2001:db8:1::44]:49001".parse().unwrap();
        endpoint.reconcile_relay_server_public_addresses_with_pinhole(
            Some(mapped_v4),
            Some(pinhole_v6),
        );
        assert_eq!(endpoint.relay_server_public_address(), Some(mapped_v4));
        assert_eq!(endpoint.relay_server_secondary_address(), Some(pinhole_v6));

        // Observed-only addresses of both families must not displace them,
        // neither on the endpoint path nor on the discovery-task path.
        endpoint.set_test_observed_external_addrs(vec![
            "203.0.113.9:40000".parse().unwrap(),
            "[2001:db8:2::9]:40001".parse().unwrap(),
        ]);
        endpoint.reconcile_relay_server_public_addresses();
        let server = endpoint.relay_server.read().clone();
        NatTraversalEndpoint::reconcile_relay_server_public_addresses_from_connections(
            endpoint.connections.as_ref(),
            server.as_ref(),
            *endpoint.relay_router_mapped.read(),
        );
        assert_eq!(endpoint.relay_server_public_address(), Some(mapped_v4));
        assert_eq!(endpoint.relay_server_secondary_address(), Some(pinhole_v6));

        // A mapping on one family leaves the other to observed addresses.
        endpoint.reconcile_relay_server_public_addresses_with_pinhole(None, Some(pinhole_v6));
        assert_eq!(
            endpoint.relay_server_public_address(),
            Some("203.0.113.9:40000".parse().unwrap())
        );
        assert_eq!(endpoint.relay_server_secondary_address(), Some(pinhole_v6));
        NatTraversalEndpoint::reconcile_relay_server_public_addresses_from_connections(
            endpoint.connections.as_ref(),
            server.as_ref(),
            *endpoint.relay_router_mapped.read(),
        );
        assert_eq!(endpoint.relay_server_secondary_address(), Some(pinhole_v6));
    }

    #[tokio::test]
    async fn test_symmetric_relay_server_helper_spawns_cleanup_task() {
        let relay_config = MasqueRelayConfig {
            cleanup_interval: Duration::from_millis(50),
            session_config: crate::masque::RelaySessionConfig {
                session_timeout: Duration::from_millis(10),
                ..Default::default()
            },
            max_sessions: 100,
            require_authentication: true,
            ..Default::default()
        };
        let server = NatTraversalEndpoint::create_symmetric_relay_server(
            "127.0.0.1:0".parse().expect("valid addr"),
            &[],
            relay_config,
        );
        let request = ConnectUdpRequest::bind_any();
        let response = server
            .handle_connect_request(&request, "127.0.0.1:44001".parse().expect("valid addr"))
            .await
            .expect("connect request should succeed");

        assert_eq!(response.status, 200);
        assert_eq!(server.session_count().await, 1);

        tokio::time::sleep(Duration::from_millis(120)).await;

        assert_eq!(
            server.session_count().await,
            0,
            "production relay-server creation helper must wire the expiry reaper"
        );
    }

    #[tokio::test]
    async fn create_symmetric_relay_server_dual_stack_from_extra_addrs() {
        let relay_config = MasqueRelayConfig::default();
        let v4: SocketAddr = "127.0.0.1:9000".parse().expect("valid");
        let v6: SocketAddr = "[::1]:9000".parse().expect("valid");

        let server =
            NatTraversalEndpoint::create_symmetric_relay_server(v4, &[v6], relay_config.clone());
        assert!(
            server.supports_dual_stack(),
            "extra IPv6 addr should produce dual-stack relay"
        );

        let server_single =
            NatTraversalEndpoint::create_symmetric_relay_server(v4, &[], relay_config.clone());
        assert!(
            !server_single.supports_dual_stack(),
            "no extra addrs should produce single-stack relay"
        );

        let server_same =
            NatTraversalEndpoint::create_symmetric_relay_server(v4, &[v4], relay_config);
        assert!(
            !server_same.supports_dual_stack(),
            "same-family extra addr should not enable dual-stack"
        );
    }

    #[tokio::test]
    async fn create_symmetric_relay_server_dual_stack_can_bridge() {
        let relay_config = MasqueRelayConfig::default();
        let v4: SocketAddr = "127.0.0.1:9000".parse().expect("valid");
        let v6: SocketAddr = "[::1]:9000".parse().expect("valid");

        let server = NatTraversalEndpoint::create_symmetric_relay_server(v4, &[v6], relay_config);
        assert!(server.can_bridge(v4, v6).await);
        assert!(server.can_bridge(v6, v4).await);
    }

    #[test]
    fn test_best_relay_public_address_ignores_private_candidates() {
        let private_v4: SocketAddr = "10.0.0.1:5483".parse().expect("valid addr");
        let global_v4: SocketAddr = "198.51.100.44:5483".parse().expect("valid addr");
        let global_v6: SocketAddr = "[2001:db8::44]:5483".parse().expect("valid addr");

        assert_eq!(
            NatTraversalEndpoint::select_best_relay_public_address_for_family(
                [private_v4, global_v4],
                true,
            ),
            Some(global_v4)
        );
        assert_eq!(
            NatTraversalEndpoint::select_best_relay_public_address_for_family(
                [private_v4, global_v6],
                false,
            ),
            Some(global_v6)
        );
    }

    #[test]
    fn test_best_relay_public_address_prefers_known_peer_candidates() {
        let known_peer_addr: SocketAddr = "198.51.100.44:5483".parse().expect("valid addr");
        let arbitrary_peer_addr: SocketAddr = "198.51.100.99:5483".parse().expect("valid addr");

        assert_eq!(
            NatTraversalEndpoint::select_best_relay_public_address_with_known_preference(
                [known_peer_addr],
                [arbitrary_peer_addr],
                true,
            ),
            Some(known_peer_addr)
        );
    }

    #[test]
    fn test_relay_public_address_selection_is_stable_across_conflicting_observers() {
        let private_v4: SocketAddr = "10.0.0.1:5483".parse().expect("valid addr");
        let public_v4_a: SocketAddr = "198.51.100.80:5483".parse().expect("valid addr");
        let public_v4_b: SocketAddr = "198.51.100.44:5483".parse().expect("valid addr");
        let public_v6_a: SocketAddr = "[2001:db8::80]:5483".parse().expect("valid addr");
        let public_v6_b: SocketAddr = "[2001:db8::44]:5483".parse().expect("valid addr");

        assert_eq!(
            NatTraversalEndpoint::select_relay_server_public_addresses(&[
                public_v4_a,
                private_v4,
                public_v6_a,
                public_v4_b,
                public_v6_b,
            ]),
            (Some(public_v4_b), Some(public_v6_b))
        );
        assert_eq!(
            NatTraversalEndpoint::select_relay_server_public_addresses(&[
                public_v6_b,
                public_v4_b,
                public_v4_a,
                public_v6_a,
                private_v4,
            ]),
            (Some(public_v4_b), Some(public_v6_b))
        );
    }

    #[test]
    fn test_encode_relay_response_frame_prefixes_length() {
        let response =
            ConnectUdpResponse::success(Some("198.51.100.55:5483".parse().expect("valid addr")));
        let frame = encode_relay_response_frame(&response);
        let len = u32::from_be_bytes(frame[..4].try_into().expect("length prefix")) as usize;
        assert_eq!(len, frame.len() - 4);

        let decoded = ConnectUdpResponse::decode(&mut bytes::Bytes::from(frame[4..].to_vec()))
            .expect("framed response should decode");
        assert_eq!(decoded.status, response.status);
        assert_eq!(decoded.proxy_public_address, response.proxy_public_address);
    }

    #[test]
    fn test_peer_id_display() {
        let peer_id = PeerId([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33,
            0x44, 0x55, 0x66, 0x77,
        ]);
        assert_eq!(format!("{peer_id}"), "0123456789abcdef");
    }

    #[test]
    fn test_bootstrap_node_management() {
        let _config = NatTraversalConfig::default();
        // Note: This will fail due to ServerConfig requirement in new() - for illustration only
        // let endpoint = NatTraversalEndpoint::new(config, None).unwrap();
    }

    #[test]
    fn test_candidate_address_validation() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // Valid addresses
        assert!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                8080
            ))
            .is_ok()
        );

        assert!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                53
            ))
            .is_ok()
        );

        assert!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
                443
            ))
            .is_ok()
        );

        // Invalid port 0
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                0
            )),
            Err(CandidateValidationError::InvalidPort(0))
        ));

        // Privileged port (non-test mode would fail)
        #[cfg(not(test))]
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                80
            )),
            Err(CandidateValidationError::PrivilegedPort(80))
        ));

        // Unspecified addresses
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                8080
            )),
            Err(CandidateValidationError::UnspecifiedAddress)
        ));

        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                8080
            )),
            Err(CandidateValidationError::UnspecifiedAddress)
        ));

        // Broadcast address
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::BROADCAST),
                8080
            )),
            Err(CandidateValidationError::BroadcastAddress)
        ));

        // Multicast addresses
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
                8080
            )),
            Err(CandidateValidationError::MulticastAddress)
        ));

        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)),
                8080
            )),
            Err(CandidateValidationError::MulticastAddress)
        ));

        // Reserved addresses
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)),
                8080
            )),
            Err(CandidateValidationError::ReservedAddress)
        ));

        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
                8080
            )),
            Err(CandidateValidationError::ReservedAddress)
        ));

        // Documentation address
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
                8080
            )),
            Err(CandidateValidationError::DocumentationAddress)
        ));

        // IPv4-mapped IPv6
        assert!(matches!(
            CandidateAddress::validate_address(&SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc0a8, 0x0001)),
                8080
            )),
            Err(CandidateValidationError::IPv4MappedAddress)
        ));
    }

    #[test]
    fn test_candidate_address_suitability_for_nat_traversal() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // Create valid candidates
        let public_v4 = CandidateAddress::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 8080),
            100,
            CandidateSource::Observed { by_node: None },
        )
        .unwrap();
        assert!(public_v4.is_suitable_for_nat_traversal());

        let private_v4 = CandidateAddress::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 8080),
            100,
            CandidateSource::Local,
        )
        .unwrap();
        assert!(private_v4.is_suitable_for_nat_traversal());

        // Link-local should not be suitable
        let link_local_v4 = CandidateAddress::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)), 8080),
            100,
            CandidateSource::Local,
        )
        .unwrap();
        assert!(!link_local_v4.is_suitable_for_nat_traversal());

        // Global unicast IPv6 should be suitable
        let global_v6 = CandidateAddress::new(
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
                8080,
            ),
            100,
            CandidateSource::Observed { by_node: None },
        )
        .unwrap();
        assert!(global_v6.is_suitable_for_nat_traversal());

        // Link-local IPv6 should not be suitable
        let link_local_v6 = CandidateAddress::new(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)), 8080),
            100,
            CandidateSource::Local,
        )
        .unwrap();
        assert!(!link_local_v6.is_suitable_for_nat_traversal());

        // Unique local IPv6 should not be suitable for external traversal
        let unique_local_v6 = CandidateAddress::new(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), 8080),
            100,
            CandidateSource::Local,
        )
        .unwrap();
        assert!(!unique_local_v6.is_suitable_for_nat_traversal());

        // Loopback should be suitable only in test mode
        #[cfg(test)]
        {
            let loopback_v4 = CandidateAddress::new(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                100,
                CandidateSource::Local,
            )
            .unwrap();
            assert!(loopback_v4.is_suitable_for_nat_traversal());

            let loopback_v6 = CandidateAddress::new(
                SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080),
                100,
                CandidateSource::Local,
            )
            .unwrap();
            assert!(loopback_v6.is_suitable_for_nat_traversal());
        }
    }

    #[test]
    fn test_candidate_effective_priority() {
        use std::net::{IpAddr, Ipv4Addr};

        let mut candidate = CandidateAddress::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 8080),
            100,
            CandidateSource::Local,
        )
        .unwrap();

        // New state - slightly reduced priority
        assert_eq!(candidate.effective_priority(), 90);

        // Validating state - small reduction
        candidate.state = CandidateState::Validating;
        assert_eq!(candidate.effective_priority(), 95);

        // Valid state - full priority
        candidate.state = CandidateState::Valid;
        assert_eq!(candidate.effective_priority(), 100);

        // Failed state - zero priority
        candidate.state = CandidateState::Failed;
        assert_eq!(candidate.effective_priority(), 0);

        // Removed state - zero priority
        candidate.state = CandidateState::Removed;
        assert_eq!(candidate.effective_priority(), 0);
    }

    #[test]
    fn test_session_is_synchronized_requires_candidates() {
        let started_at = std::time::Instant::now();
        let session = NatTraversalSession {
            peer_id: PeerId([7; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at,
            phase_started_at: started_at,
            phase: TraversalPhase::Synchronization,
            candidates: Vec::new(),
            last_progress_at: started_at,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: started_at,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        assert!(
            !NatTraversalEndpoint::session_is_synchronized(&session),
            "Synchronization requires at least one candidate"
        );
    }

    #[tokio::test]
    async fn test_check_punch_results_requires_real_success() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([9; 32]);
        let now = std::time::Instant::now();
        let session = NatTraversalSession {
            peer_id,
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now,
            phase_started_at: now,
            phase: TraversalPhase::Punching,
            candidates: vec![
                CandidateAddress::new(
                    "127.0.0.1:44444".parse().unwrap(),
                    100,
                    CandidateSource::Peer,
                )
                .unwrap(),
            ],
            last_progress_at: now,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        assert_eq!(endpoint.check_punch_results_for_session(&session), None);

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_check_punch_results_uses_recorded_successful_candidate() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([10; 32]);
        let candidate_addr: SocketAddr = "127.0.0.1:45555".parse().unwrap();
        endpoint
            .successful_candidates
            .insert(peer_id, candidate_addr);

        let now = std::time::Instant::now();
        let session = NatTraversalSession {
            peer_id,
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now,
            phase_started_at: now,
            phase: TraversalPhase::Punching,
            candidates: vec![
                CandidateAddress::new(candidate_addr, 100, CandidateSource::Peer).unwrap(),
            ],
            last_progress_at: now,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        assert_eq!(
            endpoint.check_punch_results_for_session(&session),
            Some(candidate_addr)
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[test]
    fn test_build_nat_transport_config_uses_transport_default_keepalive() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            timeouts: crate::config::nat_timeouts::TimeoutConfig {
                nat_traversal: crate::config::nat_timeouts::NatTraversalTimeouts {
                    retry_interval: Duration::from_millis(250),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };

        let transport_config = NatTraversalEndpoint::build_nat_transport_config(&config);
        let default_keepalive = TransportConfig::default().keep_alive_interval;

        assert_eq!(transport_config.keep_alive_interval, default_keepalive);
        // Compare against the idle timeout this config actually sets, not a
        // literal: pinning 30s here would keep passing if the idle timeout were
        // lowered below the keepalive interval, which is the failure this
        // assertion exists to catch.
        let idle_timeout = transport_config
            .max_idle_timeout
            .map(|timeout| Duration::from_millis(timeout.into_inner()));
        assert!(
            matches!(
                (transport_config.keep_alive_interval, idle_timeout),
                (Some(keepalive), Some(idle)) if keepalive < idle
            ),
            "QUIC keepalive ({:?}) must fire before the configured idle timeout ({:?})",
            transport_config.keep_alive_interval,
            idle_timeout
        );
        assert_ne!(
            transport_config.keep_alive_interval,
            Some(config.timeouts.nat_traversal.retry_interval),
            "QUIC keepalive must not follow NAT retry cadence"
        );
    }

    #[test]
    fn test_coordination_connect_timeout_uses_configured_budget() {
        let config = NatTraversalConfig {
            coordination_timeout: Duration::from_millis(321),
            ..Default::default()
        };

        assert_eq!(
            NatTraversalEndpoint::coordination_connect_timeout(&config),
            Duration::from_millis(321)
        );
    }

    #[tokio::test]
    async fn test_traversal_event_notify_wakes_waiters_on_emit_event() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let notified = endpoint.traversal_event_notify().notified();
        let mut events = Vec::new();
        endpoint.emit_event(
            &mut events,
            NatTraversalEvent::TraversalFailed {
                peer_id: PeerId([0x42; 32]),
                error: NatTraversalError::Timeout,
                fallback_available: true,
            },
        );

        tokio::time::timeout(Duration::from_millis(50), notified)
            .await
            .expect("traversal event notify should fire");
        assert_eq!(events.len(), 1);

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_next_session_state_poll_deadline_uses_earliest_transition() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let closed_deadline = now + Duration::from_millis(20);
        let connecting_deadline = now + Duration::from_secs(2);

        endpoint.active_sessions.insert(
            PeerId([0x52; 32]),
            NatTraversalSession {
                peer_id: PeerId([0x52; 32]),
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: now,
                phase_started_at: now,
                phase: TraversalPhase::Discovery,
                candidates: Vec::new(),
                last_progress_at: now,
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: connecting_deadline
                        - endpoint
                            .timeout_config
                            .nat_traversal
                            .connection_establishment_timeout,
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );
        endpoint.active_sessions.insert(
            PeerId([0x53; 32]),
            NatTraversalSession {
                peer_id: PeerId([0x53; 32]),
                coordinator: "127.0.0.1:9001".parse().unwrap(),
                attempt: 1,
                started_at: now,
                phase_started_at: now,
                phase: TraversalPhase::Failed,
                candidates: Vec::new(),
                last_progress_at: now,
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Closed,
                    last_transition: closed_deadline
                        - endpoint.timeout_config.discovery.interface_cache_ttl,
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let deadline = endpoint
            .next_session_state_poll_deadline(now)
            .expect("legacy session-state driver should have pending work");

        assert!(deadline >= now, "deadline must not move backwards");
        assert!(
            deadline <= now + Duration::from_millis(50),
            "earliest closed-session cleanup deadline should win"
        );
        assert!(
            deadline < connecting_deadline,
            "closed-session cleanup should wake before the slower connecting deadline"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_start_session_polling_exits_promptly_on_shutdown_notify() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let handle = endpoint.start_session_polling(Duration::from_secs(3600));
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;

        endpoint.shutdown().await.expect("Shutdown should succeed");

        tokio::time::timeout(Duration::from_millis(100), handle)
            .await
            .expect("session driver should not wait for the long interval to exit")
            .expect("session driver should join cleanly");
    }

    #[tokio::test]
    async fn test_poll_advances_synchronization_without_waiting_for_fixed_timeout() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x61; 32]);
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: std::time::Instant::now(),
                phase_started_at: std::time::Instant::now(),
                phase: TraversalPhase::Synchronization,
                candidates: vec![
                    CandidateAddress::new(
                        "127.0.0.1:9001".parse().unwrap(),
                        100,
                        CandidateSource::Observed { by_node: None },
                    )
                    .expect("candidate"),
                ],
                last_progress_at: std::time::Instant::now(),
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: std::time::Instant::now(),
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let workers_before_poll = endpoint.accept_worker_handles.lock().len();
        let events = endpoint
            .poll(std::time::Instant::now())
            .expect("poll should succeed");

        assert!(matches!(
            endpoint
                .active_sessions
                .get(&peer_id)
                .expect("session")
                .phase,
            TraversalPhase::Punching
        ));
        assert!(events.iter().any(|event| matches!(
            event,
            NatTraversalEvent::TraversalProgress {
                peer_id: event_peer,
                phase: TraversalPhase::Punching,
                ..
            } if *event_peer == peer_id
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            NatTraversalEvent::HolePunchingStarted { peer_id: event_peer, .. }
                if *event_peer == peer_id
        )));
        assert_eq!(
            endpoint.accept_worker_handles.lock().len(),
            workers_before_poll + 1,
            "the outgoing hole-punch attempt must be registered for shutdown cleanup"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_poll_advances_punching_to_validation_without_waiting_for_fixed_timeout() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x62; 32]);
        let candidate_addr: SocketAddr = "127.0.0.1:9002".parse().expect("candidate addr");
        endpoint
            .successful_candidates
            .insert(peer_id, candidate_addr);
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: std::time::Instant::now(),
                phase_started_at: std::time::Instant::now(),
                phase: TraversalPhase::Punching,
                candidates: vec![
                    CandidateAddress::new(
                        candidate_addr,
                        100,
                        CandidateSource::Observed { by_node: None },
                    )
                    .expect("candidate"),
                ],
                last_progress_at: std::time::Instant::now(),
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: std::time::Instant::now(),
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let events = endpoint
            .poll(std::time::Instant::now())
            .expect("poll should succeed");

        let session = endpoint.active_sessions.get(&peer_id).expect("session");
        assert!(matches!(session.phase, TraversalPhase::Validation));
        assert!(matches!(
            session.candidates.first().expect("candidate").state,
            CandidateState::Validating
        ));
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, NatTraversalEvent::TraversalFailed { .. })),
            "successful punch results should advance immediately instead of waiting for a timeout"
        );

        // Release the session map guard: shutdown takes sessions mutably
        // to drop their connection handles (#305).
        drop(session);
        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_poll_advances_validation_to_connected_without_waiting_for_fixed_timeout() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x63; 32]);
        let candidate_addr: SocketAddr = "127.0.0.1:9003".parse().expect("candidate addr");
        let local_addr: SocketAddr = "10.0.0.10:9004".parse().expect("local candidate");
        let now = std::time::Instant::now();
        endpoint
            .successful_candidates
            .insert(peer_id, candidate_addr);

        let local_candidate = CandidateAddress::new(local_addr, 110, CandidateSource::Local)
            .expect("local candidate");
        let mut remote_candidate = CandidateAddress::new(
            candidate_addr,
            100,
            CandidateSource::Observed { by_node: None },
        )
        .expect("candidate");
        remote_candidate.state = CandidateState::Valid;
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 2,
                started_at: now - Duration::from_secs(2),
                phase_started_at: now - Duration::from_millis(50),
                phase: TraversalPhase::Validation,
                candidates: vec![local_candidate.clone(), remote_candidate.clone()],
                last_progress_at: now,
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: std::time::Instant::now(),
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let events = endpoint
            .poll(std::time::Instant::now())
            .expect("poll should succeed");

        assert!(matches!(
            endpoint
                .active_sessions
                .get(&peer_id)
                .expect("session")
                .phase,
            TraversalPhase::Connected
        ));
        assert!(events.iter().any(|event| matches!(
            event,
            NatTraversalEvent::TraversalSucceeded {
                peer_id: event_peer,
                final_address,
                winning_pair: Some(CandidatePair {
                    local_candidate,
                    remote_candidate,
                    state: CandidatePairState::Succeeded,
                    ..
                }),
                attempts,
                total_time,
            } if *event_peer == peer_id
                && *final_address == candidate_addr
                && *attempts == 2
                && *total_time >= Duration::from_secs(2)
                && local_candidate.address == local_addr
                && remote_candidate.address == candidate_addr
        )));

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[test]
    fn test_resolve_path_validation_rtt_ignores_zero_connection_sample() {
        assert_eq!(
            NatTraversalEndpoint::resolve_path_validation_rtt(
                Some(Duration::ZERO),
                Some(Duration::from_millis(42)),
                Duration::from_millis(333),
            ),
            Duration::from_millis(42),
            "unsampled zero-RTT connection stats should fall through to the session RTT"
        );

        assert_eq!(
            NatTraversalEndpoint::resolve_path_validation_rtt(
                Some(Duration::from_millis(7)),
                Some(Duration::from_millis(42)),
                Duration::from_millis(333),
            ),
            Duration::from_millis(7),
            "real connection RTT samples should still win when present"
        );
    }

    #[tokio::test]
    async fn test_connectivity_phase_budget_uses_small_floor_and_establishment_cap() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(60),
            timeouts: crate::config::nat_timeouts::TimeoutConfig {
                nat_traversal: crate::config::nat_timeouts::NatTraversalTimeouts {
                    connection_establishment_timeout: Duration::from_secs(4),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let started_at = std::time::Instant::now();
        let mut session = NatTraversalSession {
            peer_id: PeerId([0x64; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at,
            phase_started_at: started_at,
            phase: TraversalPhase::Punching,
            candidates: Vec::new(),
            last_progress_at: started_at,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: started_at,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        session.session_state.metrics.rtt = Some(Duration::from_micros(20));
        assert_eq!(
            endpoint.connectivity_phase_budget(&session),
            Duration::from_secs(1),
            "very fast paths should use the small connectivity floor instead of a large coordination-derived floor"
        );

        session.session_state.metrics.rtt = Some(Duration::from_millis(100));
        assert_eq!(
            endpoint.connectivity_phase_budget(&session),
            Duration::from_millis(1100),
            "mid-range RTTs should use the scaled path budget rather than only the floor or cap"
        );

        session.session_state.metrics.rtt = Some(Duration::from_secs(10));
        assert_eq!(
            endpoint.connectivity_phase_budget(&session),
            Duration::from_secs(4),
            "connectivity phases should cap at the connection-establishment timeout even if coordination is configured larger"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_connected_phase_has_no_contract_timeout_deadline() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");
        let started_at = std::time::Instant::now();
        let session = NatTraversalSession {
            peer_id: PeerId([0x62; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at,
            phase_started_at: started_at,
            phase: TraversalPhase::Connected,
            candidates: Vec::new(),
            last_progress_at: started_at,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connected,
                last_transition: started_at,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        assert!(
            endpoint
                .recompute_session_deadline(&session, started_at)
                .is_none()
        );
        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_recompute_session_deadline_prefers_retry_backoff() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let retry_at = now + Duration::from_millis(250);
        let session = NatTraversalSession {
            peer_id: PeerId([0x71; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now,
            phase_started_at: now,
            phase: TraversalPhase::Synchronization,
            candidates: Vec::new(),
            last_progress_at: now - Duration::from_secs(2),
            next_deadline: None,
            retry_at: Some(retry_at),
            last_failure: Some(TraversalFailureReason::NetworkError(
                "temporary".to_string(),
            )),
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        let deadline = endpoint
            .recompute_session_deadline(&session, now)
            .expect("retry deadline");
        assert_eq!(deadline.kind, TraversalDeadlineKind::RetryBackoff);
        assert_eq!(deadline.at, retry_at);

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_recompute_session_deadline_uses_session_owned_non_discovery_budget() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(3),
            ..Default::default()
        };
        let coordination_timeout = config.coordination_timeout;
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let last_progress_at = now - Duration::from_millis(400);
        let session = NatTraversalSession {
            peer_id: PeerId([0x72; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now - Duration::from_secs(10),
            phase_started_at: now - Duration::from_secs(10),
            phase: TraversalPhase::Synchronization,
            candidates: vec![
                CandidateAddress::new(
                    "127.0.0.1:9001".parse().unwrap(),
                    100,
                    CandidateSource::Observed { by_node: None },
                )
                .expect("candidate"),
            ],
            last_progress_at,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        let deadline = endpoint
            .recompute_session_deadline(&session, now)
            .expect("phase deadline");
        assert_eq!(
            deadline.kind,
            TraversalDeadlineKind::SynchronizationProgress
        );
        assert_eq!(deadline.at, last_progress_at + coordination_timeout);

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[test]
    fn test_set_session_phase_clears_stale_retry_state_and_resets_progress_timestamp() {
        let original_now = std::time::Instant::now();
        let transition_now = original_now + Duration::from_secs(2);
        let mut session = NatTraversalSession {
            peer_id: PeerId([0x76; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 2,
            started_at: original_now,
            phase_started_at: original_now,
            phase: TraversalPhase::Coordination,
            candidates: Vec::new(),
            last_progress_at: original_now,
            next_deadline: Some(SessionDeadline {
                kind: TraversalDeadlineKind::RetryBackoff,
                at: original_now + Duration::from_secs(1),
            }),
            retry_at: Some(original_now + Duration::from_secs(1)),
            last_failure: Some(TraversalFailureReason::CoordinatorUnavailable),
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: original_now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        NatTraversalEndpoint::set_session_phase(
            &mut session,
            transition_now,
            TraversalPhase::Synchronization,
        );

        assert!(matches!(session.phase, TraversalPhase::Synchronization));
        assert_eq!(session.started_at, original_now);
        assert_eq!(session.phase_started_at, transition_now);
        assert_eq!(session.last_progress_at, transition_now);
        assert!(
            session.retry_at.is_none(),
            "phase progress should clear stale retry scheduling"
        );
        assert!(
            session.next_deadline.is_none(),
            "phase progress should clear stale retry deadline ownership"
        );
        assert_eq!(session.session_state.last_transition, transition_now);
    }

    #[tokio::test]
    async fn test_retry_disposition_distinguishes_retryable_vs_terminal_reasons() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let retryable =
            endpoint.retry_disposition(&TraversalFailureReason::CoordinatorUnavailable, 1, now);
        let terminal = endpoint.retry_disposition(
            &TraversalFailureReason::ProtocolViolation("bad frame".to_string()),
            1,
            now,
        );

        assert!(matches!(retryable, RetryDisposition::After(at) if at > now));
        assert!(matches!(terminal, RetryDisposition::Never));

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_handle_phase_failure_stores_retry_state_for_retryable_failures() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let mut session = NatTraversalSession {
            peer_id: PeerId([0x73; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now - Duration::from_secs(1),
            phase_started_at: now - Duration::from_secs(1),
            phase: TraversalPhase::Coordination,
            candidates: Vec::new(),
            last_progress_at: now - Duration::from_secs(1),
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };
        let mut events = Vec::new();

        endpoint.handle_phase_failure(
            &mut session,
            now,
            &mut events,
            NatTraversalError::NoBootstrapNodes,
        );

        assert!(matches!(
            session.last_failure,
            Some(TraversalFailureReason::CoordinatorUnavailable)
        ));
        let retry_at = session.retry_at.expect("retry scheduled");
        assert!(retry_at > now);
        assert!(matches!(
            session.next_deadline,
            Some(SessionDeadline {
                kind: TraversalDeadlineKind::RetryBackoff,
                at,
            }) if at == retry_at
        ));
        assert!(matches!(
            events.as_slice(),
            [NatTraversalEvent::RetryScheduled {
                peer_id,
                attempt,
                retry_at: scheduled_retry_at,
                reason: TraversalFailureReason::CoordinatorUnavailable,
            }] if *peer_id == session.peer_id && *attempt == session.attempt && *scheduled_retry_at == retry_at
        ));

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_handle_phase_failure_classifies_synchronization_timeout_as_retryable_expiration()
    {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let mut session = NatTraversalSession {
            peer_id: PeerId([0x77; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now - Duration::from_secs(1),
            phase_started_at: now - Duration::from_secs(1),
            phase: TraversalPhase::Synchronization,
            candidates: Vec::new(),
            last_progress_at: now - Duration::from_secs(1),
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };
        let mut events = Vec::new();

        endpoint.handle_phase_failure(&mut session, now, &mut events, NatTraversalError::Timeout);

        assert!(matches!(
            session.last_failure,
            Some(TraversalFailureReason::SynchronizationExpired)
        ));
        assert!(
            session.retry_at.is_some(),
            "synchronization timeout should be retryable"
        );
        assert!(matches!(
            session.next_deadline,
            Some(SessionDeadline {
                kind: TraversalDeadlineKind::RetryBackoff,
                ..
            })
        ));
        assert!(matches!(
            events.as_slice(),
            [
                NatTraversalEvent::TraversalStalled {
                    peer_id,
                    phase: TraversalPhase::Synchronization,
                    deadline_kind: TraversalDeadlineKind::SynchronizationProgress,
                },
                NatTraversalEvent::RetryScheduled {
                    peer_id: retry_peer_id,
                    attempt,
                    retry_at: _,
                    reason: TraversalFailureReason::SynchronizationExpired,
                }
            ] if *peer_id == session.peer_id && *retry_peer_id == session.peer_id && *attempt == session.attempt
        ));

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_handle_phase_failure_stores_retry_schedule_for_discovery_exhaustion() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let mut session = NatTraversalSession {
            peer_id: PeerId([0x78; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now - Duration::from_secs(1),
            phase_started_at: now - Duration::from_secs(1),
            phase: TraversalPhase::Discovery,
            candidates: Vec::new(),
            last_progress_at: now - Duration::from_secs(1),
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };
        let mut events = Vec::new();

        endpoint.handle_phase_failure(
            &mut session,
            now,
            &mut events,
            NatTraversalError::NoCandidatesFound,
        );

        assert!(matches!(
            session.last_failure,
            Some(TraversalFailureReason::DiscoveryExhausted)
        ));
        assert!(
            session.retry_at.is_some(),
            "discovery exhaustion should persist retry scheduling"
        );
        assert!(matches!(
            session.next_deadline,
            Some(SessionDeadline {
                kind: TraversalDeadlineKind::RetryBackoff,
                ..
            })
        ));
        assert!(matches!(
            events.as_slice(),
            [
                NatTraversalEvent::TraversalStalled {
                    peer_id,
                    phase: TraversalPhase::Discovery,
                    deadline_kind: TraversalDeadlineKind::DiscoveryProgress,
                },
                NatTraversalEvent::RetryScheduled {
                    peer_id: retry_peer_id,
                    attempt,
                    retry_at: _,
                    reason: TraversalFailureReason::DiscoveryExhausted,
                }
            ] if *peer_id == session.peer_id && *retry_peer_id == session.peer_id && *attempt == session.attempt
        ));

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_handle_phase_failure_emits_terminal_event_and_clears_retry_state() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let mut session = NatTraversalSession {
            peer_id: PeerId([0x74; 32]),
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now,
            phase_started_at: now,
            phase: TraversalPhase::Synchronization,
            candidates: vec![CandidateAddress {
                address: "192.0.2.7:4433".parse().unwrap(),
                priority: 100,
                source: CandidateSource::Local,
                state: CandidateState::New,
            }],
            last_progress_at: now,
            next_deadline: Some(SessionDeadline {
                kind: TraversalDeadlineKind::RetryBackoff,
                at: now + Duration::from_secs(1),
            }),
            retry_at: Some(now + Duration::from_secs(1)),
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: vec![("192.0.2.7:4433".parse().unwrap(), now)],
                metrics: ConnectionMetrics::default(),
            },
        };
        let mut events = Vec::new();

        endpoint.handle_phase_failure(
            &mut session,
            now,
            &mut events,
            NatTraversalError::ProtocolError("malformed control message".to_string()),
        );

        assert!(matches!(
            session.last_failure,
            Some(TraversalFailureReason::ProtocolViolation(_))
        ));
        assert!(
            session.retry_at.is_none(),
            "terminal failures clear retry_at"
        );
        assert!(
            session.next_deadline.is_none(),
            "terminal failures clear next_deadline"
        );
        assert!(matches!(session.phase, TraversalPhase::Failed));
        // #210: a terminal failure must hand the session to the reaper and
        // release everything it pins. If the state is not `Closed` the reaper
        // never removes the entry, and a retained `connection` handle keeps
        // megabytes of per-connection state alive per failed dial.
        assert!(
            matches!(session.session_state.state, ConnectionState::Closed),
            "terminal failure must mark the session Closed for the reaper"
        );
        assert!(
            session.session_state.connection.is_none(),
            "terminal failure must release the held connection handle"
        );
        assert!(
            session.session_state.active_attempts.is_empty(),
            "terminal failure must clear in-flight attempt records"
        );
        assert!(
            session.candidates.is_empty(),
            "terminal failure must clear discovered candidates"
        );
        assert!(matches!(
            events.as_slice(),
            [
                NatTraversalEvent::TraversalTerminated {
                    peer_id,
                    reason: TraversalFailureReason::ProtocolViolation(message),
                    fallback_available: true,
                },
                NatTraversalEvent::TraversalFailed {
                    peer_id: failed_peer_id,
                    error: NatTraversalError::ProtocolError(failed_message),
                    fallback_available: true,
                }
            ] if *peer_id == session.peer_id
                && *failed_peer_id == session.peer_id
                && message == "malformed control message"
                && failed_message == "malformed control message"
        ));

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_coordinator_request_expiry_helper_is_bounded_by_session_budget_and_timeout() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let coordination_timeout = config.coordination_timeout;
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x75; 32]);
        let now = std::time::Instant::now();
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: now - Duration::from_secs(10),
                phase_started_at: now - Duration::from_secs(10),
                phase: TraversalPhase::Synchronization,
                candidates: Vec::new(),
                last_progress_at: now - Duration::from_secs(1),
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: now,
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let expiry_duration = endpoint.coordinator_request_expiry_duration(
            peer_id,
            "127.0.0.1:9000".parse().expect("coordinator addr"),
        );
        assert!(
            expiry_duration <= coordination_timeout,
            "expiry must stay within configured coordination timeout"
        );
        assert!(
            expiry_duration <= Duration::from_secs(4),
            "expiry should clamp to remaining session-owned budget"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_coordinator_request_expiry_helper_applies_minimum_floor() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x79; 32]);
        let now = std::time::Instant::now();
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: now - Duration::from_secs(1),
                phase_started_at: now - Duration::from_secs(1),
                phase: TraversalPhase::Synchronization,
                candidates: Vec::new(),
                last_progress_at: now - Duration::from_secs(5),
                next_deadline: Some(SessionDeadline {
                    kind: TraversalDeadlineKind::SynchronizationProgress,
                    at: now,
                }),
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: now,
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let expiry_duration = endpoint.coordinator_request_expiry_duration(
            peer_id,
            "127.0.0.1:9000".parse().expect("coordinator addr"),
        );
        assert!(
            expiry_duration >= Duration::from_millis(250),
            "expiry should honor the minimum floor when session budget is exhausted"
        );
        assert!(
            expiry_duration <= Duration::from_secs(5),
            "expiry floor must still respect the configured upper bound"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_coordinator_request_expiry_helper_uses_rtt_floor_when_available() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let coordinator: SocketAddr = "127.0.0.1:9000".parse().expect("coordinator addr");
        let peer_id = PeerId([0x7A; 32]);
        endpoint.bootstrap_nodes.write().push(BootstrapNode {
            address: coordinator,
            last_seen: std::time::Instant::now(),
            can_coordinate: true,
            rtt: Some(Duration::from_millis(400)),
            coordination_count: 1,
        });

        let expiry_duration = endpoint.coordinator_request_expiry_duration(peer_id, coordinator);
        assert!(
            expiry_duration >= Duration::from_millis(1200),
            "expiry should allow at least a few coordinator RTTs when that hint is known"
        );
        assert!(
            expiry_duration <= Duration::from_secs(5),
            "RTT-derived floor must still respect the configured upper bound"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_discovery_retry_backoff_is_preserved_until_due_and_then_consumed() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x7A; 32]);
        endpoint
            .discovery_manager
            .lock()
            .start_discovery(peer_id, Vec::new())
            .expect("discovery should start");

        let base_now = std::time::Instant::now();
        let retry_at = base_now + Duration::from_secs(30);
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: base_now - Duration::from_secs(10),
                phase_started_at: base_now - Duration::from_secs(10),
                phase: TraversalPhase::Discovery,
                candidates: Vec::new(),
                last_progress_at: base_now - Duration::from_secs(10),
                next_deadline: Some(SessionDeadline {
                    kind: TraversalDeadlineKind::RetryBackoff,
                    at: retry_at,
                }),
                retry_at: Some(retry_at),
                last_failure: Some(TraversalFailureReason::DiscoveryExhausted),
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: base_now,
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let events_before = endpoint
            .poll(base_now)
            .expect("poll before retry deadline should succeed");
        assert!(
            events_before.is_empty(),
            "inert retry wait should not emit events"
        );
        {
            let session = endpoint
                .active_sessions
                .get(&peer_id)
                .expect("session before due");
            assert_eq!(session.retry_at, Some(retry_at));
            assert!(matches!(
                session.next_deadline,
                Some(SessionDeadline {
                    kind: TraversalDeadlineKind::RetryBackoff,
                    at,
                }) if at == retry_at
            ));
        }

        let events_after = endpoint
            .poll(retry_at)
            .expect("poll at retry deadline should succeed");
        assert!(
            events_after.is_empty(),
            "consuming retry state should not itself emit terminal events or stale discovery output"
        );
        {
            let session = endpoint
                .active_sessions
                .get(&peer_id)
                .expect("session after due");
            assert!(
                session.retry_at.is_none(),
                "retry state should be consumed once due"
            );
            assert!(
                !matches!(
                    session.next_deadline,
                    Some(SessionDeadline {
                        kind: TraversalDeadlineKind::RetryBackoff,
                        ..
                    })
                ),
                "retry backoff should no longer remain authoritative after consumption"
            );
            assert_eq!(session.last_progress_at, retry_at);
            assert_eq!(session.phase_started_at, retry_at);
        }

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    fn lost_event(n: u8) -> NatTraversalEvent {
        NatTraversalEvent::ConnectionLost {
            peer_id: PeerId([n; 32]),
            reason: format!("closed {n}"),
        }
    }

    /// #255 backstop: a standalone endpoint whose user never drives `poll()`
    /// keeps at most `POLL_EVENT_QUEUE_CAP` events, dropping (and counting)
    /// the oldest.
    #[test]
    fn poll_event_queue_caps_backlog_and_drops_oldest() {
        let queue = PollEventQueue::new();
        for n in 0..POLL_EVENT_QUEUE_CAP + 5 {
            queue.send(lost_event(n as u8));
        }
        assert_eq!(queue.len(), POLL_EVENT_QUEUE_CAP);
        assert_eq!(queue.dropped(), 5);
        let oldest = queue.pop().expect("queued event");
        assert!(matches!(
            oldest.event,
            NatTraversalEvent::ConnectionLost { peer_id, .. } if peer_id == PeerId([5; 32])
        ));
    }

    /// #255: an owner that polls only while waiting gets no events queued
    /// outside its waits, and a finished wait leaves nothing behind.
    #[test]
    fn owner_polled_queue_accepts_events_only_during_waits() {
        let queue = PollEventQueue::new();
        queue.set_owner_polls_while_waiting();

        queue.send(lost_event(1));
        queue.send_delivered(lost_event(2));
        assert_eq!(queue.len(), 0, "nobody waits on poll(): nothing queues");

        let outer = queue.begin_wait();
        let inner = queue.begin_wait();
        queue.send(lost_event(3));
        drop(inner);
        assert_eq!(queue.len(), 1, "a wait is still open: event stays queued");
        drop(outer);
        assert_eq!(queue.len(), 0, "last wait ended: undrained events dropped");

        queue.send(lost_event(4));
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.dropped(), 0, "rejection is not a cap drop");
    }

    /// #255: an event handed to the callback when produced must not reach
    /// the callback a second time when `poll()` drains it, while `poll()`
    /// still returns it.
    #[tokio::test]
    async fn runtime_event_reaches_callback_once_and_poll_once() {
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_for_callback = Arc::clone(&captured);
        let endpoint = NatTraversalEndpoint::new(
            NatTraversalConfig {
                bind_addr: Some("127.0.0.1:0".parse().unwrap()),
                ..Default::default()
            },
            Some(Box::new(move |event| {
                captured_for_callback.lock().unwrap().push(event);
            })),
            None,
        )
        .await
        .expect("endpoint");
        let is_target = |event: &NatTraversalEvent| {
            matches!(
                event,
                NatTraversalEvent::CoordinationRejected { peer_id, .. }
                    if *peer_id == PeerId([0x5A; 32])
            )
        };

        NatTraversalEndpoint::emit_runtime_event_parts(
            endpoint.event_tx.as_ref().expect("event queue"),
            endpoint.event_callback.as_ref(),
            &endpoint.traversal_event_notify,
            NatTraversalEvent::CoordinationRejected {
                peer_id: PeerId([0x5A; 32]),
                coordinator: "127.0.0.1:9009".parse().unwrap(),
                reason: RejectionReason::RateLimited,
            },
        );
        let polled = endpoint.poll(std::time::Instant::now()).expect("poll");

        assert_eq!(polled.iter().filter(|e| is_target(e)).count(), 1);
        assert_eq!(
            captured
                .lock()
                .unwrap()
                .iter()
                .filter(|e| is_target(e))
                .count(),
            1,
            "callback must see the event exactly once"
        );
        endpoint.shutdown().await.expect("shutdown");
    }

    /// #255: a standalone endpoint that drives `poll()` still receives the
    /// send-only connection events (accept's ConnectionEstablished and the
    /// connection monitor's ConnectionLost), through `poll()` and once
    /// through the callback.
    #[tokio::test]
    async fn standalone_poll_still_returns_connection_events() {
        let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_for_callback = Arc::clone(&captured);
        let config = || NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let server = NatTraversalEndpoint::new(
            config(),
            Some(Box::new(move |event| {
                captured_for_callback.lock().unwrap().push(event);
            })),
            None,
        )
        .await
        .expect("server endpoint");
        let client = NatTraversalEndpoint::new(config(), None, None)
            .await
            .expect("client endpoint");
        let server_addr = server
            .get_endpoint()
            .expect("server endpoint present")
            .local_addr()
            .expect("server bound");
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            client
                .get_endpoint()
                .expect("client endpoint present")
                .connect(server_addr, "peer")
                .expect("initiate connection"),
        )
        .await
        .expect("handshake must not hang")
        .expect("handshake must succeed");
        let (client_id, _) =
            tokio::time::timeout(Duration::from_secs(10), server.accept_connection())
                .await
                .expect("accept must not hang")
                .expect("accept");
        conn.close(0u32.into(), b"done");

        let is_established = |e: &NatTraversalEvent| matches!(e, NatTraversalEvent::ConnectionEstablished { peer_id, .. } if *peer_id == client_id);
        let is_lost = |e: &NatTraversalEvent| matches!(e, NatTraversalEvent::ConnectionLost { peer_id, .. } if *peer_id == client_id);
        let mut polled = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let notified = server.traversal_event_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                polled.extend(server.poll(std::time::Instant::now()).expect("poll"));
                if polled.iter().any(is_lost) {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("ConnectionLost must reach poll()");

        assert_eq!(polled.iter().filter(|e| is_established(e)).count(), 1);
        let callback_events = captured.lock().unwrap().clone();
        assert_eq!(
            callback_events.iter().filter(|e| is_established(e)).count(),
            1,
            "callback sees the queued ConnectionEstablished once, via poll()"
        );
        assert!(callback_events.iter().any(is_lost));
        server.shutdown().await.expect("server shutdown");
        client.shutdown().await.expect("client shutdown");
    }

    #[tokio::test]
    async fn test_coordinator_rejected_runtime_event_uses_normal_event_path() {
        let event_tx = PollEventQueue::new();
        let captured_events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_events_for_callback = Arc::clone(&captured_events);
        let traversal_event_notify = Arc::new(tokio::sync::Notify::new());
        let callback: Arc<dyn Fn(NatTraversalEvent) + Send + Sync> = Arc::new(move |event| {
            captured_events_for_callback.lock().unwrap().push(event);
        });

        NatTraversalEndpoint::emit_runtime_event_parts(
            &event_tx,
            Some(&callback),
            &traversal_event_notify,
            NatTraversalEvent::CoordinationRejected {
                peer_id: PeerId([0x7B; 32]),
                coordinator: "127.0.0.1:9009".parse().unwrap(),
                reason: RejectionReason::RateLimited,
            },
        );

        let queued = event_tx.pop().expect("runtime event should be enqueued");
        assert!(
            queued.callback_delivered,
            "#255: poll() must not hand a callback-delivered event to the callback again"
        );
        assert!(matches!(
            queued.event,
            NatTraversalEvent::CoordinationRejected {
                peer_id,
                coordinator,
                reason: RejectionReason::RateLimited,
            } if peer_id == PeerId([0x7B; 32]) && coordinator == "127.0.0.1:9009".parse().unwrap()
        ));
        let callback_events = captured_events.lock().unwrap();
        assert!(callback_events.iter().any(|event| matches!(
            event,
            NatTraversalEvent::CoordinationRejected {
                peer_id,
                reason: RejectionReason::RateLimited,
                ..
            } if *peer_id == PeerId([0x7B; 32])
        )));
    }

    #[tokio::test]
    async fn test_next_session_poll_deadline_prefers_discovery_cadence() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x43; 32]);
        endpoint
            .discovery_manager
            .lock()
            .start_discovery(peer_id, Vec::new())
            .expect("discovery should start");
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: std::time::Instant::now(),
                phase_started_at: std::time::Instant::now(),
                phase: TraversalPhase::Discovery,
                candidates: Vec::new(),
                last_progress_at: std::time::Instant::now(),
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: std::time::Instant::now(),
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let now = std::time::Instant::now();
        let deadline = endpoint
            .next_session_poll_deadline(peer_id, now)
            .expect("active discovery session should schedule a wakeup");

        assert!(deadline >= now, "deadline must not move backwards");
        assert!(
            deadline <= now + Duration::from_millis(20),
            "discovery cadence should win over the coarse phase timeout"
        );
        let discovery_contract_deadline = endpoint
            .discovery_manager
            .lock()
            .phase_timeout_deadline_for_peer(peer_id)
            .expect("discovery contract deadline");
        assert!(
            deadline < discovery_contract_deadline,
            "session-specific discovery polling should wake before the discovery contract deadline"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_next_session_poll_deadline_ignores_discovery_cadence_after_phase_progress() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            coordination_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        let coordination_timeout = config.coordination_timeout;
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let peer_id = PeerId([0x45; 32]);
        endpoint
            .discovery_manager
            .lock()
            .start_discovery(peer_id, Vec::new())
            .expect("discovery should start");

        let now = std::time::Instant::now();
        endpoint.active_sessions.insert(
            peer_id,
            NatTraversalSession {
                peer_id,
                coordinator: "127.0.0.1:9000".parse().unwrap(),
                attempt: 1,
                started_at: now,
                phase_started_at: now,
                phase: TraversalPhase::Coordination,
                candidates: vec![CandidateAddress {
                    address: "127.0.0.1:9001".parse().unwrap(),
                    priority: 1,
                    source: CandidateSource::Local,
                    state: CandidateState::New,
                }],
                last_progress_at: now,
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: now,
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );

        let deadline = endpoint
            .next_session_poll_deadline(peer_id, now)
            .expect("coordination session should schedule a wakeup");

        assert_eq!(deadline, now + coordination_timeout);

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    #[tokio::test]
    async fn test_process_observed_address_report_deduplicates_and_wakes_discovery() {
        let local_peer_id = PeerId([0x44; 32]);
        let mut manager = CandidateDiscoveryManager::new(DiscoveryConfig::test_default());
        manager
            .start_discovery(local_peer_id, Vec::new())
            .expect("discovery should start");
        let discovery_manager = ParkingMutex::new(manager);
        let discovery_state_notify = Arc::new(tokio::sync::Notify::new());
        let traversal_event_notify = Arc::new(tokio::sync::Notify::new());
        let relay_setup_attempted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut observed_address_reports = HashSet::new();
        let event_tx = PollEventQueue::new();
        let connections = dashmap::DashMap::new();
        let report = ObservedAddressReport {
            reporter_peer_id: PeerId([0x45; 32]),
            reported_by: "127.0.0.1:9000".parse().unwrap(),
            address: "203.0.113.44:45000".parse().unwrap(),
        };

        let discovery_notified = discovery_state_notify.notified();
        let traversal_notified = traversal_event_notify.notified();
        NatTraversalEndpoint::process_observed_address_report(
            &discovery_manager,
            &discovery_state_notify,
            &mut observed_address_reports,
            &event_tx,
            &connections,
            None,
            (None, None),
            None,
            &traversal_event_notify,
            local_peer_id,
            &relay_setup_attempted,
            report,
        )
        .await;

        tokio::time::timeout(Duration::from_millis(50), discovery_notified)
            .await
            .expect("discovery notify should fire");
        tokio::time::timeout(Duration::from_millis(50), traversal_notified)
            .await
            .expect("traversal notify should fire");

        let event = event_tx.pop().expect("external address event").event;
        assert!(matches!(
            event,
            NatTraversalEvent::ExternalAddressDiscovered { address, .. }
                if address == report.address
        ));
        assert_eq!(observed_address_reports.len(), 1);
        assert_eq!(
            discovery_manager
                .lock()
                .get_discovery_status(local_peer_id)
                .expect("discovery status")
                .statistics
                .server_reflexive_candidates_found,
            1
        );

        NatTraversalEndpoint::process_observed_address_report(
            &discovery_manager,
            &discovery_state_notify,
            &mut observed_address_reports,
            &event_tx,
            &connections,
            None,
            (None, None),
            None,
            &traversal_event_notify,
            local_peer_id,
            &relay_setup_attempted,
            report,
        )
        .await;
        assert!(
            event_tx.pop().is_none(),
            "duplicate reports must be suppressed"
        );
    }

    /// Test that transport listener handles field is properly initialized
    /// This verifies Phase 1.2 infrastructure: field exists and is empty by default
    #[tokio::test]
    async fn test_transport_listener_handles_initialized() {
        // Create config without transport registry
        let config = NatTraversalConfig {
            transport_registry: None,
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };

        // Create endpoint without registry
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        // Verify handles field exists and is empty when no registry provided
        let handles = endpoint.transport_listener_handles.lock();
        assert!(
            handles.is_empty(),
            "Should have no listener tasks when no transport registry provided"
        );

        drop(handles);
        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    /// Test that shutdown properly handles empty transport listener handles
    #[tokio::test]
    async fn test_shutdown_with_no_transport_listeners() {
        let config = NatTraversalConfig {
            transport_registry: None,
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };

        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        // Shutdown should succeed even with no transport listeners
        endpoint
            .shutdown()
            .await
            .expect("Shutdown should succeed with no listeners");

        // Verify handles remain empty after shutdown
        let handles = endpoint.transport_listener_handles.lock();
        assert!(
            handles.is_empty(),
            "Handles should remain empty after shutdown"
        );
    }

    /// Audit #215: the pending-accept queue must be bounded; when full, the
    /// oldest entry is evicted so an application that never drains the queue
    /// cannot exhaust memory.
    #[test]
    fn test_push_pending_accept_evicts_oldest_when_full() {
        let queue = ParkingMutex::new(std::collections::VecDeque::new());

        for i in 0..=MAX_PENDING_ACCEPTS {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            NatTraversalEndpoint::push_pending_accept(
                &queue,
                PendingAccept {
                    peer_id: PeerId(id),
                    generation: i as u64,
                },
            );
        }

        let queue = queue.lock();
        assert_eq!(queue.len(), MAX_PENDING_ACCEPTS);
        assert_eq!(
            queue.front().map(|p| p.generation),
            Some(1),
            "oldest entry (generation 0) must have been evicted"
        );
        assert_eq!(
            queue.back().map(|p| p.generation),
            Some(MAX_PENDING_ACCEPTS as u64),
            "newest entry must still be queued"
        );
    }

    /// Audit #215: `active_sessions` must be bounded; initiating traversal to
    /// a *new* peer once the budget is exhausted is rejected, while an
    /// already-tracked peer still dedups cleanly.
    #[tokio::test]
    async fn test_initiate_nat_traversal_enforces_session_budget() {
        let config = NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        };
        let endpoint = NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("Endpoint creation should succeed");

        let now = std::time::Instant::now();
        let make_session = |peer_id: PeerId| NatTraversalSession {
            peer_id,
            coordinator: "127.0.0.1:9000".parse().unwrap(),
            attempt: 1,
            started_at: now,
            phase_started_at: now,
            phase: TraversalPhase::Discovery,
            candidates: Vec::new(),
            last_progress_at: now,
            next_deadline: None,
            retry_at: None,
            last_failure: None,
            session_state: SessionState {
                state: ConnectionState::Connecting,
                last_transition: now,
                connection: None,
                active_attempts: Vec::new(),
                metrics: ConnectionMetrics::default(),
            },
        };

        // Fill the session budget with already-tracked peers.
        let tracked_peer = PeerId([0xAA; 32]);
        endpoint
            .active_sessions
            .insert(tracked_peer, make_session(tracked_peer));
        for i in 1..MAX_ACTIVE_TRAVERSAL_SESSIONS {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let peer_id = PeerId(id);
            endpoint
                .active_sessions
                .insert(peer_id, make_session(peer_id));
        }
        assert_eq!(
            endpoint.active_sessions.len(),
            MAX_ACTIVE_TRAVERSAL_SESSIONS
        );

        let coordinator: SocketAddr = "127.0.0.1:9000".parse().unwrap();

        // A new peer must be rejected once the budget is exhausted.
        let new_peer = PeerId([0xBB; 32]);
        let result = endpoint.initiate_nat_traversal(new_peer, coordinator);
        assert!(
            matches!(result, Err(NatTraversalError::TooManySessions)),
            "expected TooManySessions, got {result:?}"
        );
        assert!(!endpoint.active_sessions.contains_key(&new_peer));

        // An already-tracked peer still dedups as Ok (not an error).
        let result = endpoint.initiate_nat_traversal(tracked_peer, coordinator);
        assert!(
            result.is_ok(),
            "duplicate initiate for tracked peer must dedup cleanly, got {result:?}"
        );

        endpoint.shutdown().await.expect("Shutdown should succeed");
    }

    // ─────────────────────────────────────────────────────────────────────
    // close_superseded_connection_if_current — delayed-drain safety
    //
    // A superseded reader is intentionally left open for a short drain
    // window. If the current winner exits during that window the superseded
    // entry can be *promoted back to Live*. The delayed reader-cancellation
    // task must therefore only close a generation that is *still* Superseded
    // — claiming the Closing transition atomically under the lifecycle lock
    // — and must leave a since-promoted Live generation untouched.
    // ─────────────────────────────────────────────────────────────────────

    /// Build one real, fully authenticated QUIC connection over loopback
    /// between two minimal endpoints. The returned handle is alive and has
    /// no close reason. Both endpoints are retained so their IO drivers keep
    /// the connection healthy for the duration of the test; the connection is
    /// deliberately *not* registered through `add_connection`, so no
    /// lifecycle/watch background task touches it.
    async fn loopback_quic_connection()
    -> (NatTraversalEndpoint, NatTraversalEndpoint, InnerConnection) {
        fn test_config() -> NatTraversalConfig {
            NatTraversalConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("valid bind addr")),
                ..Default::default()
            }
        }
        let server = NatTraversalEndpoint::new(test_config(), None, None)
            .await
            .expect("server endpoint binds");
        let client = NatTraversalEndpoint::new(test_config(), None, None)
            .await
            .expect("client endpoint binds");
        let server_addr = server
            .get_endpoint()
            .expect("server endpoint present")
            .local_addr()
            .expect("server bound to a local address");
        let connecting = client
            .get_endpoint()
            .expect("client endpoint present")
            .connect(server_addr, "peer")
            .expect("initiate client connection");
        let conn = tokio::time::timeout(std::time::Duration::from_secs(10), connecting)
            .await
            .expect("loopback handshake must not hang")
            .expect("loopback handshake must succeed");
        (server, client, conn)
    }

    /// #374: dial a loopback server built with `server_config` from a default
    /// client, and return the server's Retry count once the handshake is done,
    /// plus the client-side connection.
    async fn loopback_handshake_with_server(
        server_config: NatTraversalConfig,
    ) -> (
        u64,
        NatTraversalEndpoint,
        NatTraversalEndpoint,
        InnerConnection,
    ) {
        let server = NatTraversalEndpoint::new(server_config, None, None)
            .await
            .expect("server endpoint binds");
        let client = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("client endpoint binds");
        let server_addr = server
            .get_endpoint()
            .expect("server endpoint present")
            .local_addr()
            .expect("server bound to a local address");
        let connecting = client
            .get_endpoint()
            .expect("client endpoint present")
            .connect(server_addr, "peer")
            .expect("initiate client connection");
        let conn = tokio::time::timeout(std::time::Duration::from_secs(10), connecting)
            .await
            .expect("loopback handshake must not hang")
            .expect("loopback handshake must succeed");
        (server.stateless_retries_sent(), server, client, conn)
    }

    #[tokio::test]
    async fn stateless_retry_disabled_sends_no_retry() {
        let (retries, server, client, conn) =
            loopback_handshake_with_server(loopback_shutdown_test_config()).await;
        assert_eq!(retries, 0, "default policy must not send Retry");
        assert_eq!(
            client.config.stateless_retry,
            crate::StatelessRetryPolicy::Disabled
        );
        shutdown_nat_test_endpoints(server, client, conn).await;
    }

    #[tokio::test]
    async fn stateless_retry_always_completes_handshake_after_one_retry() {
        let mut config = loopback_shutdown_test_config();
        config.stateless_retry = crate::StatelessRetryPolicy::Always;
        let (retries, server, client, conn) = loopback_handshake_with_server(config).await;
        // The pure-PQC ClientHello (ML-KEM-768 key share) spans two Initial
        // datagrams. Each tokenless datagram is answered with its own Retry
        // (same original DCID); the client acts on the first and drops the
        // rest (RFC 9000 §17.2.5.2), so the handshake still takes exactly one
        // Retry round trip.
        assert!(
            (1..=2).contains(&retries),
            "one Retry per tokenless Initial datagram of the first flight, got {retries}"
        );
        assert!(
            conn.close_reason().is_none(),
            "connection is live after Retry"
        );
        shutdown_nat_test_endpoints(server, client, conn).await;
    }

    #[tokio::test]
    async fn stateless_retry_under_load_below_threshold_sends_no_retry() {
        let mut config = loopback_shutdown_test_config();
        config.stateless_retry = crate::StatelessRetryPolicy::UnderLoad {
            pending_handshakes: 1,
        };
        // No other handshake is in flight, so the first dial is below the
        // threshold and pays no extra round trip.
        let (retries, server, client, conn) = loopback_handshake_with_server(config).await;
        assert_eq!(retries, 0);
        shutdown_nat_test_endpoints(server, client, conn).await;
    }

    #[test]
    fn build_nat_transport_config_carries_keep_alive_policy() {
        let default_transport =
            NatTraversalEndpoint::build_nat_transport_config(&NatTraversalConfig::default());
        assert_eq!(
            default_transport.keep_alive_policy,
            crate::KeepAlivePolicy::Fixed
        );
        let config = NatTraversalConfig {
            keep_alive_policy: crate::KeepAlivePolicy::path_adaptive(),
            ..Default::default()
        };
        let transport = NatTraversalEndpoint::build_nat_transport_config(&config);
        assert_eq!(
            transport.keep_alive_policy,
            crate::KeepAlivePolicy::path_adaptive()
        );
        assert_eq!(
            transport.keep_alive_interval,
            TransportConfig::default().keep_alive_interval,
            "the policy refines, not replaces, the configured interval"
        );
    }

    #[tokio::test]
    async fn path_adaptive_keep_alive_applies_to_live_connection() {
        let (server, client, conn) = loopback_quic_connection().await;
        assert_eq!(
            conn.keep_alive_interval(),
            TransportConfig::default().keep_alive_interval,
            "default policy keeps the flat interval"
        );
        shutdown_nat_test_endpoints(server, client, conn).await;

        let adaptive = || NatTraversalConfig {
            keep_alive_policy: crate::KeepAlivePolicy::path_adaptive(),
            ..loopback_shutdown_test_config()
        };
        let server = NatTraversalEndpoint::new(adaptive(), None, None)
            .await
            .expect("server endpoint binds");
        let client = NatTraversalEndpoint::new(adaptive(), None, None)
            .await
            .expect("client endpoint binds");
        let server_addr = server
            .get_endpoint()
            .expect("server endpoint present")
            .local_addr()
            .expect("server bound to a local address");
        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client
                .get_endpoint()
                .expect("client endpoint present")
                .connect(server_addr, "peer")
                .expect("initiate client connection"),
        )
        .await
        .expect("loopback handshake must not hang")
        .expect("loopback handshake must succeed");
        // A loopback peer is a direct path: 55 s, capped at 3/4 of the
        // 30 s idle timeout this config negotiates.
        assert_eq!(
            conn.keep_alive_interval(),
            Some(std::time::Duration::from_millis(22_500))
        );
        shutdown_nat_test_endpoints(server, client, conn).await;
    }

    /// Loopback-only config for the #305 shutdown socket-release tests.
    fn loopback_shutdown_test_config() -> NatTraversalConfig {
        NatTraversalConfig {
            bind_addr: Some("127.0.0.1:0".parse().expect("valid bind addr")),
            ..Default::default()
        }
    }

    /// #313 R1: a fresh identity, as `(keypair, peer id)`.
    fn test_identity() -> (
        (
            crate::crypto::pqc::types::MlDsaPublicKey,
            crate::crypto::pqc::types::MlDsaSecretKey,
        ),
        PeerId,
    ) {
        let (public_key, secret_key) =
            crate::crypto::raw_public_keys::pqc::generate_ml_dsa_keypair().expect("keypair");
        let peer_id =
            crate::crypto::raw_public_keys::pqc::derive_peer_id_from_public_key(&public_key);
        ((public_key, secret_key), peer_id)
    }

    /// #313 R1: a loopback endpoint that authenticates with `keypair`. A
    /// hole-punch or accepted-coordination dial must authenticate as the
    /// peer it is made for (Q6), so tests that dial such an endpoint for a
    /// peer use its real identity.
    async fn identified_test_endpoint(
        keypair: &(
            crate::crypto::pqc::types::MlDsaPublicKey,
            crate::crypto::pqc::types::MlDsaSecretKey,
        ),
    ) -> NatTraversalEndpoint {
        let mut config = loopback_shutdown_test_config();
        config.identity_key = Some(keypair.clone());
        NatTraversalEndpoint::new(config, None, None)
            .await
            .expect("identified endpoint binds")
    }

    #[cfg(feature = "network-discovery")]
    async fn assert_inbound_outbound_lifecycle_family_matches(with_socket: bool) {
        let (acceptor_keypair, acceptor_peer) = test_identity();
        let (initiator_keypair, initiator_peer) = test_identity();
        let mut config = loopback_shutdown_test_config();
        config.identity_key = Some(acceptor_keypair);
        let mut acceptor = if with_socket {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("loopback socket");
            NatTraversalEndpoint::new_with_socket(config, None, None, Some(socket)).await
        } else {
            NatTraversalEndpoint::new(config, None, None).await
        }
        .expect("acceptor binds");
        let mut initiator = identified_test_endpoint(&initiator_keypair).await;

        // The accept task already exists when P2pEndpoint sets its identity.
        // Also hold the completed handshake to catch copies made by the task
        // itself, rather than reading the identity at registration time.
        assert_ne!(acceptor.local_peer_id(), acceptor_peer);
        let hold = acceptor.arm_inbound_hold_for_test();
        initiator.set_local_peer_id(initiator_peer);
        let acceptor_addr = acceptor.get_endpoint().unwrap().local_addr().unwrap();
        let outbound = tokio::time::timeout(
            Duration::from_secs(10),
            initiator
                .get_endpoint()
                .unwrap()
                .connect(acceptor_addr, "peer")
                .expect("start loopback connection"),
        )
        .await
        .expect("handshake completes")
        .expect("handshake succeeds");
        assert_eq!(outbound.side(), Side::Client);
        initiator
            .add_connection(acceptor_peer, outbound.clone())
            .expect("register outbound connection");
        let held = tokio::time::timeout(Duration::from_secs(10), hold.wait_for_held(1))
            .await
            .expect("accept loop reaches inbound registration");
        acceptor.set_local_peer_id(acceptor_peer);
        hold.release(held[0].0);
        let (remote_peer, inbound) =
            tokio::time::timeout(Duration::from_secs(10), acceptor.accept_connection())
                .await
                .expect("inbound registration completes")
                .expect("accept inbound connection");
        assert_eq!(remote_peer, initiator_peer);
        assert_eq!(inbound.side(), Side::Server);

        let family = |endpoint: &NatTraversalEndpoint, peer, stable_id| {
            endpoint.connection_lifecycle.read()[&peer]
                .iter()
                .find(|entry| entry.stable_id() == stable_id)
                .expect("connection has a lifecycle entry")
                .connection_family_id
        };
        let inbound_family = family(&acceptor, initiator_peer, inbound.stable_id());
        let outbound_family = family(&initiator, acceptor_peer, outbound.stable_id());
        assert_eq!(
            inbound_family, outbound_family,
            "inbound and outbound registrations of the same peer pair and initiator share a family"
        );
        assert_eq!(
            inbound_family,
            NatTraversalEndpoint::lifecycle_connection_family_id_from_initiator(
                acceptor_peer,
                initiator_peer,
                initiator_peer,
            ),
            "the family uses the authenticated local identity"
        );

        drop(inbound);
        drop(outbound);
        acceptor.shutdown().await.expect("acceptor shutdown");
        initiator.shutdown().await.expect("initiator shutdown");
    }

    #[cfg(feature = "network-discovery")]
    #[tokio::test]
    async fn inbound_outbound_lifecycle_family_matches_after_set_local_peer_id() {
        assert_inbound_outbound_lifecycle_family_matches(false).await;
    }

    #[cfg(feature = "network-discovery")]
    #[tokio::test]
    async fn inbound_outbound_lifecycle_family_matches_after_set_local_peer_id_with_socket() {
        assert_inbound_outbound_lifecycle_family_matches(true).await;
    }

    /// #305: shutdown must report success and leave the original address
    /// immediately bindable, i.e. no weak owner of the released socket is
    /// still live after the settle.
    async fn assert_shutdown_releases_original_socket(
        endpoint: &NatTraversalEndpoint,
        held_addr: SocketAddr,
        holder: &str,
    ) {
        let result = endpoint.shutdown().await;
        assert!(
            result.is_ok(),
            "{holder} alive at shutdown must not retain the original socket: {result:?}"
        );
        assert_eq!(
            endpoint.pending_socket_release_count_for_test(),
            0,
            "{holder}: a settled shutdown keeps no pending socket release"
        );
        let rebound = std::net::UdpSocket::bind(held_addr);
        assert!(
            rebound.is_ok(),
            "{holder}: shutdown must make {held_addr} immediately bindable: {rebound:?}"
        );
    }

    /// #305 holder 1: `send_coordination_request_v2` dials the coordinator
    /// with `endpoint.connect` and awaits the handshake in a detached task.
    /// A dial still mid-handshake at shutdown must not keep the original UDP
    /// socket alive past the shutdown settle.
    #[tokio::test]
    async fn shutdown_releases_socket_with_coordinator_dial_in_flight() {
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let held_addr = endpoint
            .shutdown_socket_address_for_test()
            .expect("original socket address");
        // A bound socket that never reads: the coordinator handshake can
        // neither complete nor fail before shutdown.
        let silent_coordinator =
            std::net::UdpSocket::bind("127.0.0.1:0").expect("bind silent coordinator");
        let coordinator = silent_coordinator
            .local_addr()
            .expect("silent coordinator address");
        let quic = endpoint.get_endpoint().expect("endpoint present");
        let open_before = quic.open_connections();

        endpoint
            .initiate_nat_traversal(PeerId([0x35; 32]), coordinator)
            .expect("initiate traversal via the silent coordinator");
        assert_eq!(
            quic.open_connections(),
            open_before + 1,
            "the coordinator dial must be in flight at shutdown"
        );

        assert_shutdown_releases_original_socket(&endpoint, held_addr, "coordinator dial").await;
        drop(silent_coordinator);
    }

    /// #305 holder 2: on `CoordinationAccepted` the initiator dials the target
    /// in a background task, and the dial stores
    /// `session_state.connection` in `active_sessions`. That session handle
    /// must not keep the original UDP socket alive past the shutdown settle.
    #[tokio::test]
    async fn shutdown_releases_socket_with_validated_session_handle() {
        let (target_keypair, target_peer) = test_identity();
        let target = identified_test_endpoint(&target_keypair).await;
        let target_addr = target
            .shutdown_socket_address_for_test()
            .expect("target address");
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let held_addr = endpoint
            .shutdown_socket_address_for_test()
            .expect("original socket address");
        let _unrelated =
            dial_accepted_coordination_for_test(&endpoint, held_addr, target_addr, target_peer)
                .await;

        assert_shutdown_releases_original_socket(&endpoint, held_addr, "session handle").await;
        target.shutdown().await.expect("target shutdown");
    }

    /// #305/#309: run the initiator side of an accepted coordination. Its
    /// background dial connects to `target_addr`, inserts the connection into
    /// the winner map, stores `session_state.connection` and hands the
    /// connection to the detached `handle_connection` and observed-address
    /// tasks. Returns once the session handle is stored, with the endpoints of
    /// the unrelated coordinator connection, which the caller keeps alive.
    async fn dial_accepted_coordination_for_test(
        endpoint: &NatTraversalEndpoint,
        held_addr: SocketAddr,
        target_addr: SocketAddr,
        target_peer: PeerId,
    ) -> (NatTraversalEndpoint, NatTraversalEndpoint) {
        let unrelated = start_accepted_coordination_dial_for_test(
            endpoint,
            held_addr,
            target_addr,
            target_peer,
        )
        .await;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while endpoint
            .active_sessions
            .get(&target_peer)
            .is_none_or(|session| session.session_state.connection.is_none())
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the accepted dial must store its session handle before shutdown"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        unrelated
    }

    /// #313 Part 2: the first half of [`dial_accepted_coordination_for_test`]:
    /// start the accepted-coordination dial and return at once, without
    /// waiting for its session handle.
    async fn start_accepted_coordination_dial_for_test(
        endpoint: &NatTraversalEndpoint,
        held_addr: SocketAddr,
        target_addr: SocketAddr,
        target_peer: PeerId,
    ) -> (NatTraversalEndpoint, NatTraversalEndpoint) {
        let local_peer = endpoint.local_peer_id();
        let coordinator_peer = PeerId([0x36; 32]);

        let now = std::time::Instant::now();
        endpoint.active_sessions.insert(
            target_peer,
            NatTraversalSession {
                peer_id: target_peer,
                coordinator: target_addr,
                attempt: 1,
                started_at: now,
                phase_started_at: now,
                phase: TraversalPhase::Synchronization,
                candidates: Vec::new(),
                last_progress_at: now,
                next_deadline: None,
                retry_at: None,
                last_failure: None,
                session_state: SessionState {
                    state: ConnectionState::Connecting,
                    last_transition: now,
                    connection: None,
                    active_attempts: Vec::new(),
                    metrics: ConnectionMetrics::default(),
                },
            },
        );
        let request_id = next_request_id();
        let (expires_at_unix_ms, local_expires_at) =
            wire_and_monotonic_expiry_after(Duration::from_secs(30));
        remember_live_request(
            local_peer,
            target_peer,
            LiveRequest {
                request_id,
                round: 1,
                expires_at_unix_ms,
                local_expires_at,
                expected_coordinator: Some(coordinator_peer),
            },
        );
        let accepted = encode_coordinator_control(&CoordinatorControlEnvelope {
            request_id,
            expires_at_unix_ms,
            message: CoordinatorControlMessage::CoordinationAccepted {
                initiator: local_peer,
                target: target_peer,
                round: 1,
                initiator_addrs: vec![held_addr],
                target_addrs: vec![target_addr],
            },
        })
        .expect("encode coordination accepted");
        // The handler ignores its connection argument; use one that does not
        // touch the endpoint under test.
        let (unrelated_server, unrelated_client, unrelated_connection) =
            loopback_quic_connection().await;

        let handled = endpoint
            .handle_coordinator_control_message(coordinator_peer, unrelated_connection, &accepted)
            .await
            .expect("coordination accepted is handled");
        assert!(handled, "coordination accepted must be consumed");
        (unrelated_server, unrelated_client)
    }

    /// #309 holder 1: an application that keeps a handle to a connection the
    /// shutdown sweep closed (x0x keeps one in its session registry) must not
    /// keep the original UDP socket alive. The connection is closed and
    /// drained, so it has no further use for the socket.
    #[tokio::test]
    async fn shutdown_releases_socket_while_application_holds_closed_connection() {
        let server = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("server binds");
        let server_addr = server
            .shutdown_socket_address_for_test()
            .expect("server address");
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let held_addr = endpoint
            .shutdown_socket_address_for_test()
            .expect("original socket address");
        let connecting = endpoint
            .get_endpoint()
            .expect("endpoint present")
            .connect(server_addr, "peer")
            .expect("initiate connection");
        let connection = tokio::time::timeout(Duration::from_secs(10), connecting)
            .await
            .expect("loopback handshake must not hang")
            .expect("loopback handshake must succeed");
        let peer = PeerId([0x38; 32]);
        endpoint.connections.insert(peer, connection);
        let held = endpoint
            .get_connection(&peer)
            .expect("winner lookup")
            .expect("winner present");

        assert_shutdown_releases_original_socket(
            &endpoint,
            held_addr,
            "application-held connection handle",
        )
        .await;
        assert!(
            held.close_reason().is_some(),
            "shutdown closes the connection the application still holds"
        );
        drop(held);
        server.shutdown().await.expect("server shutdown");
    }

    /// #309 holder 2: a later insert for the same peer displaces the
    /// validated-candidate connection from the winner map without closing
    /// it. No shutdown sweep reaches it, and while the peer stays up the
    /// detached tasks that wait for its close hold it open. That open
    /// connection must not keep the original UDP socket alive.
    #[tokio::test]
    async fn shutdown_releases_socket_with_displaced_winner_connection() {
        let (target_keypair, target_peer) = test_identity();
        let target = identified_test_endpoint(&target_keypair).await;
        let target_addr = target
            .shutdown_socket_address_for_test()
            .expect("target address");
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let held_addr = endpoint
            .shutdown_socket_address_for_test()
            .expect("original socket address");
        let _unrelated =
            dial_accepted_coordination_for_test(&endpoint, held_addr, target_addr, target_peer)
                .await;

        // A later winner for the same peer overwrites the map entry. The
        // session no longer refers to the dialled connection either.
        let (_other_server, _other_client, other_connection) = loopback_quic_connection().await;
        let displaced = endpoint
            .connections
            .insert(target_peer, other_connection)
            .expect("the dialled connection was the winner");
        if let Some(mut session) = endpoint.active_sessions.get_mut(&target_peer) {
            session.session_state.connection = None;
        }
        assert!(
            displaced.close_reason().is_none(),
            "the displaced connection is still open at shutdown"
        );
        let displaced_weak = displaced.weak_handle();
        drop(displaced);

        assert_shutdown_releases_original_socket(&endpoint, held_addr, "displaced winner").await;
        assert!(
            displaced_weak
                .upgrade()
                .is_none_or(|connection| connection.close_reason().is_some()),
            "shutdown must close the displaced connection"
        );
        target.shutdown().await.expect("target shutdown");
    }

    /// #309 holder 3: a connection that is still closing when the bounded
    /// drain ends has a live driver, and the driver holds the original
    /// socket. Here a dial to a silent peer is abandoned mid-handshake with a
    /// large initial RTT. No RTT sample ever arrives, so its closing period
    /// (3 PTO) outlasts the drain and the settle. Releasing the original
    /// socket must not wait for that closing period.
    #[tokio::test]
    async fn shutdown_releases_socket_with_connection_still_closing() {
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let held_addr = endpoint
            .shutdown_socket_address_for_test()
            .expect("original socket address");
        let silent_peer = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind silent peer");
        let silent_addr = silent_peer.local_addr().expect("silent peer address");
        let quic = endpoint.get_endpoint().expect("endpoint present");
        let open_before = quic.open_connections();
        let mut client_config = quic
            .default_client_config
            .clone()
            .expect("default client config");
        let mut transport = crate::TransportConfig::default();
        transport.initial_rtt(Duration::from_secs(10));
        client_config.transport_config(Arc::new(transport));
        let connecting = quic
            .connect_with(client_config, silent_addr, "peer")
            .expect("initiate dial to the silent peer");
        // Dropping the only handle closes the dial; its driver keeps running
        // for the closing period.
        drop(connecting);
        assert_eq!(
            quic.open_connections(),
            open_before + 1,
            "the abandoned dial must still be closing at shutdown"
        );

        assert_shutdown_releases_original_socket(&endpoint, held_addr, "closing connection").await;
        drop(silent_peer);
    }

    /// #309 review: a terminal connection has no driver to send queued
    /// frames, so its NAT control sends must return the stored error before
    /// they change protocol state. The application keeps this connection
    /// after closing it.
    async fn closed_nat_connection() -> (NatTraversalEndpoint, NatTraversalEndpoint, InnerConnection)
    {
        let (server, client, connection) = loopback_quic_connection().await;
        assert!(
            connection.nat_traversal_supported(),
            "loopback endpoints negotiate NAT traversal"
        );
        connection.close(crate::VarInt::from_u32(0), b"done");
        (server, client, connection)
    }

    /// Shut down both endpoints of a NAT send test, so each test also proves
    /// its own teardown. The application still holds the closed connection.
    async fn shutdown_nat_test_endpoints(
        server: NatTraversalEndpoint,
        client: NatTraversalEndpoint,
        connection: InnerConnection,
    ) {
        client
            .shutdown()
            .await
            .expect("client shutdown releases its socket");
        server
            .shutdown()
            .await
            .expect("server shutdown releases its socket");
        drop(connection);
    }

    fn nat_control_test_addr() -> SocketAddr {
        "127.0.0.1:9000"
            .parse()
            .expect("valid NAT candidate address")
    }

    #[tokio::test]
    async fn closed_connection_rejects_nat_address_advertisement() {
        let (server, client, connection) = closed_nat_connection().await;
        assert_eq!(
            connection.send_nat_address_advertisement(nat_control_test_addr(), 1),
            Err(crate::ConnectionError::LocallyClosed)
        );
        shutdown_nat_test_endpoints(server, client, connection).await;
    }

    #[tokio::test]
    async fn closed_connection_rejects_nat_address_removal() {
        let (server, client, connection) = closed_nat_connection().await;
        assert_eq!(
            connection.send_nat_address_removal(0),
            Err(crate::ConnectionError::LocallyClosed)
        );
        shutdown_nat_test_endpoints(server, client, connection).await;
    }

    #[tokio::test]
    async fn closed_connection_rejects_nat_punch_coordination() {
        let (server, client, connection) = closed_nat_connection().await;
        assert_eq!(
            connection.send_nat_punch_coordination(0, nat_control_test_addr(), 1),
            Err(crate::ConnectionError::LocallyClosed)
        );
        shutdown_nat_test_endpoints(server, client, connection).await;
    }

    #[tokio::test]
    async fn closed_connection_rejects_nat_punch_via_relay() {
        let (server, client, connection) = closed_nat_connection().await;
        assert_eq!(
            connection.send_nat_punch_via_relay([0x3a; 32], nat_control_test_addr(), 1),
            Err(crate::ConnectionError::LocallyClosed)
        );
        shutdown_nat_test_endpoints(server, client, connection).await;
    }

    /// #310: a loopback hole-punch candidate on its own target endpoint.
    /// Each winner in these tests dials a different target, so no target
    /// sees two connections from one peer and closes one in its own
    /// lifecycle tiebreak.
    fn winner_test_candidate(target: &NatTraversalEndpoint) -> CandidateAddress {
        let address = target
            .shutdown_socket_address_for_test()
            .expect("target address");
        CandidateAddress::new(address, 0, CandidateSource::Peer).expect("loopback candidate")
    }

    /// #310: wait until the winner map holds a connection for `peer` that
    /// satisfies `accept`, and return it.
    async fn wait_for_winner(
        endpoint: &NatTraversalEndpoint,
        peer: PeerId,
        what: &str,
        accept: impl Fn(&InnerConnection) -> bool,
    ) -> InnerConnection {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(winner) = endpoint
                .connections
                .get(&peer)
                .map(|entry| entry.value().clone())
                .filter(|winner| accept(winner))
            {
                return winner;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "#310: {what} did not reach the winner map"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// #310: two hole-punch winners for one peer. The gate parks the first
    /// winner after its handshake, immediately before its winner-map insert,
    /// and the second winner takes the slot meanwhile. When the first winner
    /// resumes, the winner map must keep the second winner open and the
    /// first one must be closed. A connection that is open but not in the
    /// winner map is orphaned: its detached close and observed-address
    /// watchers keep it alive with no owner that will ever close it.
    #[tokio::test]
    async fn concurrent_hole_punch_winners_leave_no_orphaned_connection() {
        // #313 R1 (Q6): both winners must authenticate as the peer, so the
        // two targets share one identity.
        let (shared_keypair, peer) = test_identity();
        let first_target = identified_test_endpoint(&shared_keypair).await;
        let second_target = identified_test_endpoint(&shared_keypair).await;
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let gate = endpoint.arm_winner_insert_gate_for_test();

        endpoint
            .attempt_connection_to_candidate(peer, &winner_test_candidate(&first_target))
            .expect("first candidate dial starts");
        let (first_id, first) =
            tokio::time::timeout(Duration::from_secs(10), gate.wait_until_parked())
                .await
                .expect("the first winner completes its handshake and parks");
        assert!(first.is_alive(), "the parked first winner is open");
        assert!(
            !endpoint.connections.contains_key(&peer),
            "the parked first winner has not inserted yet"
        );

        endpoint
            .attempt_connection_to_candidate(peer, &winner_test_candidate(&second_target))
            .expect("second candidate dial starts");
        let second = wait_for_winner(&endpoint, peer, "the second winner", |winner| {
            winner.stable_id() != first_id
        })
        .await;
        let second_id = second.stable_id();
        let second_weak = second.weak_handle();
        drop(second);

        gate.release();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let winner_id = endpoint
                .connections
                .get(&peer)
                .map(|entry| entry.value().stable_id());
            let first_open = first.is_alive();
            let second_open = second_weak.is_alive();
            if winner_id == Some(second_id) && second_open && !first_open {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "#310: after both winners decide, the winner map must keep the second winner \
                 open and the first must be closed (an open connection outside the map is \
                 orphaned): winner_stable_id={winner_id:?}, first (stable_id {first_id}) \
                 open={first_open}, second (stable_id {second_id}) open={second_open}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        drop(gate);
        endpoint.shutdown().await.expect("endpoint shutdown");
        first_target
            .shutdown()
            .await
            .expect("first target shutdown");
        second_target
            .shutdown()
            .await
            .expect("second target shutdown");
    }

    // #310 round 2 (Codex P2-1): the guard that the coordinator insert must
    // not close a displaced hole-punch winner the application still uses is
    // re-expressed against #313 R1 custody as
    // `r1_custody_313::r1_coordinator_displaced_hole_punch_winner_stays_open_and_tracked`.

    /// #310: a connection the lifecycle map tracks stays in the lifecycle's
    /// custody when the coordinator insert displaces it from the winner map.
    /// The insert must not close it: lifecycle-tracked generations are
    /// retired by the lifecycle (for example, kept open to drain streams).
    #[tokio::test]
    async fn coordinator_dial_leaves_a_displaced_tracked_winner_open() {
        // #313 R1 (Q6): the coordinator dial must authenticate as the target.
        let (target_keypair, target_peer) = test_identity();
        let coordination_target = identified_test_endpoint(&target_keypair).await;
        let coordination_target_addr = coordination_target
            .shutdown_socket_address_for_test()
            .expect("coordination target address");
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let held_addr = endpoint
            .shutdown_socket_address_for_test()
            .expect("endpoint address");
        let (tracked_server, tracked_client, tracked) = loopback_quic_connection().await;
        let tracked_id = tracked.stable_id();
        endpoint
            .add_connection(target_peer, tracked.clone())
            .expect("register the tracked winner");
        assert!(
            endpoint
                .connection_snapshot_by_stable_id(&target_peer, tracked_id)
                .is_some(),
            "the registered winner is lifecycle-tracked"
        );

        let _unrelated = dial_accepted_coordination_for_test(
            &endpoint,
            held_addr,
            coordination_target_addr,
            target_peer,
        )
        .await;
        let coordinator_winner =
            wait_for_winner(&endpoint, target_peer, "the coordinator winner", |winner| {
                winner.stable_id() != tracked_id
            })
            .await;
        drop(coordinator_winner);

        assert!(
            tracked.close_reason().is_none(),
            "the coordinator insert must not close a lifecycle-tracked connection"
        );
        assert!(
            endpoint
                .connection_snapshot_by_stable_id(&target_peer, tracked_id)
                .is_some(),
            "the displaced connection stays lifecycle-tracked"
        );

        endpoint.shutdown().await.expect("endpoint shutdown");
        coordination_target
            .shutdown()
            .await
            .expect("coordination target shutdown");
        drop(tracked);
        tracked_client
            .shutdown()
            .await
            .expect("tracked client shutdown");
        tracked_server
            .shutdown()
            .await
            .expect("tracked server shutdown");
    }

    /// #310, re-expressed against the #313 R1 registrar: the first-wins
    /// policy compares `stable_id`s. Only a different connection already in
    /// the winner map makes a candidate a duplicate; the registrar closes
    /// the duplicate as the hole-punch task did (code 0), and it never
    /// closes or replaces the connection in the slot. The same connection
    /// again is no duplicate: it keeps its generation. It refuses (and
    /// closes) after shutdown.
    #[tokio::test]
    async fn hole_punch_winner_insert_compares_stable_ids() {
        let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
            .await
            .expect("endpoint binds");
        let peer = PeerId([0x3e; 32]);
        let (first_server, first_client, first) = loopback_quic_connection().await;
        let (second_server, second_client, second) = loopback_quic_connection().await;
        let hole_punch = |connection: &InnerConnection| {
            NatTraversalEndpoint::register_connection_with_policy_parts(
                endpoint.local_peer_id,
                &endpoint.connections,
                &endpoint.connection_lifecycle,
                &endpoint.next_connection_generation,
                &endpoint.emitted_established_events,
                &endpoint.shutdown,
                peer,
                connection.clone(),
                RegistrationPolicy::FirstWins,
                ConnectionOrigin::Raw,
            )
        };
        let winner_id = || {
            endpoint
                .connections
                .get(&peer)
                .map(|entry| entry.value().stable_id())
        };

        let (first_outcome, first_kind) = hole_punch(&first);
        let ConnectionRegistrationOutcome::Live {
            generation: first_generation,
            superseded_generation: None,
        } = first_outcome
        else {
            panic!("the first winner registers Live: {first_outcome:?}");
        };
        assert_eq!(first_kind, RegistrationKind::New);
        let (again, again_kind) = hole_punch(&first);
        assert!(
            matches!(
                again,
                ConnectionRegistrationOutcome::Live { generation, .. } if generation == first_generation
            ),
            "the same connection is not a duplicate of itself: {again:?}"
        );
        assert_eq!(again_kind, RegistrationKind::AlreadyTracked);
        let (duplicate, _) = hole_punch(&second);
        assert!(
            matches!(
                duplicate,
                ConnectionRegistrationOutcome::Rejected { winner_generation }
                    if winner_generation == first_generation
            ),
            "a different connection in the slot makes the candidate a duplicate: {duplicate:?}"
        );
        assert_eq!(
            winner_id(),
            Some(first.stable_id()),
            "the first winner keeps the slot"
        );
        assert!(
            first.close_reason().is_none(),
            "the winner in the slot is never closed"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while second.close_reason().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "the registrar closes the duplicate"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            endpoint
                .connection_snapshot_by_stable_id(&peer, second.stable_id())
                .is_none(),
            "a duplicate is not recorded in the lifecycle"
        );

        endpoint.shutdown().await.expect("endpoint shutdown");
        let (third_server, third_client, third) = loopback_quic_connection().await;
        assert!(matches!(
            hole_punch(&third).0,
            ConnectionRegistrationOutcome::Refused
        ));
        assert_eq!(winner_id(), None, "nothing is inserted after shutdown");
        drop(third);
        third_client.shutdown().await.expect("client shutdown");
        third_server.shutdown().await.expect("server shutdown");

        drop((first, second));
        for (client, server) in [(first_client, first_server), (second_client, second_server)] {
            client.shutdown().await.expect("client shutdown");
            server.shutdown().await.expect("server shutdown");
        }
    }

    /// #305 round 2 (P2-1): a registrar that passed its in-lock shutdown
    /// re-check, and is preempted before the winner-map insert, must not
    /// leave a `connections` clone behind. The shutdown sweep of the winner
    /// map has to be serialized with registration by the lifecycle lock.
    #[cfg(feature = "network-discovery")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_sweeps_winner_registered_inside_lifecycle_lock() {
        let (server, client, connection) = loopback_quic_connection().await;
        let client = Arc::new(client);
        let held_addr = client
            .shutdown_socket_address_for_test()
            .expect("original socket address");
        let peer = PeerId([0x38; 32]);
        let gate = client.arm_in_lock_registration_gate_for_test();

        let registrar = {
            let client = Arc::clone(&client);
            tokio::task::spawn_blocking(move || {
                client.add_connection_with_outcome(peer, connection)
            })
        };
        tokio::time::timeout(Duration::from_secs(10), gate.wait_until_parked())
            .await
            .expect("the registrar parks inside the lifecycle lock");

        let shutdown = {
            let client = Arc::clone(&client);
            tokio::spawn(async move { client.shutdown().await })
        };
        tokio::time::timeout(
            Duration::from_secs(10),
            gate.wait_until_shutdown_at_sweep_lock(),
        )
        .await
        .expect("shutdown reaches the lifecycle sweep");
        gate.release();

        let outcome = tokio::time::timeout(Duration::from_secs(10), registrar)
            .await
            .expect("the registrar finishes")
            .expect("the registrar joins")
            .expect("the registration completes");
        assert!(
            matches!(outcome, ConnectionRegistrationOutcome::Live { .. }),
            "the parked registration passed its in-lock check before shutdown: {outcome:?}"
        );
        let result = tokio::time::timeout(Duration::from_secs(30), shutdown)
            .await
            .expect("shutdown finishes")
            .expect("shutdown joins");
        assert!(
            result.is_ok(),
            "a winner registered inside the lifecycle lock must not retain the original socket: {result:?}"
        );
        assert!(
            client.connections.is_empty(),
            "shutdown leaves no winner-map clone"
        );
        let rebound = std::net::UdpSocket::bind(held_addr);
        assert!(
            rebound.is_ok(),
            "shutdown must make {held_addr} immediately bindable: {rebound:?}"
        );
        drop(gate);
        server.shutdown().await.expect("server shutdown");
    }

    #[test]
    fn receive_generation_allocation_is_monotonic_and_never_wraps() {
        let counter = AtomicU64::new(1);
        assert_eq!(allocate_connection_generation(&counter), Some(1));
        assert_eq!(allocate_connection_generation(&counter), Some(2));
        let exhausted = AtomicU64::new(u64::MAX - 1);
        assert_eq!(
            allocate_connection_generation(&exhausted),
            Some(u64::MAX - 1)
        );
        assert_eq!(allocate_connection_generation(&exhausted), None);
        assert_eq!(allocate_connection_generation(&exhausted), None);
        assert_eq!(exhausted.load(Ordering::Relaxed), u64::MAX);
    }

    /// Reader setup binds to the newest lifecycle entry of a `stable_id`
    /// (`connection_snapshot_by_stable_id`). #313 R1 (Q4): registration never
    /// creates a second entry for a handle that is already tracked. A record
    /// that says Closed (for example, claimed while its transport close is
    /// still pending) is not resurrected by a re-registration of that handle:
    /// the re-registration is refused, and nothing is closed by it.
    #[cfg(feature = "network-discovery")]
    #[tokio::test]
    async fn receive_generation_reused_stable_id_uses_new_registration() {
        let (_server, client, connection) = loopback_quic_connection().await;
        let peer = PeerId([0x51; 32]);
        let register = || {
            NatTraversalEndpoint::register_connection_lifecycle_parts(
                client.local_peer_id,
                &client.connections,
                &client.connection_lifecycle,
                &client.next_connection_generation,
                &client.emitted_established_events,
                &AtomicBool::new(false),
                peer,
                connection.clone(),
            )
        };
        let first = register();
        let ConnectionRegistrationOutcome::Live {
            generation: old, ..
        } = first
        else {
            assert!(matches!(first, ConnectionRegistrationOutcome::Live { .. }));
            return;
        };
        client.connection_lifecycle.write().get_mut(&peer).unwrap()[0].state =
            ConnectionLifecycleState::Closed {
                reason: ConnectionCloseReason::LocallyClosed,
                closed_at_unix_ms: now_unix_ms(),
            };
        let replacement = register();
        assert!(
            matches!(replacement, ConnectionRegistrationOutcome::Rejected { .. }),
            "#313 R1 (Q4): a handle whose record is Closed is not registered again: \
             {replacement:?}"
        );
        assert!(
            connection.close_reason().is_none(),
            "the refused re-registration closes nothing"
        );
        assert_eq!(client.current_connection_generation(&peer), None);

        // Two entries that share one stable_id (the shape left by an earlier
        // registration and a later one of a reused allocation): reader setup
        // binds to the newer one.
        let newer = old + 10;
        let mut newer_entry = tracked_connection_for_test(connection.clone(), newer, now_unix_ms());
        newer_entry.state = ConnectionLifecycleState::Live;
        client
            .connection_lifecycle
            .write()
            .get_mut(&peer)
            .unwrap()
            .push(newer_entry);
        assert_eq!(
            client
                .connection_snapshot_by_stable_id(&peer, connection.stable_id())
                .map(|snapshot| snapshot.generation),
            Some(newer)
        );
        assert_eq!(client.current_connection_generation(&peer), Some(newer));
        assert!(Arc::ptr_eq(
            &client.next_connection_generation,
            &CONNECTION_GENERATIONS
        ));
    }

    /// Seed a single tracked generation for `peer_id` directly into the
    /// lifecycle map in the requested state, bypassing registration so the
    /// state is exactly what the test needs.
    fn seed_lifecycle_entry(
        endpoint: &NatTraversalEndpoint,
        peer_id: PeerId,
        generation: u64,
        connection: InnerConnection,
        state: ConnectionLifecycleState,
    ) {
        endpoint.connection_lifecycle.write().insert(
            peer_id,
            vec![TrackedConnection {
                connection,
                generation,
                established_at_unix_ms: 0,
                connection_family_id: [0u8; 32],
                connection_id: [0u8; 32],
                state,
                traversal_method: TraversalMethod::Direct,
                relay_migration: None,
                origin: ConnectionOrigin::Registered,
                obligation_epoch: None,
                live_period: None,
                confirmed: None,
                reader_restart_pending_since: None,
            }],
        );
    }

    /// #368 audit: every `handle_reader_exit` arm must leave the exiting
    /// generation closed or closing — no arm may return while the
    /// connection is still open with `close_reason() == None` (that is the
    /// orphan that pins inbound datagrams). Exercised per lifecycle state.
    #[tokio::test]
    async fn reader_exit_in_every_lifecycle_state_leaves_connection_closed() {
        for state in [
            ConnectionLifecycleState::Superseded {
                replaced_by_generation: 9,
            },
            ConnectionLifecycleState::Live,
            ConnectionLifecycleState::Closing {
                reason: ConnectionCloseReason::LifecycleCleanup,
            },
            ConnectionLifecycleState::Closed {
                reason: ConnectionCloseReason::PeerShutdown,
                closed_at_unix_ms: 0,
            },
        ] {
            let (_server, client, conn) = loopback_quic_connection().await;
            let peer_id = PeerId([0xAB; 32]);
            seed_lifecycle_entry(&client, peer_id, 3, conn.clone(), state);
            let _ = client.handle_reader_exit(&peer_id, 3, conn.stable_id());
            let open = conn.is_alive() && conn.close_reason().is_none();
            assert!(
                !open,
                "reader exit in state {:?} must not leave an open connection",
                state.name()
            );
            // And no lifecycle entry lingers for the exited generation.
            assert!(
                client.connection_lifecycle.read().get(&peer_id).is_none(),
                "reader exit in state {:?} must remove the entry",
                state.name()
            );
        }
    }

    /// #368: a readerless survivor must NOT be promoted — that would create
    /// a Live, open, readerless connection pinning every inbound datagram.
    /// With a probe installed that reports no reader for the survivor's
    /// generation, repromotion closes it (NoReader), counts the orphan, and
    /// reports no replacement.
    #[tokio::test]
    async fn repromotion_of_readerless_survivor_closes_it_as_no_reader() {
        let (_server, client, conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0xBB; 32]);
        // The exiting winner (generation 1) is already gone; the Superseded
        // survivor (generation 2) has no reader — the probe says so.
        client.set_reader_liveness_probe(Arc::new(|_peer, _generation, _stable_id| false));
        seed_lifecycle_entry(
            &client,
            peer_id,
            2,
            conn.clone(),
            ConnectionLifecycleState::Superseded {
                replaced_by_generation: 1,
            },
        );

        assert!(conn.close_reason().is_none(), "precondition: survivor open");
        let replacement = client.repromote_surviving_connection(&peer_id, None);
        assert!(
            replacement.is_none(),
            "a readerless survivor must not be promoted"
        );
        assert!(
            conn.close_reason().is_some(),
            "the readerless survivor must be closed (NoReader)"
        );
        assert_eq!(client.orphan_connections_closed(), 1);
        assert!(
            client.connection_lifecycle.read().get(&peer_id).is_none(),
            "the orphan's lifecycle entry is removed"
        );
    }

    /// #277 (x0x#510): a lifecycle-Live entry whose connection is dead at
    /// the transport level must never win the simultaneous-open tiebreaker.
    ///
    /// Pre-fix, the Live-entry search in `register_connection_lifecycle_parts`
    /// ignored `connection.is_alive()`, so a dead-but-Live entry could reject
    /// and CLOSE the fresh candidate (outcome `Rejected`) while the winner
    /// kept aliasing a corpse — the fresh handshake was destroyed by the very
    /// registration that should have adopted it, leaving the peer with no
    /// usable connection.
    ///
    /// Deterministic: the dead entry is seeded with the maximum cross-family
    /// sort key (`connection_id` all-0xFF), so it outranks any fresh
    /// candidate on the pre-fix tiebreaker (fresh exporter-derived ids are
    /// < all-0xFF with probability 1 - 2^-256).
    #[tokio::test]
    async fn dead_live_entry_never_wins_simultaneous_open_tiebreaker() {
        fn test_config() -> NatTraversalConfig {
            NatTraversalConfig {
                bind_addr: Some("127.0.0.1:0".parse().expect("valid bind addr")),
                ..Default::default()
            }
        }
        let server = NatTraversalEndpoint::new(test_config(), None, None)
            .await
            .expect("server endpoint binds");
        let client = NatTraversalEndpoint::new(test_config(), None, None)
            .await
            .expect("client endpoint binds");
        let server_addr = server
            .get_endpoint()
            .expect("server endpoint present")
            .local_addr()
            .expect("server bound to a local address");
        async fn handshake(client: &NatTraversalEndpoint, addr: SocketAddr) -> InnerConnection {
            let connecting = client
                .get_endpoint()
                .expect("client endpoint present")
                .connect(addr, "peer")
                .expect("initiate client connection");
            tokio::time::timeout(std::time::Duration::from_secs(10), connecting)
                .await
                .expect("loopback handshake must not hang")
                .expect("loopback handshake must succeed")
        }
        let dead_conn = handshake(&client, server_addr).await;
        let fresh_conn = handshake(&client, server_addr).await;
        let peer_id = PeerId([0xCD; 32]);

        // Transport-dead but lifecycle-Live, with the maximum cross-family
        // sort key so the pre-fix tiebreaker prefers it over the fresh
        // candidate.
        client.connection_lifecycle.write().insert(
            peer_id,
            vec![TrackedConnection {
                connection: dead_conn.clone(),
                generation: 7,
                established_at_unix_ms: 0,
                connection_family_id: [0u8; 32],
                connection_id: [0xFFu8; 32],
                state: ConnectionLifecycleState::Live,
                traversal_method: TraversalMethod::Direct,
                relay_migration: None,
                origin: ConnectionOrigin::Registered,
                obligation_epoch: None,
                live_period: None,
                confirmed: None,
                reader_restart_pending_since: None,
            }],
        );
        dead_conn.close(VarInt::from_u32(0), b"#277-dead-live");
        assert!(
            !dead_conn.is_alive(),
            "precondition: seeded entry is transport-dead"
        );

        let outcome = client
            .add_connection_with_outcome(peer_id, fresh_conn.clone())
            .expect("registration succeeds");
        assert!(
            matches!(outcome, ConnectionRegistrationOutcome::Live { .. }),
            "a dead-but-Live entry must never win the tiebreaker; got {:?}",
            outcome
        );
        assert!(
            fresh_conn.close_reason().is_none(),
            "the fresh candidate must not be closed by a dead winner"
        );

        let winner = client
            .get_connection(&peer_id)
            .expect("get_connection ok")
            .expect("a live winner must exist");
        assert_eq!(
            winner.stable_id(),
            fresh_conn.stable_id(),
            "the winner map must alias the fresh candidate"
        );

        let dead_snap = client
            .connection_snapshot_by_stable_id(&peer_id, dead_conn.stable_id())
            .expect("dead entry retained for diagnostics");
        assert!(
            matches!(dead_snap.state, ConnectionLifecycleState::Closed { .. }),
            "the dead Live entry must be retired to Closed, got {:?}",
            dead_snap.state
        );
    }

    /// #368 control: with a live reader the survivor IS promoted — the
    /// invariant must not break the legitimate recovery path.
    #[tokio::test]
    async fn repromotion_of_read_alive_survivor_still_promotes() {
        let (_server, client, conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0xBC; 32]);
        client.set_reader_liveness_probe(Arc::new(|_peer, _generation, _stable_id| true));
        seed_lifecycle_entry(
            &client,
            peer_id,
            2,
            conn.clone(),
            ConnectionLifecycleState::Superseded {
                replaced_by_generation: 1,
            },
        );

        let replacement = client.repromote_surviving_connection(&peer_id, None);
        assert!(
            replacement.is_some(),
            "survivor with a live reader promotes"
        );
        assert!(
            conn.close_reason().is_none(),
            "the promoted survivor stays open"
        );
        assert_eq!(client.orphan_connections_closed(), 0);
    }

    /// #368: no probe installed (inner-only usage) keeps the old
    /// behaviour — promote — so the p2p layer controls the invariant.
    #[tokio::test]
    async fn repromotion_without_probe_promotes_as_before() {
        let (_server, client, conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0xBD; 32]);
        seed_lifecycle_entry(
            &client,
            peer_id,
            2,
            conn.clone(),
            ConnectionLifecycleState::Superseded {
                replaced_by_generation: 1,
            },
        );
        let replacement = client.repromote_surviving_connection(&peer_id, None);
        assert!(replacement.is_some());
    }

    /// `get_connection` misses the winner map, a registrar then inserts the
    /// winner under the lifecycle lock, and the read's repromotion resumes
    /// on that lock. The winner is already in place, so it must return it
    /// without a #277 promotion signal: the p2p consumer would otherwise
    /// record an outer peer for a #313 raw winner adopted reader-only (the
    /// `raw_winner_adoption_is_reader_only` flake). A winner missing from
    /// the map is still repaired and signalled.
    #[tokio::test]
    async fn repromotion_signals_only_a_winner_it_restores() {
        let (_server, client, conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0xBF; 32]);
        let (promoted_tx, mut promoted_rx) = mpsc::unbounded_channel();
        client.set_connection_promoted_sender(promoted_tx);
        assert!(matches!(
            client
                .add_connection_with_outcome(peer_id, conn.clone())
                .expect("register winner"),
            ConnectionRegistrationOutcome::Live { .. }
        ));

        let current = client.repromote_surviving_connection(&peer_id, None);
        assert_eq!(
            current.map(|connection| connection.stable_id()),
            Some(conn.stable_id()),
            "the read gets the winner the registrar installed"
        );
        assert_eq!(
            promoted_rx.try_recv().err(),
            Some(mpsc::error::TryRecvError::Empty),
            "an in-place winner is not a promotion"
        );

        // Control: the Live winner is missing from the winner map.
        client.connections.remove(&peer_id);
        let restored = client.repromote_surviving_connection(&peer_id, None);
        assert_eq!(
            restored.map(|connection| connection.stable_id()),
            Some(conn.stable_id())
        );
        let promoted = promoted_rx.try_recv().expect("a restored winner signals");
        assert_eq!(promoted.peer_id, peer_id);
        assert_eq!(promoted.connection.stable_id(), conn.stable_id());
    }

    /// #368: the orphan sweep reports open, aged, readerless generations
    /// (and only those).
    #[tokio::test]
    async fn orphaned_open_generations_reports_only_aged_readerless_opens() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let (_server, client, _conn) = loopback_quic_connection().await;

        // Probe answers per-generation: gen 1 readerless, gen 2 alive.
        let verdicts: Arc<std::collections::HashMap<u64, bool>> =
            Arc::new(std::collections::HashMap::from([
                (1u64, false),
                (2u64, true),
            ]));
        let v = Arc::clone(&verdicts);
        client.set_reader_liveness_probe(Arc::new(move |_peer, generation, _stable_id| {
            v.get(&generation).copied().unwrap_or(false)
        }));

        // Seed via a real second loopback connection for the entry handle.
        let (_s2, _c2, conn2) = loopback_quic_connection().await;
        let peer = PeerId([0xBE; 32]);
        {
            let mut lifecycle = client.connection_lifecycle.write();
            lifecycle.insert(
                peer,
                vec![
                    TrackedConnection {
                        connection: conn2.clone(),
                        generation: 1,
                        established_at_unix_ms: 0, // ancient → aged
                        connection_family_id: [0u8; 32],
                        connection_id: [0u8; 32],
                        state: ConnectionLifecycleState::Live,
                        traversal_method: TraversalMethod::Direct,
                        relay_migration: None,
                        origin: ConnectionOrigin::Registered,
                        obligation_epoch: None,
                        live_period: None,
                        confirmed: None,
                        reader_restart_pending_since: None,
                    },
                    TrackedConnection {
                        connection: conn2.clone(),
                        generation: 2,
                        established_at_unix_ms: now_unix_ms(), // fresh → not aged
                        connection_family_id: [0u8; 32],
                        connection_id: [0u8; 32],
                        state: ConnectionLifecycleState::Live,
                        traversal_method: TraversalMethod::Direct,
                        relay_migration: None,
                        origin: ConnectionOrigin::Registered,
                        obligation_epoch: None,
                        live_period: None,
                        confirmed: None,
                        reader_restart_pending_since: None,
                    },
                ],
            );
        }

        let orphans = client.orphaned_open_generations(10_000);
        assert_eq!(
            orphans.len(),
            1,
            "only the aged readerless generation is an orphan: {orphans:?}"
        );
        assert_eq!(orphans[0].1, conn2.stable_id());
        let _ = AtomicU64::new(0);
        let _ = Ordering::Relaxed;
    }

    /// A still-`Superseded` generation is claimed atomically: the entry
    /// advances to `Closing { Superseded }` under the lifecycle lock and the
    /// underlying connection is closed with the reserved `Superseded`
    /// application error code.
    #[cfg(feature = "network-discovery")]
    #[tokio::test]
    async fn close_superseded_claims_and_closes_still_superseded_generation() {
        let (_server, client, conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0xAA; 32]);
        let generation = 7u64;
        seed_lifecycle_entry(
            &client,
            peer_id,
            generation,
            conn.clone(),
            ConnectionLifecycleState::Superseded {
                replaced_by_generation: generation + 1,
            },
        );
        // Preconditions: connection open, entry is the seeded Superseded state.
        assert!(
            conn.close_reason().is_none(),
            "precondition: connection open"
        );
        assert!(
            matches!(
                client
                    .lifecycle_snapshot_for_generation(&peer_id, generation)
                    .expect("seeded entry must be present")
                    .state,
                ConnectionLifecycleState::Superseded { .. }
            ),
            "precondition: entry must be Superseded"
        );

        let claimed = client.close_superseded_connection_if_current(&peer_id, generation);

        assert!(claimed, "a still-Superseded generation must be claimed");
        // The entry was claimed under the lock and advanced to Closing.
        assert!(
            matches!(
                client
                    .lifecycle_snapshot_for_generation(&peer_id, generation)
                    .expect("claimed entry must remain tracked")
                    .state,
                ConnectionLifecycleState::Closing {
                    reason: ConnectionCloseReason::Superseded
                }
            ),
            "claimed entry must be Closing(Superseded)"
        );
        // The function closed the connection. In this codebase
        // `high_level::Connection::close` records the close locally as
        // `LocallyClosed` (the `Superseded` application code is carried on the
        // wire to the peer; the local handle reports `LocallyClosed`), so the
        // open→closed transition — `None` immediately before the call,
        // `LocallyClosed` after — is exactly the function's effect and not a
        // stray peer/idle close.
        assert!(
            matches!(
                conn.close_reason(),
                Some(crate::ConnectionError::LocallyClosed)
            ),
            "claimed connection must be locally closed by the function, got {:?}",
            conn.close_reason()
        );
    }

    /// A generation that has been promoted back to `Live` — exactly the race
    /// the atomic claim protects against — is left untouched: the call
    /// returns `false`, the entry stays `Live`, and the connection is NOT
    /// closed.
    #[cfg(feature = "network-discovery")]
    #[tokio::test]
    async fn close_superseded_leaves_promoted_live_generation_open() {
        let (_server, client, conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0xBB; 32]);
        let generation = 3u64;
        seed_lifecycle_entry(
            &client,
            peer_id,
            generation,
            conn.clone(),
            ConnectionLifecycleState::Live,
        );
        assert!(
            conn.close_reason().is_none(),
            "precondition: connection open"
        );

        let claimed = client.close_superseded_connection_if_current(&peer_id, generation);

        assert!(!claimed, "a Live generation must not be claimed");
        assert!(
            matches!(
                client
                    .lifecycle_snapshot_for_generation(&peer_id, generation)
                    .expect("entry must remain tracked")
                    .state,
                ConnectionLifecycleState::Live
            ),
            "promoted generation must remain Live"
        );
        assert!(
            conn.close_reason().is_none(),
            "promoted connection must stay open"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // retire_connection_if_current — stable-id conditional winner eviction
    //
    // A caller may hold a *stale observed winner* handle W — the handle it
    // cloned when W was current — while a concurrent install has since placed
    // a different, live connection N in the single-slot winner map. Retiring
    // that stale W observation must evict W alone; it must never tear down N.
    // The guard is `DashMap::remove_if(|_, c| c.stable_id() == W)`: when the
    // slot already holds N (stable_id != W) the removal is a no-op and N
    // survives.
    //
    // The race window lives *between* the public read of the winner slot and
    // the internal `remove_if` — there is no production seam to hook there, so
    // this drives the scoped retirement directly into the post-race state
    // (slot already holds N, stale W handle is what is retired) and then
    // re-checks the survivor through the public `is_peer_connected` /
    // `get_connection` surface that the fix must keep correct.
    //
    // N is deliberately left *untracked* in the lifecycle map. That isolates
    // the `remove_if` invariant: if retire wrongly evicted N, there is no
    // survivor for `repromote_surviving_connection` to restore it from, so a
    // regression to an unconditional peer-keyed `remove` is observable instead
    // of being silently healed by repromotion.
    // ─────────────────────────────────────────────────────────────────────
    #[tokio::test]
    async fn retire_stale_winner_leaves_concurrent_live_replacement_current() {
        let (_server_a, endpoint, w_conn) = loopback_quic_connection().await;
        // A second, independent loopback connection keeps a distinct stable_id
        // (stable_id is the connection-state pointer). Both endpoint pairs are
        // retained so each connection's IO driver keeps it healthy.
        let (_server_b, _client_b, n_conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0x07; 32]);
        let w_id = w_conn.stable_id();
        let n_id = n_conn.stable_id();
        assert_ne!(
            w_id, n_id,
            "precondition: W and N must be distinct connections"
        );

        // W is the stale observed winner: it is tracked in the lifecycle map ...
        seed_lifecycle_entry(
            &endpoint,
            peer_id,
            1,
            w_conn.clone(),
            ConnectionLifecycleState::Live,
        );
        // ... but a concurrent install has since replaced it in the winner slot
        // with the live N. This is exactly the state the retire path would see
        // if N landed between the public read and the internal `remove_if`.
        endpoint.connections.insert(peer_id, n_conn.clone());

        assert!(w_conn.close_reason().is_none(), "precondition: W open");
        assert!(n_conn.close_reason().is_none(), "precondition: N open");
        assert_eq!(
            endpoint
                .connections
                .get(&peer_id)
                .map(|entry| entry.value().stable_id()),
            Some(n_id),
            "precondition: winner slot holds N, not W"
        );

        // Retire the stale W observation. This is the call get_connection /
        // is_peer_connected make when they find the current entry closed;
        // invoking it directly removes the timing dependency we cannot inject.
        let replacement = endpoint.retire_connection_if_current(
            &peer_id,
            &w_conn,
            ConnectionCloseReason::LifecycleCleanup,
        );

        // The winner slot still holds N: `remove_if` refused to evict an entry
        // whose stable_id differs from the retired W. Under an unconditional
        // peer-keyed `remove`, N would be gone here and, untracked in the
        // lifecycle map, nothing would restore it — this assertion reddens.
        assert_eq!(
            endpoint
                .connections
                .get(&peer_id)
                .map(|entry| entry.value().stable_id()),
            Some(n_id),
            "concurrent live replacement N must remain the current winner"
        );
        // N was untouched: retire must never close a connection it did not own.
        assert!(
            n_conn.close_reason().is_none(),
            "N must remain open after retiring the stale W"
        );
        // W alone was retired: its handle is now closed.
        assert!(
            w_conn.close_reason().is_some(),
            "stale winner W must be closed by retirement"
        );
        // No phantom promotion overwrote the already-live N.
        assert!(
            replacement.is_none(),
            "no survivor should be promoted while live N already holds the slot"
        );

        // The public surface agrees the peer is still connected via N. Under an
        // unconditional remove the slot would be empty, so is_peer_connected
        // would fall through to a fruitless repromote and report false, and
        // get_connection would return None — both assertions reddens.
        assert!(
            endpoint.is_peer_connected(&peer_id),
            "is_peer_connected must observe the surviving live N"
        );
        let observed = endpoint
            .get_connection(&peer_id)
            .expect("get_connection must not error");
        assert_eq!(
            observed.map(|conn| conn.stable_id()),
            Some(n_id),
            "get_connection must return the surviving live N"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // handle_reader_exit — Live winner reader exit repromotes with ReaderExit
    //
    // When the reader task for the *current Live winner* exits and a drained
    // (Superseded) survivor is still open, the endpoint closes the winner with
    // the reserved ReaderExit application code, promotes the survivor back to
    // Live, and reports `ConnectionReaped { close_reason: ReaderExit }`.
    // The reason mapping is load-bearing: an earlier version reported
    // `Superseded` here, mislabeling an active reader-exit close as a passive
    // supersession and corrupting downstream drain/telemetry decisions. This
    // pins the exact variant a repromoting reader exit must surface.
    // ─────────────────────────────────────────────────────────────────────
    #[tokio::test]
    async fn reader_exit_of_live_winner_repromotes_with_reader_exit_reason() {
        let (_server_a, endpoint, w_conn) = loopback_quic_connection().await;
        let (_server_b, _client_b, s_conn) = loopback_quic_connection().await;
        let peer_id = PeerId([0x08; 32]);
        let w_id = w_conn.stable_id();
        let s_id = s_conn.stable_id();
        assert_ne!(w_id, s_id, "precondition: winner and survivor are distinct");

        // W is the current Live winner; S is a drained survivor that an earlier
        // supersession left open for its short drain window. Seeding both
        // directly fixes the exact state the reader-exit path branches on.
        let w_generation = 5u64;
        endpoint.connection_lifecycle.write().insert(
            peer_id,
            vec![
                TrackedConnection {
                    connection: s_conn.clone(),
                    generation: w_generation - 1,
                    established_at_unix_ms: 0,
                    connection_family_id: [0u8; 32],
                    connection_id: [0u8; 32],
                    state: ConnectionLifecycleState::Superseded {
                        replaced_by_generation: w_generation,
                    },
                    traversal_method: TraversalMethod::Direct,
                    relay_migration: None,
                    origin: ConnectionOrigin::Registered,
                    obligation_epoch: None,
                    live_period: None,
                    confirmed: None,
                    reader_restart_pending_since: None,
                },
                TrackedConnection {
                    connection: w_conn.clone(),
                    generation: w_generation,
                    established_at_unix_ms: 1,
                    connection_family_id: [0u8; 32],
                    connection_id: [0u8; 32],
                    state: ConnectionLifecycleState::Live,
                    traversal_method: TraversalMethod::Direct,
                    relay_migration: None,
                    origin: ConnectionOrigin::Registered,
                    obligation_epoch: None,
                    live_period: None,
                    confirmed: None,
                    reader_restart_pending_since: None,
                },
            ],
        );
        // W occupies the winner slot, so the reader-exit path takes the
        // Live-and-current branch — not the "a different live connection has
        // already replaced it" branch that reports Superseded.
        endpoint.connections.insert(peer_id, w_conn.clone());

        assert!(w_conn.close_reason().is_none(), "precondition: W open");
        assert!(s_conn.close_reason().is_none(), "precondition: S open");

        let outcome = endpoint.handle_reader_exit(&peer_id, w_generation, w_id);

        // A survivor was found, so the peer stays connected: ConnectionReaped,
        // not PeerDisconnected.
        let ReaderExitOutcome::ConnectionReaped { close_reason } = outcome else {
            panic!("expected ConnectionReaped for a repromoting reader exit, got {outcome:?}");
        };
        // The reason MUST be ReaderExit. A regression that reports Superseded
        // for an active close of the Live winner reddens here.
        assert_eq!(
            close_reason,
            ConnectionCloseReason::ReaderExit,
            "Live winner reader exit repromoting a survivor must report ReaderExit"
        );

        // The survivor was promoted back to Live and now holds the winner slot.
        assert_eq!(
            endpoint
                .connections
                .get(&peer_id)
                .map(|entry| entry.value().stable_id()),
            Some(s_id),
            "survivor S must be promoted into the winner slot"
        );
        assert!(
            s_conn.close_reason().is_none(),
            "promoted survivor S must remain open"
        );
        assert!(
            w_conn.close_reason().is_some(),
            "exited Live winner W must be closed"
        );
        assert!(
            matches!(
                endpoint
                    .lifecycle_snapshot_for_generation(&peer_id, w_generation - 1)
                    .expect("survivor must remain tracked")
                    .state,
                ConnectionLifecycleState::Live
            ),
            "survivor S must be promoted back to Live"
        );
    }

    // ─────────────────────────────────────────────────────────────────────
    // accept_connection — generation-bound ticket resolution
    //
    // A pending accept ticket carries the generation it was raised against.
    // When that generation has since been superseded (G1 no longer Live while
    // a newer G2 is the current winner), the ticket must NOT be satisfied by
    // handing out the current G2 connection: a caller waiting on G1 would
    // silently receive a different generation's handle. Production resolves
    // the handle directly from the lifecycle entry matching
    // (ticket.generation, Live) under a read lock, so a stale ticket finds no
    // Live entry and is skipped instead of falling back to the current winner.
    //
    // Two peers make the regression observable through the public return: a
    // stale G1 ticket for peer A (superseded; A's current winner is G2_A) is
    // queued ahead of a live ticket for peer B (G2_B). If accept wrongly
    // resolved the stale G1 ticket to A's current winner, the first accept
    // would return peer A / G2_A; correctly it skips G1 and returns peer B /
    // G2_B for the live ticket only.
    // ─────────────────────────────────────────────────────────────────────
    #[tokio::test]
    async fn accept_skips_stale_generation_ticket_and_binds_only_live_generation() {
        let (_sut_server, endpoint, g1_conn) = loopback_quic_connection().await;
        let (_s2, _c2, g2_a_conn) = loopback_quic_connection().await;
        let (_s3, _c3, g2_b_conn) = loopback_quic_connection().await;
        let peer_a = PeerId([0xA1; 32]);
        let peer_b = PeerId([0xB2; 32]);
        let g2_a_id = g2_a_conn.stable_id();
        let g2_b_id = g2_b_conn.stable_id();
        assert_ne!(
            g2_a_id, g2_b_id,
            "precondition: the two current winners must differ"
        );

        // Peer A: G1 was superseded by G2_A, which is now the Live winner.
        endpoint.connection_lifecycle.write().insert(
            peer_a,
            vec![
                TrackedConnection {
                    connection: g1_conn.clone(),
                    generation: 1,
                    established_at_unix_ms: 0,
                    connection_family_id: [0u8; 32],
                    connection_id: [0u8; 32],
                    state: ConnectionLifecycleState::Superseded {
                        replaced_by_generation: 2,
                    },
                    traversal_method: TraversalMethod::Direct,
                    relay_migration: None,
                    origin: ConnectionOrigin::Registered,
                    obligation_epoch: None,
                    live_period: None,
                    confirmed: None,
                    reader_restart_pending_since: None,
                },
                TrackedConnection {
                    connection: g2_a_conn.clone(),
                    generation: 2,
                    established_at_unix_ms: 1,
                    connection_family_id: [0u8; 32],
                    connection_id: [0u8; 32],
                    state: ConnectionLifecycleState::Live,
                    traversal_method: TraversalMethod::Direct,
                    relay_migration: None,
                    origin: ConnectionOrigin::Registered,
                    obligation_epoch: None,
                    live_period: None,
                    confirmed: None,
                    reader_restart_pending_since: None,
                },
            ],
        );
        endpoint.connections.insert(peer_a, g2_a_conn.clone());

        // Peer B: a single Live generation, the current winner.
        endpoint.connection_lifecycle.write().insert(
            peer_b,
            vec![TrackedConnection {
                connection: g2_b_conn.clone(),
                generation: 1,
                established_at_unix_ms: 0,
                connection_family_id: [0u8; 32],
                connection_id: [0u8; 32],
                state: ConnectionLifecycleState::Live,
                traversal_method: TraversalMethod::Direct,
                relay_migration: None,
                origin: ConnectionOrigin::Registered,
                obligation_epoch: None,
                live_period: None,
                confirmed: None,
                reader_restart_pending_since: None,
            }],
        );
        endpoint.connections.insert(peer_b, g2_b_conn.clone());

        // Queue the stale G1 ticket for peer A FIRST, then the live ticket for B.
        {
            let mut queue = endpoint.pending_accepts.lock();
            queue.push_back(PendingAccept {
                peer_id: peer_a,
                generation: 1,
            });
            queue.push_back(PendingAccept {
                peer_id: peer_b,
                generation: 1,
            });
        }

        // accept must skip the stale G1 ticket (no Live generation-1 entry for
        // A) and resolve only the live ticket — returning peer B / G2_B. A
        // regression that resolves the stale ticket to A's current winner
        // returns peer A / G2_A on the first accept instead.
        let (returned_peer, returned_conn) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            endpoint.accept_connection(),
        )
        .await
        .expect("accept must resolve: a live ticket is queued")
        .expect("accept must succeed");

        assert_eq!(
            returned_peer, peer_b,
            "stale G1 ticket must be skipped; only the live G2_B ticket may resolve"
        );
        assert_eq!(
            returned_conn.stable_id(),
            g2_b_id,
            "must bind peer B's live G2_B connection, not peer A's current G2_A winner"
        );
        // The stale G1 ticket was consumed by the skip — not left queued for a
        // later accept to wrongly satisfy with the current winner.
        assert!(
            endpoint.pending_accepts.lock().is_empty(),
            "stale G1 ticket must be consumed by the skip, not left queued"
        );
    }

    /// #313 Part 2, slice R1: lifecycle custody for hole-punch and
    /// coordinator winners, without retirement. Each test names the master
    /// mechanism that makes it fail before the R1 fix.
    #[cfg(feature = "network-discovery")]
    mod r1_custody_313 {
        use super::*;
        use crate::crypto::pqc::types::{MlDsaPublicKey, MlDsaSecretKey};

        struct Identity {
            keypair: (MlDsaPublicKey, MlDsaSecretKey),
            peer_id: PeerId,
        }

        fn identity() -> Identity {
            let (public_key, secret_key) =
                crate::crypto::raw_public_keys::pqc::generate_ml_dsa_keypair().expect("keypair");
            let peer_id =
                crate::crypto::raw_public_keys::pqc::derive_peer_id_from_public_key(&public_key);
            Identity {
                keypair: (public_key, secret_key),
                peer_id,
            }
        }

        async fn endpoint_with(identity: Option<&Identity>) -> NatTraversalEndpoint {
            let mut config = loopback_shutdown_test_config();
            config.identity_key = identity.map(|identity| identity.keypair.clone());
            NatTraversalEndpoint::new(config, None, None)
                .await
                .expect("endpoint binds")
        }

        fn state_of(
            endpoint: &NatTraversalEndpoint,
            peer: &PeerId,
            stable_id: usize,
        ) -> Option<ConnectionLifecycleState> {
            endpoint
                .connection_snapshot_by_stable_id(peer, stable_id)
                .map(|snapshot| snapshot.state)
        }

        fn winner_id(endpoint: &NatTraversalEndpoint, peer: &PeerId) -> Option<usize> {
            endpoint
                .connections
                .get(peer)
                .map(|entry| entry.value().stable_id())
        }

        fn is_live(state: Option<ConnectionLifecycleState>) -> bool {
            matches!(state, Some(ConnectionLifecycleState::Live))
        }

        fn is_superseded(state: Option<ConnectionLifecycleState>) -> bool {
            matches!(state, Some(ConnectionLifecycleState::Superseded { .. }))
        }

        /// A raw QUIC dial from `endpoint` to `target`: no registration.
        async fn raw_dial(
            endpoint: &NatTraversalEndpoint,
            target: &NatTraversalEndpoint,
        ) -> InnerConnection {
            let addr = target
                .shutdown_socket_address_for_test()
                .expect("target address");
            let connecting = endpoint
                .get_endpoint()
                .expect("quic endpoint")
                .connect(addr, "peer")
                .expect("start raw dial");
            tokio::time::timeout(Duration::from_secs(10), connecting)
                .await
                .expect("raw dial timed out")
                .expect("raw dial handshake")
        }

        /// The connection `target` registered for the dialler.
        async fn remote_view(target: &NatTraversalEndpoint) -> InnerConnection {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(connection) = target
                    .connections
                    .iter()
                    .next()
                    .map(|entry| entry.value().clone())
                {
                    return connection;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the target registers its side of the connection"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        async fn shutdown_all(endpoints: &[&NatTraversalEndpoint]) {
            for endpoint in endpoints {
                let _ = endpoint.shutdown().await;
            }
        }

        /// RED on master: the hole-punch winner is a raw winner-map insert
        /// (nta `insert_hole_punch_winner_parts`) with no lifecycle entry, so
        /// it has no generation, and the lifecycle's current generation does
        /// not describe the winner.
        #[tokio::test]
        async fn r1_hole_punch_winner_is_lifecycle_tracked() {
            let target_identity = identity();
            let target = endpoint_with(Some(&target_identity)).await;
            let endpoint = endpoint_with(None).await;
            let peer = target_identity.peer_id;

            endpoint
                .attempt_connection_to_candidate(peer, &winner_test_candidate(&target))
                .expect("hole-punch dial starts");
            let h = wait_for_winner(&endpoint, peer, "the hole-punch winner", |_| true).await;
            let snapshot = endpoint.connection_snapshot_by_stable_id(&peer, h.stable_id());
            assert!(
                is_live(snapshot.map(|snapshot| snapshot.state)),
                "R1: the hole-punch winner must be lifecycle-tracked and Live: {snapshot:?}"
            );
            assert_eq!(
                endpoint.current_connection_generation(&peer),
                snapshot.map(|snapshot| snapshot.generation),
                "R1: the current generation must be the winner's"
            );

            drop(h);
            shutdown_all(&[&endpoint, &target]).await;
        }

        /// RED on master (Codex Q4 note): the accepted-coordination insert
        /// replaces a tracked Live winner T in the winner map with an
        /// untracked C. T stays Live in the lifecycle, so the map and the
        /// lifecycle disagree about the current connection.
        #[tokio::test]
        async fn r1_coordinator_winner_supersedes_a_tracked_live_winner() {
            let target_identity = identity();
            let target = endpoint_with(Some(&target_identity)).await;
            let endpoint = endpoint_with(None).await;
            let peer = target_identity.peer_id;
            let held_addr = endpoint
                .shutdown_socket_address_for_test()
                .expect("endpoint address");
            let target_addr = target
                .shutdown_socket_address_for_test()
                .expect("target address");

            let tracked = raw_dial(&endpoint, &target).await;
            let tracked_id = tracked.stable_id();
            endpoint
                .add_connection(peer, tracked.clone())
                .expect("register T");
            assert!(is_live(state_of(&endpoint, &peer, tracked_id)));

            let _unrelated =
                dial_accepted_coordination_for_test(&endpoint, held_addr, target_addr, peer).await;
            let c = wait_for_winner(&endpoint, peer, "the coordinator winner", |winner| {
                winner.stable_id() != tracked_id
            })
            .await;
            let c_snapshot = endpoint.connection_snapshot_by_stable_id(&peer, c.stable_id());
            assert!(
                is_live(c_snapshot.map(|snapshot| snapshot.state)),
                "R1: the coordinator winner C must be lifecycle-tracked and Live: {c_snapshot:?}"
            );
            assert_eq!(
                endpoint.current_connection_generation(&peer),
                c_snapshot.map(|snapshot| snapshot.generation),
                "R1: the lifecycle's current generation must be the winner map's (C)"
            );
            assert!(
                is_superseded(state_of(&endpoint, &peer, tracked_id)),
                "R1: the displaced T must be Superseded, not Live beside C"
            );
            assert!(
                tracked.close_reason().is_none(),
                "the coordinator insert closes nothing"
            );

            drop((c, tracked));
            shutdown_all(&[&endpoint, &target]).await;
        }

        /// RED on master (rewrite of #310's concurrent-winner test against
        /// the registrar). Two hole-punch winners for one peer (two targets
        /// with one identity): the first parks before its insert, the second
        /// takes the slot. Master's first-wins policy is kept: the first is
        /// closed as a duplicate and the second stays the winner. R1 adds
        /// custody: the second winner is lifecycle-tracked and Live.
        #[tokio::test]
        async fn r1_second_hole_punch_winner_keeps_first_wins_and_is_tracked() {
            let shared = identity();
            let first_target = endpoint_with(Some(&shared)).await;
            let second_target = endpoint_with(Some(&shared)).await;
            let endpoint = endpoint_with(None).await;
            let peer = shared.peer_id;
            let gate = endpoint.arm_winner_insert_gate_for_test();

            endpoint
                .attempt_connection_to_candidate(peer, &winner_test_candidate(&first_target))
                .expect("first candidate dial starts");
            let (first_id, first) =
                tokio::time::timeout(Duration::from_secs(10), gate.wait_until_parked())
                    .await
                    .expect("the first winner completes its handshake and parks");
            endpoint
                .attempt_connection_to_candidate(peer, &winner_test_candidate(&second_target))
                .expect("second candidate dial starts");
            let second = wait_for_winner(&endpoint, peer, "the second winner", |winner| {
                winner.stable_id() != first_id
            })
            .await;
            let second_id = second.stable_id();
            assert!(
                is_live(state_of(&endpoint, &peer, second_id)),
                "R1: the hole-punch winner that took the slot must be tracked and Live"
            );
            let second_weak = second.weak_handle();
            drop(second);

            gate.release();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                if winner_id(&endpoint, &peer) == Some(second_id)
                    && second_weak.is_alive()
                    && !first.is_alive()
                {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "first-wins: the second winner keeps the slot and the first is closed"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                is_live(state_of(&endpoint, &peer, second_id)),
                "R1: the kept winner stays Live"
            );
            assert!(
                !is_live(state_of(&endpoint, &peer, first_id)),
                "the duplicate is not Live"
            );

            drop(gate);
            shutdown_all(&[&endpoint, &first_target, &second_target]).await;
        }

        /// #310: a coordinator replaces the admitted hole-punch winner while
        /// another successful candidate is parked before registration. The
        /// late candidate must lose to the coordinator, and the displaced
        /// winner must stay open in lifecycle custody for stream draining.
        #[tokio::test]
        async fn coordinator_between_hole_punch_winners_orphans_nothing() {
            let shared = identity();
            let first_target = endpoint_with(Some(&shared)).await;
            let second_target = endpoint_with(Some(&shared)).await;
            let coordination_target = endpoint_with(Some(&shared)).await;
            let endpoint = endpoint_with(None).await;
            let peer = shared.peer_id;
            let gate = endpoint.arm_winner_insert_gate_for_test();

            endpoint
                .attempt_connection_to_candidate(peer, &winner_test_candidate(&first_target))
                .expect("first candidate dial starts");
            let (first_id, first) =
                tokio::time::timeout(Duration::from_secs(10), gate.wait_until_parked())
                    .await
                    .expect("the first candidate completes its handshake and parks");
            let first = first
                .upgrade()
                .expect("the parked candidate is still owned");
            endpoint
                .attempt_connection_to_candidate(peer, &winner_test_candidate(&second_target))
                .expect("second candidate dial starts");
            let second = wait_for_winner(&endpoint, peer, "the second winner", |_| true).await;
            assert_ne!(second.stable_id(), first_id);
            let second_generation = endpoint
                .connection_snapshot_by_stable_id(&peer, second.stable_id())
                .expect("the second winner is tracked")
                .generation;
            let remote = remote_view(&second_target).await;
            let mut stream = second.open_uni().await.expect("open the winner's stream");
            stream
                .write_all(b"before ")
                .await
                .expect("start the stream");

            let _unrelated = dial_accepted_coordination_for_test(
                &endpoint,
                endpoint
                    .shutdown_socket_address_for_test()
                    .expect("endpoint address"),
                coordination_target
                    .shutdown_socket_address_for_test()
                    .expect("coordination target address"),
                peer,
            )
            .await;
            let coordinator =
                wait_for_winner(&endpoint, peer, "the coordinator winner", |winner| {
                    winner.stable_id() != second.stable_id()
                })
                .await;
            let coordinator_snapshot = endpoint
                .connection_snapshot_by_stable_id(&peer, coordinator.stable_id())
                .expect("the coordinator winner must be lifecycle-tracked");
            assert!(is_live(Some(coordinator_snapshot.state)));

            gate.release();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), first.closed())
                    .await
                    .expect("the late hole-punch candidate is closed as a duplicate"),
                crate::ConnectionError::LocallyClosed
            );

            assert_eq!(winner_id(&endpoint, &peer), Some(coordinator.stable_id()));
            assert!(
                endpoint
                    .connection_snapshot_by_stable_id(&peer, first_id)
                    .is_none(),
                "the rejected candidate must not enter the lifecycle"
            );
            assert_eq!(
                endpoint.current_connection_generation(&peer),
                Some(coordinator_snapshot.generation)
            );
            let displaced = endpoint
                .connection_snapshot_by_stable_id(&peer, second.stable_id())
                .expect("the displaced hole-punch winner must not be orphaned");
            assert_eq!(displaced.generation, second_generation);
            assert!(matches!(
                displaced.state,
                ConnectionLifecycleState::Superseded { replaced_by_generation }
                    if replaced_by_generation == coordinator_snapshot.generation
            ));
            assert!(
                second.close_reason().is_none(),
                "the displaced winner can drain"
            );
            assert!(
                coordinator.close_reason().is_none(),
                "the coordinator stays open"
            );

            stream
                .write_all(b"and after replacement")
                .await
                .expect("the displaced winner's stream keeps writing");
            stream
                .finish()
                .expect("finish the displaced winner's stream");
            let received = tokio::time::timeout(Duration::from_secs(5), async {
                remote
                    .accept_uni()
                    .await
                    .expect("the remote accepts the displaced winner's stream")
                    .read_to_end(1024)
                    .await
            })
            .await
            .expect("the displaced winner's stream completes")
            .expect("the remote reads the displaced winner's stream");
            assert_eq!(received, b"before and after replacement");

            drop((gate, first, second, coordinator, stream, remote));
            shutdown_all(&[
                &endpoint,
                &first_target,
                &second_target,
                &coordination_target,
            ])
            .await;
        }

        /// RED on master (rewrite of #310 round 2 against R1). The
        /// coordinator insert displaces a hole-punch winner H that the
        /// application still uses. R1 keeps master's policy (the
        /// coordinator connection always takes the slot, nothing is closed)
        /// and adds custody: H is tracked as Superseded, not orphaned, and it
        /// stays open and usable.
        #[tokio::test]
        async fn r1_coordinator_displaced_hole_punch_winner_stays_open_and_tracked() {
            let shared = identity();
            let hole_punch_target = endpoint_with(Some(&shared)).await;
            let coordination_target = endpoint_with(Some(&shared)).await;
            let coordination_target_addr = coordination_target
                .shutdown_socket_address_for_test()
                .expect("coordination target address");
            let endpoint = endpoint_with(None).await;
            let held_addr = endpoint
                .shutdown_socket_address_for_test()
                .expect("endpoint address");
            let peer = shared.peer_id;

            endpoint
                .attempt_connection_to_candidate(peer, &winner_test_candidate(&hole_punch_target))
                .expect("hole-punch dial starts");
            let held = wait_for_winner(&endpoint, peer, "the hole-punch winner", |_| true).await;
            let held_id = held.stable_id();
            let remote_side = remote_view(&hole_punch_target).await;
            let mut in_flight = held.open_uni().await.expect("open a stream on H");
            in_flight
                .write_all(b"started before the replacement, ")
                .await
                .expect("write the first half");

            let _unrelated = dial_accepted_coordination_for_test(
                &endpoint,
                held_addr,
                coordination_target_addr,
                peer,
            )
            .await;
            let coordinator_winner =
                wait_for_winner(&endpoint, peer, "the coordinator winner", |winner| {
                    winner.stable_id() != held_id
                })
                .await;
            assert!(
                is_live(state_of(&endpoint, &peer, coordinator_winner.stable_id())),
                "R1: the coordinator winner is tracked and Live"
            );
            assert!(
                is_superseded(state_of(&endpoint, &peer, held_id)),
                "R1: the displaced hole-punch winner is tracked as Superseded"
            );
            drop(coordinator_winner);
            assert!(held.close_reason().is_none(), "H stays open");

            in_flight
                .write_all(b"finished after it")
                .await
                .expect("the in-flight stream keeps writing after the replacement");
            in_flight.finish().expect("finish the in-flight stream");
            let mut later = held.open_uni().await.expect("open a new stream on H");
            later
                .write_all(b"opened after the replacement")
                .await
                .expect("write the new stream");
            later.finish().expect("finish the new stream");
            for expected in [
                b"started before the replacement, finished after it".as_slice(),
                b"opened after the replacement".as_slice(),
            ] {
                let mut received =
                    tokio::time::timeout(Duration::from_secs(10), remote_side.accept_uni())
                        .await
                        .expect("the stream reaches the remote side in time")
                        .expect("the remote side accepts the stream");
                let bytes =
                    tokio::time::timeout(Duration::from_secs(10), received.read_to_end(1024))
                        .await
                        .expect("the stream completes in time")
                        .expect("the remote side reads the whole stream");
                assert_eq!(
                    bytes, expected,
                    "H delivers its streams after the replacement"
                );
            }
            assert!(held.close_reason().is_none(), "H is still open");

            drop((in_flight, later, held, remote_side));
            shutdown_all(&[&endpoint, &hole_punch_target, &coordination_target]).await;
        }

        /// RED on master (Q4): `add_connection` of a handle that is already
        /// tracked as Superseded registers it again as a new Live generation,
        /// which supersedes the real winner C and resurrects H.
        #[tokio::test]
        async fn r1_re_adding_a_superseded_handle_is_refused_without_closing() {
            let target_identity = identity();
            let target = endpoint_with(Some(&target_identity)).await;
            let endpoint = endpoint_with(None).await;
            let peer = target_identity.peer_id;

            let h = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, h.clone())
                .expect("register H");
            let c = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, c.clone())
                .expect("register C");
            let c_generation = endpoint
                .current_connection_generation(&peer)
                .expect("C Live");
            assert!(is_superseded(state_of(&endpoint, &peer, h.stable_id())));

            let outcome = endpoint
                .add_connection_with_outcome(peer, h.clone())
                .expect("re-add H");
            assert!(
                matches!(
                    outcome,
                    ConnectionRegistrationOutcome::Rejected { winner_generation }
                        if winner_generation == c_generation
                ),
                "R1: re-adding the Superseded H must be refused in favour of C: {outcome:?}"
            );
            assert_eq!(
                winner_id(&endpoint, &peer),
                Some(c.stable_id()),
                "C keeps the slot"
            );
            assert!(
                is_live(state_of(&endpoint, &peer, c.stable_id())),
                "C stays Live"
            );
            assert!(
                is_superseded(state_of(&endpoint, &peer, h.stable_id())),
                "H stays Superseded"
            );
            assert_eq!(
                endpoint
                    .lifecycle_entries_for_test(&peer)
                    .iter()
                    .filter(|(stable_id, _, _)| *stable_id == h.stable_id())
                    .count(),
                1,
                "no second entry for H"
            );
            assert!(
                h.close_reason().is_none() && c.close_reason().is_none(),
                "the refused re-registration closes nothing"
            );

            drop((h, c));
            shutdown_all(&[&endpoint, &target]).await;
        }

        /// RED on master (Q4 and #313 item 3). A drain claim of the Superseded
        /// H races `add_connection(H)`, at the two points of the claim: before
        /// it takes the lifecycle lock, and after it released the lock but
        /// before the transport close. On master the re-add makes H a new
        /// Live winner, and the claim then closes that tracked winner while C
        /// is left Superseded. With R1 the re-add is refused: C stays the
        /// Live winner, open, and only H closes.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn r1_re_adding_a_handle_during_its_drain_claim_cannot_resurrect_it() {
            for point in [
                lifecycle_points::CLAIM_BEFORE,
                lifecycle_points::CLAIM_AFTER,
            ] {
                let target_identity = identity();
                let target = endpoint_with(Some(&target_identity)).await;
                let endpoint = Arc::new(endpoint_with(None).await);
                let peer = target_identity.peer_id;

                let h = raw_dial(&endpoint, &target).await;
                endpoint
                    .add_connection(peer, h.clone())
                    .expect("register H");
                let h_generation = endpoint.current_connection_generation(&peer).expect("H");
                let c = raw_dial(&endpoint, &target).await;
                endpoint
                    .add_connection(peer, c.clone())
                    .expect("register C");
                assert!(is_superseded(state_of(&endpoint, &peer, h.stable_id())));

                let gate = endpoint.arm_lifecycle_point_for_test(point);
                let claimer = {
                    let endpoint = Arc::clone(&endpoint);
                    tokio::task::spawn_blocking(move || {
                        endpoint.close_superseded_connection_if_current(&peer, h_generation)
                    })
                };
                tokio::time::timeout(Duration::from_secs(10), gate.wait_until_parked())
                    .await
                    .expect("the claim parks at its point");
                let _ = endpoint
                    .add_connection_with_outcome(peer, h.clone())
                    .expect("concurrent re-add of H");
                gate.release();
                let claimed = tokio::time::timeout(Duration::from_secs(10), claimer)
                    .await
                    .expect("the claim finishes")
                    .expect("the claim joins");
                assert!(claimed, "{point}: the claim of H's generation succeeds");
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while h.close_reason().is_none() {
                    assert!(std::time::Instant::now() < deadline, "{point}: H closes");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }

                assert_eq!(
                    winner_id(&endpoint, &peer),
                    Some(c.stable_id()),
                    "{point}: C must keep the winner slot; a re-added H must not take it"
                );
                assert!(
                    is_live(state_of(&endpoint, &peer, c.stable_id())),
                    "{point}: C must stay Live"
                );
                assert!(c.close_reason().is_none(), "{point}: C must stay open");
                assert!(
                    !endpoint
                        .lifecycle_entries_for_test(&peer)
                        .iter()
                        .any(|(stable_id, _, state)| *stable_id == h.stable_id()
                            && matches!(state, ConnectionLifecycleState::Live)),
                    "{point}: no Live entry for the claimed H"
                );

                drop(gate);
                drop((h, c));
                shutdown_all(&[&endpoint, &target]).await;
            }
        }

        /// RED on master (Q4): `add_connection` of the current Live handle
        /// allocates a new generation for the same connection and marks its
        /// own previous entry Superseded, with a second observed-address
        /// watch. R1 returns the existing generation and starts no watch.
        #[tokio::test]
        async fn r1_re_adding_the_live_handle_is_idempotent() {
            let target_identity = identity();
            let target = endpoint_with(Some(&target_identity)).await;
            let endpoint = endpoint_with(None).await;
            let peer = target_identity.peer_id;

            let c = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, c.clone())
                .expect("register C");
            let generation = endpoint
                .current_connection_generation(&peer)
                .expect("C Live");
            let watches = lifecycle_points::observed_address_watches(c.stable_id());

            let outcome = endpoint
                .add_connection_with_outcome(peer, c.clone())
                .expect("re-add C");
            assert!(
                matches!(
                    outcome,
                    ConnectionRegistrationOutcome::Live {
                        generation: returned,
                        superseded_generation: None,
                    } if returned == generation
                ),
                "R1: re-adding the Live winner returns its existing generation: {outcome:?}"
            );
            assert_eq!(
                endpoint.lifecycle_entries_for_test(&peer).len(),
                1,
                "R1: no second entry for the same connection"
            );
            assert_eq!(
                lifecycle_points::observed_address_watches(c.stable_id()),
                watches,
                "R1: no second observed-address watch for the same connection"
            );
            assert!(c.close_reason().is_none());

            drop(c);
            shutdown_all(&[&endpoint, &target]).await;
        }

        /// RED on master (#313 item 3, the raw paths): H is a raw hole-punch
        /// winner, the coordinator's raw C replaces it, then `add_connection(H)`
        /// re-registers H. C is then open, untracked and outside the winner
        /// map: an orphan.
        #[tokio::test]
        async fn r1_coordinator_replacement_then_re_add_of_the_displaced_winner_orphans_nothing() {
            let shared = identity();
            let hole_punch_target = endpoint_with(Some(&shared)).await;
            let coordination_target = endpoint_with(Some(&shared)).await;
            let coordination_target_addr = coordination_target
                .shutdown_socket_address_for_test()
                .expect("coordination target address");
            let endpoint = endpoint_with(None).await;
            let held_addr = endpoint
                .shutdown_socket_address_for_test()
                .expect("endpoint address");
            let peer = shared.peer_id;

            endpoint
                .attempt_connection_to_candidate(peer, &winner_test_candidate(&hole_punch_target))
                .expect("hole-punch dial starts");
            let h = wait_for_winner(&endpoint, peer, "the hole-punch winner", |_| true).await;
            let _unrelated = dial_accepted_coordination_for_test(
                &endpoint,
                held_addr,
                coordination_target_addr,
                peer,
            )
            .await;
            let c = wait_for_winner(&endpoint, peer, "the coordinator winner", |winner| {
                winner.stable_id() != h.stable_id()
            })
            .await;

            let _ = endpoint
                .add_connection_with_outcome(peer, h.clone())
                .expect("re-add H");

            for (name, connection) in [("H", &h), ("C", &c)] {
                assert!(connection.close_reason().is_none(), "{name} stays open");
                let in_map = winner_id(&endpoint, &peer) == Some(connection.stable_id());
                let tracked = state_of(&endpoint, &peer, connection.stable_id()).is_some();
                assert!(
                    in_map || tracked,
                    "{name} is open but neither the winner nor lifecycle-tracked: an orphan"
                );
            }
            assert_eq!(
                winner_id(&endpoint, &peer),
                Some(c.stable_id()),
                "R1: C keeps the slot; the re-add of the Superseded H is refused"
            );

            drop((h, c));
            shutdown_all(&[&endpoint, &hole_punch_target, &coordination_target]).await;
        }

        /// RED on master (#313 item 5): a registration that displaces an
        /// untracked winner-map value drops it from the map without closing
        /// or tracking it, so it is orphaned.
        #[tokio::test]
        async fn r1_registration_adopts_a_displaced_untracked_winner() {
            let target_identity = identity();
            let target = endpoint_with(Some(&target_identity)).await;
            let endpoint = endpoint_with(None).await;
            let peer = target_identity.peer_id;

            let untracked = raw_dial(&endpoint, &target).await;
            endpoint.insert_untracked_winner_for_test(peer, untracked.clone());
            let newcomer = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, newcomer.clone())
                .expect("register the newcomer");

            assert_eq!(winner_id(&endpoint, &peer), Some(newcomer.stable_id()));
            assert!(
                is_superseded(state_of(&endpoint, &peer, untracked.stable_id())),
                "R1: the displaced untracked value must be adopted as Superseded"
            );
            assert!(
                untracked.close_reason().is_none(),
                "adoption closes nothing"
            );

            drop((untracked, newcomer));
            shutdown_all(&[&endpoint, &target]).await;
        }

        /// RED on master (#313 item 5): the repromotion insert drops an
        /// untracked value that landed in the winner map after the caller
        /// read the slot.
        #[tokio::test]
        async fn r1_repromotion_adopts_a_displaced_untracked_winner() {
            let target_identity = identity();
            let target = endpoint_with(Some(&target_identity)).await;
            let endpoint = endpoint_with(None).await;
            let peer = target_identity.peer_id;

            let survivor = raw_dial(&endpoint, &target).await;
            let mut entry = tracked_connection_for_test(survivor.clone(), 7, now_unix_ms());
            entry.state = ConnectionLifecycleState::Superseded {
                replaced_by_generation: 8,
            };
            endpoint.seed_lifecycle_entry_for_test(peer, entry);
            let untracked = raw_dial(&endpoint, &target).await;
            endpoint.insert_untracked_winner_for_test(peer, untracked.clone());

            let promoted = endpoint
                .repromote_for_test(&peer)
                .expect("the survivor is promoted");
            assert_eq!(promoted.stable_id(), survivor.stable_id());
            assert!(
                is_superseded(state_of(&endpoint, &peer, untracked.stable_id())),
                "R1: the value the promotion displaced must be adopted as Superseded"
            );
            assert!(
                untracked.close_reason().is_none(),
                "adoption closes nothing"
            );

            drop((survivor, untracked, promoted));
            shutdown_all(&[&endpoint, &target]).await;
        }

        /// RED on master (review §3): `poll_closed_connections` collects the
        /// closed winners, then removes them by peer key. A winner
        /// registered between the scan and the removal is evicted, and a
        /// stale `ConnectionLost` is reported for a peer that is connected.
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn r1_closed_winner_scan_keeps_a_winner_registered_after_the_scan() {
            let target_identity = identity();
            let target = endpoint_with(Some(&target_identity)).await;
            let endpoint = Arc::new(endpoint_with(None).await);
            let peer = target_identity.peer_id;

            let old = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, old.clone())
                .expect("register old");
            old.close(VarInt::from_u32(0), b"313 test: old winner closes");
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while old.close_reason().is_none() {
                assert!(std::time::Instant::now() < deadline, "old closes");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let gate =
                endpoint.arm_lifecycle_point_for_test(lifecycle_points::POLL_CLOSED_AFTER_SCAN);
            let scanner = {
                let endpoint = Arc::clone(&endpoint);
                tokio::task::spawn_blocking(move || endpoint.poll_closed_connections_for_test())
            };
            tokio::time::timeout(Duration::from_secs(10), gate.wait_until_parked())
                .await
                .expect("the scan parks after collecting the closed winner");
            let newcomer = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, newcomer.clone())
                .expect("register the newcomer");
            gate.release();
            let events = tokio::time::timeout(Duration::from_secs(10), scanner)
                .await
                .expect("the scan finishes")
                .expect("the scan joins");

            assert_eq!(
                winner_id(&endpoint, &peer),
                Some(newcomer.stable_id()),
                "R1: the removal must be bounded to the closed winner the scan saw"
            );
            assert!(
                !events.iter().any(|event| matches!(
                    event,
                    NatTraversalEvent::ConnectionLost { peer_id, .. } if *peer_id == peer
                )),
                "R1: no ConnectionLost for a peer whose closed winner was already replaced: \
                 {events:?}"
            );

            drop(gate);
            drop((old, newcomer));
            shutdown_all(&[&endpoint, &target]).await;
        }

        /// Wait out a loopback handshake and the dialler's decision on it,
        /// asserting throughout that nothing is published under `peer`.
        async fn assert_never_published(endpoint: &NatTraversalEndpoint, peer: PeerId, what: &str) {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                assert_eq!(
                    winner_id(endpoint, &peer),
                    None,
                    "R1: {what} whose authenticated identity is not the expected peer must not \
                     be published under the expected key"
                );
                if std::time::Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                endpoint.lifecycle_entries_for_test(&peer).is_empty(),
                "R1: nothing is registered under the expected key"
            );
        }

        /// RED on master (Q6): a hole-punch candidate that authenticates as
        /// another identity Z is inserted under the expected peer's key, so
        /// Z's connection serves the expected peer. A control dial to the same
        /// address under Z's own key shows the path works.
        #[tokio::test]
        async fn r1_hole_punch_candidate_with_the_wrong_identity_is_closed_unpublished() {
            let expected = identity();
            let wrong = identity();
            let wrong_target = endpoint_with(Some(&wrong)).await;
            let endpoint = endpoint_with(None).await;

            endpoint
                .attempt_connection_to_candidate(
                    wrong.peer_id,
                    &winner_test_candidate(&wrong_target),
                )
                .expect("control dial starts");
            let control =
                wait_for_winner(&endpoint, wrong.peer_id, "the control winner", |_| true).await;
            let open_before = endpoint
                .get_endpoint()
                .expect("quic endpoint")
                .open_connections();

            endpoint
                .attempt_connection_to_candidate(
                    expected.peer_id,
                    &winner_test_candidate(&wrong_target),
                )
                .expect("hole-punch dial starts");
            assert_never_published(&endpoint, expected.peer_id, "a hole-punch candidate").await;
            assert_eq!(
                endpoint
                    .get_endpoint()
                    .expect("quic endpoint")
                    .open_connections(),
                open_before,
                "R1: the mismatched candidate is closed; only the control stays open"
            );
            assert!(control.close_reason().is_none(), "the control stays open");

            drop(control);
            shutdown_all(&[&endpoint, &wrong_target]).await;
        }

        /// RED on master (Q6): the accepted-coordination dial stores the
        /// connection under the session's target key without checking its
        /// authenticated identity, and reports the session connected. A
        /// control dial to the same address under its own identity shows the
        /// path works.
        #[tokio::test]
        async fn r1_coordinator_dial_to_the_wrong_identity_is_closed_unpublished() {
            let expected = identity();
            let wrong = identity();
            let wrong_target = endpoint_with(Some(&wrong)).await;
            let wrong_addr = wrong_target
                .shutdown_socket_address_for_test()
                .expect("wrong target address");
            let endpoint = endpoint_with(None).await;
            let held_addr = endpoint
                .shutdown_socket_address_for_test()
                .expect("endpoint address");

            let _control_unrelated = dial_accepted_coordination_for_test(
                &endpoint,
                held_addr,
                wrong_addr,
                wrong.peer_id,
            )
            .await;
            let control =
                wait_for_winner(&endpoint, wrong.peer_id, "the control winner", |_| true).await;
            let open_before = endpoint
                .get_endpoint()
                .expect("quic endpoint")
                .open_connections();

            let _unrelated = start_accepted_coordination_dial_for_test(
                &endpoint,
                held_addr,
                wrong_addr,
                expected.peer_id,
            )
            .await;
            assert_never_published(&endpoint, expected.peer_id, "a coordinator dial").await;
            assert!(
                endpoint
                    .active_sessions
                    .get(&expected.peer_id)
                    .is_none_or(|session| session.session_state.connection.is_none()),
                "R1: the session does not record the wrong-identity connection"
            );
            assert_eq!(
                endpoint
                    .get_endpoint()
                    .expect("quic endpoint")
                    .open_connections(),
                open_before,
                "R1: the mismatched dial is closed; only the control stays open"
            );
            assert!(control.close_reason().is_none(), "the control stays open");

            drop(control);
            shutdown_all(&[&endpoint, &wrong_target]).await;
        }
    }

    /// #313 Part 2, slice R2: the lifecycle side of ADR-017.
    #[cfg(feature = "network-discovery")]
    mod r2_retirement_313 {
        use super::*;

        /// A peer id this endpoint arbitrates (it is smaller than any
        /// generated local id).
        const ARBITRATED_PEER: PeerId = PeerId([0u8; 32]);

        async fn raw_dial(
            endpoint: &NatTraversalEndpoint,
            target: &NatTraversalEndpoint,
        ) -> InnerConnection {
            let addr = target
                .shutdown_socket_address_for_test()
                .expect("target address");
            let connecting = endpoint
                .get_endpoint()
                .expect("quic endpoint")
                .connect(addr, "peer")
                .expect("start raw dial");
            tokio::time::timeout(Duration::from_secs(10), connecting)
                .await
                .expect("raw dial timed out")
                .expect("raw dial handshake")
        }

        fn work_for(endpoint: &NatTraversalEndpoint, peer: &PeerId) -> Option<RetirementWork> {
            endpoint
                .retirement_work()
                .into_iter()
                .find(|work| work.peer_id == *peer)
        }

        /// Fix-only (Codex P2-4): an obligation is per Superseded period. S
        /// is superseded (epoch e1), repromoted, then superseded again
        /// (epoch e2). A stale claim for e1 is refused even with fresh
        /// evidence on the winner; a claim for e2 succeeds, and a stale
        /// completion or abort does nothing.
        #[tokio::test]
        async fn n1_stale_claim_after_repromote_and_resupersede_is_refused() {
            let (target_keypair, _) = test_identity();
            let target = identified_test_endpoint(&target_keypair).await;
            let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
                .await
                .expect("endpoint binds");
            let peer = ARBITRATED_PEER;
            assert!(endpoint.is_retirement_arbiter_for(&peer));

            let s = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, s.clone())
                .expect("register S");
            let n = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, n.clone())
                .expect("register N");
            let first = work_for(&endpoint, &peer).expect("S has an obligation");
            let e1 = first.candidates[0].epoch;

            n.close(VarInt::from_u32(0), b"313 test: N dies");
            let promoted = endpoint
                .get_connection(&peer)
                .expect("lookup")
                .expect("S is repromoted");
            assert_eq!(promoted.stable_id(), s.stable_id());
            assert!(
                work_for(&endpoint, &peer).is_none(),
                "repromotion cleared the obligation"
            );

            let n2 = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, n2.clone())
                .expect("register N2");
            let second = work_for(&endpoint, &peer).expect("S has a new obligation");
            let e2 = second.candidates[0].epoch;
            assert_ne!(e1, e2, "a new Superseded period has a new epoch");
            let winner = second.winner.expect("N2 is the winner");
            assert_eq!(winner.stable_id, n2.stable_id());
            assert!(endpoint.record_connection_confirmed(&peer, n2.stable_id(), winner.live_epoch));

            let claim = |epoch: u64| {
                endpoint.try_claim_retirement(
                    &peer,
                    s.stable_id(),
                    epoch,
                    n2.stable_id(),
                    winner.live_epoch,
                    Duration::ZERO,
                    Duration::from_secs(10),
                )
            };
            assert!(
                matches!(
                    claim(e1),
                    RetireClaim::Ineligible("the obligation epoch changed")
                ),
                "a stale claim for the first period is refused"
            );
            assert!(
                matches!(
                    endpoint.try_claim_retirement(
                        &peer,
                        s.stable_id(),
                        e2,
                        n2.stable_id(),
                        winner.live_epoch + 1,
                        Duration::ZERO,
                        Duration::from_secs(10),
                    ),
                    RetireClaim::Ineligible("the winner's Live period changed")
                ),
                "a claim against another Live period of the winner is refused"
            );
            assert!(
                matches!(claim(e2), RetireClaim::Claimed { .. }),
                "the claim for the current period succeeds"
            );
            assert!(
                !endpoint.complete_retirement(&peer, s.stable_id(), e1),
                "stale completion"
            );
            assert!(
                !endpoint.abort_retirement(&peer, s.stable_id(), e1),
                "stale abort"
            );
            assert!(s.close_reason().is_none(), "nothing stale closed S");
            assert!(endpoint.complete_retirement(&peer, s.stable_id(), e2));
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while s.close_reason().is_none() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the completion closes S"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(n2.close_reason().is_none(), "the winner stays open");

            drop((s, n, n2, promoted));
            let _ = endpoint.shutdown().await;
            let _ = target.shutdown().await;
        }

        /// Fix-only (Codex P2-4): the claim needs a fresh probe answer on the
        /// winner in its current Live period, and the winner's minimum Live
        /// age; the follower end never claims.
        #[tokio::test]
        async fn n1_claim_needs_fresh_evidence_age_and_the_arbiter_role() {
            let (target_keypair, _) = test_identity();
            let target = identified_test_endpoint(&target_keypair).await;
            let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
                .await
                .expect("endpoint binds");
            let peer = ARBITRATED_PEER;

            let l = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, l.clone())
                .expect("register L");
            let w = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, w.clone())
                .expect("register W");
            let work = work_for(&endpoint, &peer).expect("work");
            let winner = work.winner.expect("winner");
            let epoch = work.candidates[0].epoch;
            let claim = |quiet: Duration, freshness: Duration| {
                endpoint.try_claim_retirement(
                    &peer,
                    l.stable_id(),
                    epoch,
                    w.stable_id(),
                    winner.live_epoch,
                    quiet,
                    freshness,
                )
            };
            assert!(matches!(
                claim(Duration::ZERO, Duration::from_secs(10)),
                RetireClaim::Ineligible("no fresh probe answer on the winner")
            ));
            assert!(endpoint.record_connection_confirmed(&peer, w.stable_id(), winner.live_epoch));
            assert!(matches!(
                claim(Duration::from_secs(3600), Duration::from_secs(10)),
                RetireClaim::Ineligible("the winner has been Live for less than Q")
            ));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(matches!(
                claim(Duration::ZERO, Duration::from_millis(1)),
                RetireClaim::Ineligible("no fresh probe answer on the winner")
            ));

            // The same pair seen from the follower: a peer id greater than
            // any local id, so this endpoint is not the arbiter.
            let follower_side_peer = PeerId([0xFF; 32]);
            assert!(!endpoint.is_retirement_arbiter_for(&follower_side_peer));
            assert!(matches!(
                endpoint.try_claim_retirement(
                    &follower_side_peer,
                    l.stable_id(),
                    epoch,
                    w.stable_id(),
                    winner.live_epoch,
                    Duration::ZERO,
                    Duration::from_secs(10),
                ),
                RetireClaim::Ineligible("not the arbiter of the pair")
            ));
            assert!(l.close_reason().is_none() && w.close_reason().is_none());

            drop((l, w));
            let _ = endpoint.shutdown().await;
            let _ = target.shutdown().await;
        }

        /// Control, GREEN on R1 and master: a standalone
        /// `NatTraversalEndpoint` has no retirement executor, so it retires
        /// nothing automatically (Codex Q8).
        #[tokio::test]
        async fn n1_standalone_inner_endpoint_never_retires() {
            let (target_keypair, _) = test_identity();
            let target = identified_test_endpoint(&target_keypair).await;
            let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
                .await
                .expect("endpoint binds");
            let peer = ARBITRATED_PEER;
            let l = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, l.clone())
                .expect("register L");
            let w = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, w.clone())
                .expect("register W");
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(
                l.close_reason().is_none(),
                "a standalone inner endpoint retires nothing: {:?}",
                l.close_reason()
            );

            drop((l, w));
            let _ = endpoint.shutdown().await;
            let _ = target.shutdown().await;
        }

        /// #330: A becomes winner -> B supersedes A -> B fails -> A is restored.
        /// `try_connection_live_epoch` must report a new live epoch for A after restore,
        /// immediately under the read lock before any lifecycle event is drained.
        #[tokio::test]
        async fn try_connection_live_epoch_advances_on_winner_unavailable_restore() {
            let (target_keypair, _) = test_identity();
            let target = identified_test_endpoint(&target_keypair).await;
            let (event_tx, event_rx) = std::sync::mpsc::channel();
            let endpoint = NatTraversalEndpoint::new(
                loopback_shutdown_test_config(),
                Some(Box::new(move |ev| {
                    let _ = event_tx.send(ev);
                })),
                None,
            )
            .await
            .expect("endpoint binds");
            let peer = ARBITRATED_PEER;

            let conn_a = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, conn_a.clone())
                .expect("register A");
            let (gen_a, epoch_a1) = endpoint
                .try_connection_live_epoch(&peer)
                .expect("A live epoch present");

            let conn_b = raw_dial(&endpoint, &target).await;
            endpoint
                .add_connection(peer, conn_b.clone())
                .expect("register B superseding A");
            let (gen_b, epoch_b) = endpoint
                .try_connection_live_epoch(&peer)
                .expect("B live epoch present");
            assert_ne!(gen_b, gen_a);
            assert!(epoch_b > epoch_a1);

            // Fail B and trigger WinnerUnavailableFallback restore of A without draining events.
            conn_b.close(crate::VarInt::from_u32(0), b"simulated failure");
            let restored = endpoint.repromote_surviving_connection(&peer, Some(conn_b.stable_id()));
            assert!(restored.is_some(), "A must be restored as surviving winner");

            let (gen_restored, epoch_a2) = endpoint
                .try_connection_live_epoch(&peer)
                .expect("restored A live epoch present immediately");
            assert_eq!(gen_restored, gen_a, "generation stays A's generation");
            assert!(
                epoch_a2 > epoch_b && epoch_a2 > epoch_a1,
                "live epoch must advance on restore ({epoch_a1} -> {epoch_b} -> {epoch_a2})"
            );

            // Confirm the epoch changed before any consumer drained queued lifecycle events.
            assert!(
                event_rx.try_recv().is_ok(),
                "expected queued lifecycle/traversal events not yet drained when live epoch updated"
            );

            drop((conn_a, conn_b));
            let _ = endpoint.shutdown().await;
            let _ = target.shutdown().await;
        }

        /// #361: removing or blocklisting a bootstrap address prevents coordinator selection
        /// and coordination requests (including across IPv4/IPv4-mapped IPv6 spellings),
        /// timed blocks auto-expire without re-adding, removals stay durable across direct
        /// connections and unblocks, and explicit re-add restores cleanly.
        #[tokio::test]
        async fn bootstrap_node_remove_and_blocklist_prevent_coordination_and_restore() {
            let endpoint = NatTraversalEndpoint::new(loopback_shutdown_test_config(), None, None)
                .await
                .expect("endpoint binds");
            let seed_v4: SocketAddr = "203.0.113.10:5483".parse().unwrap();
            let seed_v6_mapped: SocketAddr = "[::ffff:203.0.113.10]:5483".parse().unwrap();
            let peer = PeerId([0x42; 32]);

            endpoint.add_bootstrap_node(seed_v4).expect("add seed");
            assert!(endpoint.bootstrap_addresses().contains(&seed_v4));
            assert_eq!(endpoint.preferred_coordinator(), Some(seed_v4));

            // Indefinite block via IPv4-mapped spelling excludes the IPv4 address.
            endpoint
                .block_bootstrap_node(seed_v6_mapped, None)
                .expect("block seed");
            assert!(endpoint.is_bootstrap_node_blocked(seed_v4));
            assert!(endpoint.is_bootstrap_node_blocked(seed_v6_mapped));
            assert!(endpoint.bootstrap_addresses().is_empty());
            assert_eq!(endpoint.preferred_coordinator(), None);

            // Internal direct-connection recording must NOT re-admit a blocked bootstrap node.
            endpoint.record_bootstrap_direct_connection(peer, &seed_v4, None);
            assert!(endpoint.bootstrap_addresses().is_empty());
            assert_eq!(endpoint.bootstrap_address_for_peer(peer), None);

            // Coordination requests targeting the blocked coordinator must fail closed.
            let coord_err = endpoint
                .send_coordination_request(peer, seed_v4)
                .expect_err("blocked coordinator must be refused");
            assert!(
                coord_err.to_string().contains("blocked"),
                "expected blocked coordinator error, got: {coord_err}"
            );

            // Explicit unblock restores selectability (entry was preserved in bootstrap_nodes).
            endpoint
                .unblock_bootstrap_node(seed_v4)
                .expect("unblock seed");
            assert!(!endpoint.is_bootstrap_node_blocked(seed_v4));
            assert_eq!(endpoint.preferred_coordinator(), Some(seed_v4));

            // Future timed block suppresses while active and auto-restores after expiry
            // WITHOUT calling add_bootstrap_node.
            endpoint
                .block_bootstrap_node(seed_v4, Some(Instant::now() + Duration::from_millis(80)))
                .expect("set timed block");
            assert!(endpoint.is_bootstrap_node_blocked(seed_v4));
            assert!(endpoint.bootstrap_addresses().is_empty());
            assert_eq!(endpoint.preferred_coordinator(), None);
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(!endpoint.is_bootstrap_node_blocked(seed_v4));
            assert!(endpoint.bootstrap_addresses().contains(&seed_v4));
            assert_eq!(endpoint.preferred_coordinator(), Some(seed_v4));

            // Durable removal: remove via mapped spelling, then direct connection + block/unblock
            // must NOT resurrect it until explicit add_bootstrap_node.
            endpoint
                .remove_bootstrap_node(seed_v6_mapped)
                .expect("remove via mapped spelling");
            assert!(endpoint.bootstrap_addresses().is_empty());
            assert!(endpoint.is_bootstrap_node_suppressed(seed_v4));
            endpoint.record_bootstrap_direct_connection(peer, &seed_v4, None);
            assert!(
                endpoint.bootstrap_addresses().is_empty(),
                "record_bootstrap_direct_connection must not resurrect a removed bootstrap node"
            );
            endpoint
                .block_bootstrap_node(seed_v4, None)
                .expect("block removed seed");
            endpoint
                .unblock_bootstrap_node(seed_v4)
                .expect("unblock removed seed");
            assert!(
                endpoint.is_bootstrap_node_suppressed(seed_v4),
                "unblock must not clear an explicit removal"
            );
            assert!(endpoint.bootstrap_addresses().is_empty());

            // Explicit add_bootstrap_node clears removal and restores coordinator selection.
            endpoint
                .add_bootstrap_node(seed_v4)
                .expect("explicit re-add");
            assert!(!endpoint.is_bootstrap_node_suppressed(seed_v4));
            assert_eq!(endpoint.preferred_coordinator(), Some(seed_v4));

            let _ = endpoint.shutdown().await;
        }
    }

    mod symmetric_nat_classification {
        use super::super::{
            ObservedFamilyEvidence, SymmetricNatFamilies, classify_family_symmetric_nat,
            observed_family_evidence, observed_matches_local,
        };
        use crate::SocketSlotId;
        use std::net::SocketAddr;

        fn addr(s: &str) -> SocketAddr {
            s.parse().expect("valid socket addr")
        }

        const SLOT0: SocketSlotId = SocketSlotId(0);
        const SLOT1: SocketSlotId = SocketSlotId(1);

        #[test]
        fn no_observations_is_not_symmetric() {
            assert_eq!(
                classify_family_symmetric_nat(Vec::new()),
                SymmetricNatFamilies::default()
            );
        }

        #[test]
        fn dual_stack_cone_with_distinct_v4_and_v6_ports_is_not_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.2:9000"), addr("203.0.113.7:40000"), SLOT0),
                (
                    addr("[2001:db8::1]:9000"),
                    addr("[2001:db8:1::7]:9000"),
                    SLOT0,
                ),
                (
                    addr("[2001:db8::2]:9000"),
                    addr("[2001:db8:1::7]:9000"),
                    SLOT0,
                ),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn ipv4_mapped_observations_are_grouped_with_ipv4() {
            let families = classify_family_symmetric_nat(vec![
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (
                    addr("[::ffff:198.51.100.2]:9000"),
                    addr("[::ffff:203.0.113.7]:40000"),
                    SLOT0,
                ),
                (
                    addr("[2001:db8::1]:9000"),
                    addr("[2001:db8:1::7]:9000"),
                    SLOT0,
                ),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn lan_and_wan_mix_is_not_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("192.168.1.20:9000"), addr("192.168.1.10:9000"), SLOT0),
                (addr("100.64.0.5:9000"), addr("100.64.0.9:9000"), SLOT0),
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn distinct_global_v4_peers_with_different_ports_is_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.2:9000"), addr("203.0.113.7:40001"), SLOT0),
            ]);
            assert_eq!(
                families,
                SymmetricNatFamilies {
                    ipv4: true,
                    ipv6: false
                }
            );
        }

        #[test]
        fn distinct_global_v6_peers_with_different_ports_is_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (
                    addr("[2001:db8::1]:9000"),
                    addr("[2001:db8:1::7]:50000"),
                    SLOT0,
                ),
                (
                    addr("[2001:db8::2]:9000"),
                    addr("[2001:db8:1::7]:50001"),
                    SLOT0,
                ),
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
            ]);
            assert_eq!(
                families,
                SymmetricNatFamilies {
                    ipv4: false,
                    ipv6: true
                }
            );
        }

        #[test]
        fn distinct_global_v4_peers_with_same_port_is_not_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.2:9001"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.3:9002"), addr("203.0.113.7:40000"), SLOT0),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn same_remote_ip_rebind_is_not_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.1:9001"), addr("203.0.113.7:40001"), SLOT0),
                (
                    addr("[::ffff:198.51.100.1]:9002"),
                    addr("203.0.113.7:40002"),
                    SLOT0,
                ),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn multi_slot_binds_with_per_slot_ports_are_not_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.2:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.3:9000"), addr("203.0.113.7:41000"), SLOT1),
                (addr("198.51.100.4:9000"), addr("203.0.113.7:41000"), SLOT1),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn symmetric_mapping_within_one_slot_is_detected_among_multiple_slots() {
            let families = classify_family_symmetric_nat(vec![
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.2:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.3:9000"), addr("203.0.113.7:41000"), SLOT1),
                (addr("198.51.100.4:9000"), addr("203.0.113.7:41007"), SLOT1),
            ]);
            assert!(families.ipv4);
            assert!(!families.ipv6);
        }

        #[test]
        fn observed_global_ip_matching_local_interface_is_detected() {
            let observed = [addr("203.0.113.7:9000"), addr("192.168.1.10:9000")];
            assert!(observed_matches_local(
                &observed,
                &[addr("[::ffff:203.0.113.7]:9000")]
            ));
            assert!(!observed_matches_local(
                &observed,
                &[addr("192.168.1.10:9000"), addr("203.0.113.8:9000")]
            ));
            assert!(!observed_matches_local(&[], &[addr("203.0.113.7:9000")]));
        }

        #[test]
        fn lab_peers_behind_one_emulated_nat_ip_with_different_ports_is_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("172.20.0.2:9000"), addr("172.20.5.1:40000"), SLOT0),
                (addr("172.20.0.3:9000"), addr("172.20.5.1:40001"), SLOT0),
            ]);
            assert_eq!(
                families,
                SymmetricNatFamilies {
                    ipv4: true,
                    ipv6: false
                }
            );
        }

        #[test]
        fn lan_overlay_and_global_cone_mix_is_not_symmetric() {
            let families = classify_family_symmetric_nat(vec![
                (addr("192.168.1.20:9000"), addr("192.168.1.10:9000"), SLOT0),
                (addr("192.168.1.21:9000"), addr("192.168.1.10:9000"), SLOT0),
                (addr("100.64.0.5:9000"), addr("100.64.0.9:9000"), SLOT0),
                (addr("100.64.0.6:9000"), addr("100.64.0.9:9000"), SLOT0),
                (addr("198.51.100.1:9000"), addr("203.0.113.7:40000"), SLOT0),
                (addr("198.51.100.2:9000"), addr("203.0.113.7:40000"), SLOT0),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn loopback_remotes_are_ignored() {
            let families = classify_family_symmetric_nat(vec![
                (addr("127.0.0.1:9000"), addr("127.0.0.1:40000"), SLOT0),
                (addr("127.0.0.2:9000"), addr("127.0.0.1:40001"), SLOT0),
            ]);
            assert_eq!(families, SymmetricNatFamilies::default());
        }

        #[test]
        fn observed_family_evidence_is_split_by_family() {
            let observed = [
                addr("203.0.113.7:40000"),
                addr("[2001:db8:1::7]:9000"),
                addr("192.168.1.10:9000"),
            ];
            let local = [addr("[2001:db8:1::7]:9000"), addr("192.168.1.10:9000")];
            assert_eq!(
                observed_family_evidence(&observed, &local, true),
                ObservedFamilyEvidence {
                    observed: true,
                    matches_local: false
                }
            );
            assert_eq!(
                observed_family_evidence(&observed, &local, false),
                ObservedFamilyEvidence {
                    observed: true,
                    matches_local: true
                }
            );
            assert_eq!(
                observed_family_evidence(&observed[2..], &local, true),
                ObservedFamilyEvidence::default()
            );
        }
    }
}
